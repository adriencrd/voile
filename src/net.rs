//! Réseau pair à pair. Par défaut on joint un contact par sa clé, où qu'il
//! soit (iroh, voir p2p.rs). TCP direct ou via SOCKS5 (Tor) reste possible.
//! Poignée de main hybride post-quantique : X25519 éphémère + ML-KEM-768
//! éphémère dans les deux sens, le tout signé Ed25519, puis trames
//! ChaCha20-Poly1305 de taille arrondie.

use crate::crypto::{self, Sealer};
use crate::store::Attachment;
use crate::mailbox::{Mailbox, CHUNK};
use crate::p2p::P2p;
use crate::pq;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic};

#[derive(Clone, Serialize, Deserialize)]
pub struct Post {
    pub id: String,
    pub space: String,
    pub channel: String,
    pub author: String,
    pub author_name: String,
    pub text: String,
    pub ts: i64,
    pub expires: Option<i64>,
    pub sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub att: Option<Attachment>,
    /// Signature ML-DSA-65 (base64) en plus d'Ed25519.
    #[serde(default)]
    pub pqsig: String,
}

/// Empreinte d'une pièce jointe, incluse dans ce qui est signé.
pub fn att_digest(att: &Option<Attachment>) -> String {
    match att {
        None => String::new(),
        Some(a) => {
            let h = <Sha256 as sha2::Digest>::digest(serde_json::to_vec(a).unwrap_or_default());
            format!("|att:{}", crypto::hex(&h))
        }
    }
}

impl Post {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "voile-post|{}|{}|{}|{}|{}|{}|{}|{:?}",
            self.id,
            self.space,
            self.channel,
            self.author,
            self.author_name,
            self.text,
            self.ts,
            self.expires
        )
        .into_bytes()
        .into_iter()
        .chain(att_digest(&self.att).into_bytes())
        .collect()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum Wire {
    Hello {
        name: String,
        tags: Vec<String>,
        /// Ce pair garde du courrier scellé pour les autres.
        #[serde(default)]
        mailbox: bool,
        /// Clé ML-KEM-768 durable (base64), pour le courrier post-quantique.
        #[serde(default)]
        kem: String,
        #[serde(default)]
        avatar: String,
        #[serde(default)]
        bio: String,
        #[serde(default)]
        status: String,
        #[serde(default)]
        banner: u32,
    },
    Post(Post),
    Dm {
        id: String,
        text: String,
        ts: i64,
        expires: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        att: Option<Attachment>,
    },
    SpaceUpdate {
        space: String,
        name: String,
        channels: Vec<String>,
    },
    /// Dépôt d'une enveloppe scellée pour un destinataire absent.
    Deposit {
        to: String,
        blob: String,
    },
    /// Relève de son propre courrier (la clé est prouvée par la poignée de main).
    Fetch,
    Mail {
        blobs: Vec<String>,
    },
    /// Présence dans un salon vocal ou un appel.
    Voice {
        room: String,
        joined: bool,
        muted: bool,
        deaf: bool,
    },
    /// Trame audio de 20 ms (µ-law 16 kHz, base64).
    Audio {
        room: String,
        seq: u32,
        data: String,
    },
    /// Image de caméra ou d'écran (JPEG, base64).
    Video {
        room: String,
        kind: u8,
        data: String,
    },
    Ping,
}

/// Reçoit les trames audio sans passer par l'interface.
pub type AudioSink = Arc<Mutex<Option<Box<dyn Fn(&str, &str, u32, &str) + Send>>>>;

/// Envoi vers les pairs depuis un autre fil (audio).
#[derive(Clone)]
pub struct NetHandle {
    peers: Peers,
}

impl NetHandle {
    pub fn send(&self, key: &str, w: Wire) -> bool {
        match self.peers.lock().unwrap().get(key) {
            Some((_, tx)) => tx.send(w).is_ok(),
            None => false,
        }
    }
}

pub enum NetEvent {
    /// `pq` : clé publique ML-DSA-65 du pair, prouvée pendant la poignée de main.
    Connected { key: String, addr: String, pq: Vec<u8> },
    Wire { key: String, wire: Wire },
    Disconnected { key: String },
    Info(String),
}

type Peers = Arc<Mutex<HashMap<String, (u64, Sender<Wire>)>>>;

static CONN_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Un flux d'octets dans les deux sens : TCP ou socket locale reliée à iroh.
pub trait Duplex: Read + Write + Send + 'static {
    fn clone_box(&self) -> io::Result<Box<dyn Duplex>>;
    fn read_timeout(&self, d: Option<Duration>) -> io::Result<()>;
    fn close(&self);
}

impl Duplex for TcpStream {
    fn clone_box(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(d)
    }
    fn close(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

impl Duplex for UnixStream {
    fn clone_box(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(d)
    }
    fn close(&self) {
        let _ = self.shutdown(std::net::Shutdown::Both);
    }
}

/// Un code ami : la clé publique en hexadécimal (64 caractères).
pub fn is_key(s: &str) -> bool {
    s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit())
}

struct Shared {
    peers: Peers,
    ident: Arc<SigningKey>,
    dsa: Arc<pq::Dsa>,
    events: Sender<NetEvent>,
    ctx: eframe::egui::Context,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
    sink: AudioSink,
    dialing: Mutex<HashSet<String>>,
}

/// iroh ne sait pas passer par un proxy SOCKS5 (relais, DNS, annuaire) : il reste
/// coupé dès qu'un proxy est réglé, sinon il révélerait l'adresse IP.
const P2P_OFF_PROXY: &str = "désactivée car un proxy (Tor) est réglé, pour ne pas révéler votre adresse IP. Utilisez une adresse .onion:port";

pub struct Net {
    sh: Arc<Shared>,
    p2p: Mutex<Option<Arc<P2p>>>,
    pub p2p_error: Option<String>,
    proxy: Arc<Mutex<String>>,
    pub port: Option<u16>,
}

impl Net {
    pub fn start(
        ident: SigningKey,
        ctx: eframe::egui::Context,
        listen_port: Option<u16>,
        proxy: String,
        mailbox: Option<Arc<Mutex<Mailbox>>>,
        p2p: Option<bool>,
    ) -> (Net, Receiver<NetEvent>) {
        let secret = ident.to_bytes();
        let (tx, rx) = channel();
        let sh = Arc::new(Shared {
            peers: Arc::new(Mutex::new(HashMap::new())),
            dsa: Arc::new(pq::Dsa::from_identity(&ident)),
            ident: Arc::new(ident),
            events: tx,
            ctx,
            mailbox,
            sink: Arc::new(Mutex::new(None)),
            dialing: Mutex::new(HashSet::new()),
        });
        let mut net = Net { sh: sh.clone(), p2p: Mutex::new(None), p2p_error: None, proxy: Arc::new(Mutex::new(proxy)), port: None };
        if p2p.is_some() && net.uses_proxy() {
            net.p2p_error = Some(P2P_OFF_PROXY.into());
        } else if let Some(hide_ip) = p2p {
            let shc = sh.clone();
            let on_conn: crate::p2p::OnConn = Arc::new(move |s, who| run_conn(Box::new(s), who, shc.clone()));
            match P2p::start(secret, hide_ip, on_conn) {
                Ok(p) => net.p2p = Mutex::new(Some(Arc::new(p))),
                Err(e) => net.p2p_error = Some(e),
            }
        }
        if let Some(port) = listen_port {
            let listener = (port..port.saturating_add(20))
                .find_map(|p| TcpListener::bind(("0.0.0.0", p)).ok().map(|l| (l, p)));
            match listener {
                Some((l, p)) => {
                    net.port = Some(p);
                    std::thread::spawn(move || {
                        for s in l.incoming().flatten() {
                            let sh = sh.clone();
                            std::thread::spawn(move || {
                                let addr = s.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                                run_conn(Box::new(s), addr, sh);
                            });
                        }
                    });
                }
                None => {
                    let _ = net
                        .sh
                        .events
                        .send(NetEvent::Info("Impossible d'ouvrir un port d'écoute.".into()));
                }
            }
        }
        (net, rx)
    }

    /// Se connecte à un code ami (clé) ou à une adresse ip:port.
    /// `quiet` : pas de message d'erreur (reconnexions automatiques).
    pub fn connect(&self, addr: String, quiet: bool) {
        let addr = addr.trim().to_lowercase();
        if addr.is_empty() || self.sh.peers.lock().unwrap().contains_key(&addr) {
            return;
        }
        if !self.sh.dialing.lock().unwrap().insert(addr.clone()) {
            return;
        }
        let sh = self.sh.clone();
        let proxy = self.proxy.lock().unwrap().clone();
        let proxy_now = self.proxy.clone();
        let p2p = self.p2p.lock().unwrap().clone();
        std::thread::spawn(move || {
            let res: Result<Box<dyn Duplex>, String> = if is_key(&addr) {
                match &p2p {
                    _ if !proxy.trim().is_empty() => Err(format!("connexion automatique {P2P_OFF_PROXY}")),
                    Some(p) => p.dial(&addr).map(|s| Box::new(s) as Box<dyn Duplex>),
                    None => Err("connexion automatique indisponible".into()),
                }
            } else {
                dial(&addr, &proxy).map(|s| Box::new(s) as Box<dyn Duplex>).map_err(|e| e.to_string())
            };
            sh.dialing.lock().unwrap().remove(&addr);
            // Proxy activé pendant la tentative : on abandonne cette connexion directe.
            if proxy.trim().is_empty() && !proxy_now.lock().unwrap().trim().is_empty() {
                return;
            }
            match res {
                Ok(s) => run_conn(s, addr, sh),
                Err(e) => {
                    if !quiet {
                        let who = if is_key(&addr) { "ce contact".to_string() } else { addr.clone() };
                        let _ = sh.events.send(NetEvent::Info(format!("Connexion à {who} impossible : {e}")));
                        sh.ctx.request_repaint();
                    }
                }
            }
        });
    }

    pub fn has_p2p(&self) -> bool {
        self.p2p.lock().unwrap().is_some()
    }

    pub fn uses_proxy(&self) -> bool {
        !self.proxy.lock().unwrap().trim().is_empty()
    }

    /// Change le proxy. S'il vient d'être activé, tout ce qui passait en direct est coupé.
    pub fn set_proxy(&self, proxy: &str) {
        let was = self.uses_proxy();
        *self.proxy.lock().unwrap() = proxy.to_string();
        if was || !self.uses_proxy() {
            return;
        }
        self.disconnect_all();
        if let Some(p) = self.p2p.lock().unwrap().take() {
            // L'arrêt peut prendre 2 s : hors du fil de l'interface.
            std::thread::spawn(move || p.shutdown());
        }
    }

    pub fn shutdown(&self) {
        self.disconnect_all();
        let p2p = self.p2p.lock().unwrap().clone();
        if let Some(p) = p2p {
            p.shutdown();
        }
    }

    pub fn send(&self, key: &str, w: Wire) -> bool {
        self.handle().send(key, w)
    }

    pub fn handle(&self) -> NetHandle {
        NetHandle { peers: self.sh.peers.clone() }
    }

    pub fn audio_sink(&self) -> AudioSink {
        self.sh.sink.clone()
    }

    pub fn serves_mailbox(&self) -> bool {
        self.sh.mailbox.is_some()
    }

    /// (enveloppes gardées, destinataires)
    pub fn mailbox_stats(&self) -> (usize, usize) {
        self.sh
            .mailbox
            .as_ref()
            .map(|m| {
                let m = m.lock().unwrap();
                (m.total(), m.recipients())
            })
            .unwrap_or((0, 0))
    }

    /// Coupe la connexion avec un pair.
    pub fn disconnect(&self, key: &str) {
        self.sh.peers.lock().unwrap().remove(key);
    }

    pub fn disconnect_all(&self) {
        self.sh.peers.lock().unwrap().clear();
    }
}

fn dial(addr: &str, proxy: &str) -> io::Result<TcpStream> {
    let timeout = Duration::from_secs(20);
    if proxy.trim().is_empty() {
        let sa = addr
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "adresse inconnue"))?;
        return TcpStream::connect_timeout(&sa, timeout);
    }
    // SOCKS5, résolution du nom faite par le proxy (pas de fuite DNS).
    let psa = proxy
        .trim()
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "proxy inconnu"))?;
    let mut s = TcpStream::connect_timeout(&psa, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.write_all(&[5, 1, 0])?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    if r != [5, 0] {
        return Err(io::Error::new(io::ErrorKind::Other, "proxy refusé"));
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "port manquant"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::Other, "port invalide"))?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut h = [0u8; 4];
    s.read_exact(&mut h)?;
    if h[1] != 0 {
        return Err(io::Error::new(io::ErrorKind::Other, "le proxy n'a pas pu joindre le pair"));
    }
    let skip = match h[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            l[0] as usize
        }
        _ => 0,
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest)?;
    s.set_read_timeout(None)?;
    Ok(s)
}

const MAGIC: &[u8; 8] = b"VOILE\x03\0\0";
/// Troisième message : clé ML-DSA-65 | signature ML-DSA-65 de tout l'échange.
const PQ_AUTH_LEN: usize = pq::VK_LEN + pq::SIG_LEN;
/// Premier message : MAGIC | X25519 éphémère | clé Ed25519 | ML-KEM éphémère | signature.
const HELLO_LEN: usize = 8 + 32 + 32 + pq::EK_LEN + 64;

/// Poignée de main hybride, symétrique (les deux côtés font pareil) : X25519 + ML-KEM-768 pour le secret, Ed25519 + ML-DSA-65 pour l'identité.
/// Renvoie (clé du pair, clé ML-DSA du pair, chiffreur, déchiffreur).
fn handshake(s: &mut dyn Duplex, ident: &SigningKey, dsa: &pq::Dsa) -> io::Result<(String, Vec<u8>, Sealer, Sealer)> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let eph = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = XPublic::from(&eph);
    let (kem_dk, kem_ek) = pq::ephemeral();
    let mut msg = Vec::with_capacity(HELLO_LEN);
    msg.extend_from_slice(MAGIC);
    msg.extend_from_slice(eph_pub.as_bytes());
    msg.extend_from_slice(ident.verifying_key().as_bytes());
    msg.extend_from_slice(&kem_ek);
    let to_sign = [b"voile-hs2".as_slice(), eph_pub.as_bytes(), &kem_ek].concat();
    msg.extend_from_slice(&ident.sign(&to_sign).to_bytes());
    s.write_all(&msg)?;

    let mut peer = vec![0u8; HELLO_LEN];
    s.read_exact(&mut peer)?;
    if &peer[..8] != MAGIC {
        return Err(bad("protocole inconnu ou version trop ancienne"));
    }
    let peer_eph: [u8; 32] = peer[8..40].try_into().unwrap();
    let peer_id = crypto::hex(&peer[40..72]);
    let peer_ek = &peer[72..72 + pq::EK_LEN];
    let peer_sig = crypto::hex(&peer[72 + pq::EK_LEN..]);
    if !crypto::verify(&peer_id, &[b"voile-hs2".as_slice(), &peer_eph, peer_ek].concat(), &peer_sig) {
        return Err(bad("signature du pair invalide"));
    }
    if peer_id == crypto::public_hex(ident) {
        return Err(bad("connexion à soi-même"));
    }
    // Deuxième message : un secret ML-KEM encapsulé pour la clé jetable de l'autre.
    let (ct, ss_mine) = pq::encapsulate(peer_ek).ok_or_else(|| bad("clé ML-KEM invalide"))?;
    s.write_all(&ct)?;
    let mut peer_ct = vec![0u8; pq::CT_LEN];
    s.read_exact(&mut peer_ct)?;
    let ss_theirs = pq::decapsulate(&kem_dk, &peer_ct).ok_or_else(|| bad("chiffré ML-KEM invalide"))?;

    let shared = eph.diffie_hellman(&XPublic::from(peer_eph));
    if !shared.was_contributory() {
        return Err(bad("clé éphémère invalide"));
    }
    let mine = *eph_pub.as_bytes();
    let i_am_lo = mine < peer_eph;
    let (lo, hi) = if i_am_lo { (mine, peer_eph) } else { (peer_eph, mine) };
    // Secret lié à la clé ML-KEM de « lo » puis de « hi » : même ordre des deux côtés.
    let (k_lo, k_hi) = if i_am_lo { (ss_theirs, ss_mine) } else { (ss_mine, ss_theirs) };
    let (msg_lo, msg_hi) = if i_am_lo { (&msg, &peer) } else { (&peer, &msg) };
    let transcript = sha2::Digest::chain_update(sha2::Digest::chain_update(Sha256::default(), msg_lo), msg_hi);
    let th = sha2::Digest::finalize(transcript);
    // Troisième message : chacun signe tout l'échange (y compris les deux chiffrés ML-KEM)
    // avec sa clé ML-DSA-65. Un ordinateur quantique ne peut pas forger cette signature.
    let (ct_lo, ct_hi) = if i_am_lo { (&ct, &peer_ct) } else { (&peer_ct, &ct) };
    let full = [th.as_slice(), ct_lo.as_slice(), ct_hi.as_slice()].concat();
    let my_id = crypto::public_hex(ident);
    let auth_msg = |who: &str| [full.as_slice(), who.as_bytes()].concat();
    let mut auth = dsa.vk().to_vec();
    auth.extend(dsa.sign(b"voile-hs3", &auth_msg(&my_id)));
    s.write_all(&auth)?;
    let mut peer_auth = vec![0u8; PQ_AUTH_LEN];
    s.read_exact(&mut peer_auth)?;
    let (peer_vk, peer_pqsig) = peer_auth.split_at(pq::VK_LEN);
    if !pq::dsa_verify(peer_vk, b"voile-hs3", &auth_msg(&peer_id), peer_pqsig) {
        return Err(bad("signature post-quantique du pair invalide"));
    }
    let peer_vk = peer_vk.to_vec();
    let salt = [lo.as_slice(), hi.as_slice(), th.as_slice()].concat();
    let ikm = [shared.as_bytes().as_slice(), &k_lo, &k_hi].concat();
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 64];
    hk.expand(b"voile-session-v2-hybride-pq", &mut okm).map_err(|_| bad("hkdf"))?;
    let k1: [u8; 32] = okm[..32].try_into().unwrap();
    let k2: [u8; 32] = okm[32..].try_into().unwrap();
    zeroize::Zeroize::zeroize(&mut okm);
    let (send, recv) = if i_am_lo { (k1, k2) } else { (k2, k1) };
    Ok((peer_id, peer_vk, Sealer::new(&send), Sealer::new(&recv)))
}

/// Seau à jetons : au plus FLOOD_FRAMES_PER_S trames/s et FLOOD_BYTES_PER_S octets/s en moyenne,
/// avec une réserve pour les pointes (pièce jointe, rafale de messages).
pub const FLOOD_FRAMES_PER_S: f64 = 500.0;
pub const FLOOD_FRAMES_BURST: f64 = 2000.0;
pub const FLOOD_BYTES_PER_S: f64 = 8.0 * 1024.0 * 1024.0;
pub const FLOOD_BYTES_BURST: f64 = 64.0 * 1024.0 * 1024.0;

struct Flood {
    frames: f64,
    bytes: f64,
    last: std::time::Instant,
}

impl Flood {
    fn new() -> Self {
        Flood { frames: FLOOD_FRAMES_BURST, bytes: FLOOD_BYTES_BURST, last: std::time::Instant::now() }
    }

    fn allow(&mut self, len: usize) -> bool {
        let now = std::time::Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.frames = (self.frames + dt * FLOOD_FRAMES_PER_S).min(FLOOD_FRAMES_BURST) - 1.0;
        self.bytes = (self.bytes + dt * FLOOD_BYTES_PER_S).min(FLOOD_BYTES_BURST) - len as f64;
        self.frames >= 0.0 && self.bytes >= 0.0
    }
}

/// Taille maximale d'une trame chiffrée (pièces jointes comprises).
pub const MAX_FRAME: usize = 24 * 1024 * 1024;

fn read_frame(s: &mut dyn Read) -> io::Result<Vec<u8>> {
    let mut l = [0u8; 4];
    s.read_exact(&mut l)?;
    let n = u32::from_be_bytes(l) as usize;
    if n > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "trame trop grande"));
    }
    let mut b = vec![0u8; n];
    s.read_exact(&mut b)?;
    Ok(b)
}

fn run_conn(mut s: Box<dyn Duplex>, addr: String, sh: Arc<Shared>) {
    let _ = s.read_timeout(Some(Duration::from_secs(30)));
    let (key, peer_vk, mut sealer, mut opener) = match handshake(s.as_mut(), &sh.ident, &sh.dsa) {
        Ok(v) => v,
        Err(e) => {
            let _ = sh.events.send(NetEvent::Info(format!("Poignée de main refusée : {e}")));
            sh.ctx.request_repaint();
            return;
        }
    };
    let _ = s.read_timeout(None);
    let (tx, rx) = channel::<Wire>();
    let conn_id = CONN_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    {
        let mut p = sh.peers.lock().unwrap();
        if p.contains_key(&key) {
            return; // déjà connecté à ce pair
        }
        p.insert(key.clone(), (conn_id, tx));
    }
    let Ok(mut ws) = s.clone_box() else { return };
    std::thread::spawn(move || loop {
        let w = match rx.recv_timeout(Duration::from_secs(25)) {
            Ok(w) => w,
            Err(RecvTimeoutError::Timeout) => Wire::Ping,
            Err(RecvTimeoutError::Disconnected) => {
                ws.close();
                break;
            }
        };
        let Ok(data) = serde_json::to_vec(&w) else { continue };
        let ct = sealer.seal(&data);
        let mut frame = (ct.len() as u32).to_be_bytes().to_vec();
        frame.extend(ct);
        if ws.write_all(&frame).is_err() {
            break;
        }
    });
    let _ = sh.events.send(NetEvent::Connected { key: key.clone(), addr, pq: peer_vk });
    sh.ctx.request_repaint();
    let send_to = |who: &str, w: Wire| {
        if let Some((_, t)) = sh.peers.lock().unwrap().get(who) {
            let _ = t.send(w);
        }
    };
    // Protection contre l'inondation : un pair qui envoie trop (trames ou octets) est coupé.
    let mut flood = Flood::new();
    while let Ok(f) = read_frame(s.as_mut()) {
        if !flood.allow(f.len()) {
            let _ = sh.events.send(NetEvent::Info(format!(
                "Connexion coupée : {} envoyait beaucoup trop de données (protection contre l'inondation).",
                crypto::fingerprint(&key)
            )));
            sh.ctx.request_repaint();
            break;
        }
        let Some(pt) = opener.open(&f) else { break };
        match serde_json::from_slice::<Wire>(&pt) {
            Ok(Wire::Ping) => {}
            Ok(Wire::Audio { room, seq, data }) => {
                if let Some(f) = sh.sink.lock().unwrap().as_ref() {
                    f(&key, &room, seq, &data);
                }
            }
            Ok(Wire::Deposit { to, blob }) => {
                let Some(mb) = &sh.mailbox else { continue };
                if to == key {
                    continue;
                }
                let online = sh.peers.lock().unwrap().contains_key(&to);
                if online {
                    // Destinataire connecté à cette boîte : remise immédiate.
                    send_to(&to, Wire::Mail { blobs: vec![blob] });
                } else {
                    mb.lock().unwrap().deposit(&to, blob);
                }
                sh.ctx.request_repaint();
            }
            Ok(Wire::Fetch) => {
                let Some(mb) = &sh.mailbox else { continue };
                let blobs = mb.lock().unwrap().take(&key);
                // Paquets de CHUNK enveloppes au plus, et de 8 Mo au plus.
                let mut batch: Vec<String> = vec![];
                let mut bytes = 0;
                for b in blobs {
                    if !batch.is_empty() && (batch.len() >= CHUNK || bytes + b.len() > 8 * 1024 * 1024) {
                        send_to(&key, Wire::Mail { blobs: std::mem::take(&mut batch) });
                        bytes = 0;
                    }
                    bytes += b.len();
                    batch.push(b);
                }
                if !batch.is_empty() {
                    send_to(&key, Wire::Mail { blobs: batch });
                }
                sh.ctx.request_repaint();
            }
            Ok(wire) => {
                let _ = sh.events.send(NetEvent::Wire { key: key.clone(), wire });
                sh.ctx.request_repaint();
            }
            Err(_) => {}
        }
    }
    {
        let mut p = sh.peers.lock().unwrap();
        if p.get(&key).map(|(id, _)| *id) == Some(conn_id) {
            p.remove(&key);
        }
    }
    let _ = sh.events.send(NetEvent::Disconnected { key });
    sh.ctx.request_repaint();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait<T>(rx: &Receiver<NetEvent>, mut f: impl FnMut(NetEvent) -> Option<T>) -> T {
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while std::time::Instant::now() < end {
            if let Ok(e) = rx.recv_timeout(Duration::from_millis(100)) {
                if let Some(v) = f(e) {
                    return v;
                }
            }
        }
        panic!("délai dépassé");
    }

    fn p2p_roundtrip(hide_ip: bool) {
        let ctx = eframe::egui::Context::default();
        let a = crypto::new_identity();
        let b = crypto::new_identity();
        let (na, arx) = Net::start(a.clone(), ctx.clone(), None, String::new(), None, Some(hide_ip));
        let (nb, brx) = Net::start(b.clone(), ctx, None, String::new(), None, Some(hide_ip));
        assert!(na.p2p_error.is_none() && nb.p2p_error.is_none());
        // Laisser B s'annoncer auprès de son relais.
        std::thread::sleep(Duration::from_secs(4));
        let t0 = std::time::Instant::now();
        na.connect(crypto::public_hex(&b), false);
        let key = wait(&arx, |e| match e {
            NetEvent::Connected { key, .. } => Some(key),
            NetEvent::Info(m) => panic!("{m}"),
            _ => None,
        });
        assert_eq!(key, crypto::public_hex(&b));
        eprintln!("connecté par code ami en {:?} (ip cachée : {hide_ip})", t0.elapsed());
        let from = wait(&brx, |e| match e {
            NetEvent::Connected { key, .. } => Some(key),
            _ => None,
        });
        assert_eq!(from, crypto::public_hex(&a));
        na.send(&key, Wire::Dm { id: "x".into(), text: "salut à travers internet".into(), ts: 1, expires: None, att: None });
        let text = wait(&brx, |e| match e {
            NetEvent::Wire { wire: Wire::Dm { text, .. }, .. } => Some(text),
            _ => None,
        });
        assert_eq!(text, "salut à travers internet");
        na.shutdown();
        nb.shutdown();
    }

    /// Connexion par la seule clé, via les relais publics (demande internet).
    #[test]
    #[ignore]
    fn p2p_by_key_hidden_ip() {
        p2p_roundtrip(true);
    }

    #[test]
    #[ignore]
    fn p2p_by_key_direct() {
        p2p_roundtrip(false);
    }

    fn info(rx: &Receiver<NetEvent>) -> String {
        wait(rx, |e| match e {
            NetEvent::Info(m) => Some(m),
            _ => None,
        })
    }

    /// Avec un proxy : iroh ne démarre pas, un code ami est refusé, et une adresse
    /// .onion part au proxy sans être résolue ici.
    #[test]
    fn proxy_is_never_bypassed() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = l.local_addr().unwrap().to_string();
        let (n, rx) = Net::start(crypto::new_identity(), Default::default(), None, proxy, None, Some(true));
        assert!(!n.has_p2p());
        n.connect(crypto::public_hex(&crypto::new_identity()), false);
        assert!(info(&rx).contains("proxy"));
        n.connect("exemple.onion:47800".into(), false);
        let (mut s, _) = l.accept().unwrap();
        let mut hello = [0u8; 3];
        s.read_exact(&mut hello).unwrap();
        s.write_all(&[5, 0]).unwrap();
        let mut req = [0u8; 5 + 13 + 2];
        s.read_exact(&mut req).unwrap();
        assert_eq!(&req[3..5], &[3, 13]);
        assert_eq!(&req[5..18], b"exemple.onion");
        // Le code ami n'a rien envoyé, même au proxy.
        l.set_nonblocking(true).unwrap();
        assert!(l.accept().is_err());
    }

    /// Activer le proxy en cours de route coupe les connexions directes.
    #[test]
    fn enabling_proxy_cuts_direct_peers() {
        let ctx = eframe::egui::Context::default();
        let (a, _arx) = Net::start(crypto::new_identity(), ctx.clone(), Some(48650), String::new(), None, None);
        let (b, brx) = Net::start(crypto::new_identity(), ctx, None, String::new(), None, None);
        b.connect(format!("127.0.0.1:{}", a.port.unwrap()), false);
        wait(&brx, |e| matches!(e, NetEvent::Connected { .. }).then_some(()));
        b.set_proxy("127.0.0.1:9050");
        wait(&brx, |e| matches!(e, NetEvent::Disconnected { .. }).then_some(()));
    }

    /// Même chose pour iroh déjà démarré (demande internet).
    #[test]
    #[ignore]
    fn enabling_proxy_stops_p2p() {
        let (n, rx) = Net::start(crypto::new_identity(), Default::default(), None, String::new(), None, Some(true));
        assert!(n.has_p2p());
        n.set_proxy("127.0.0.1:9050");
        assert!(!n.has_p2p());
        n.connect(crypto::public_hex(&crypto::new_identity()), false);
        assert!(info(&rx).contains("proxy"));
    }

    /// A dépose un message pour B absent ; B se connecte plus tard et le relève.
    #[test]
    fn mailbox_offline_delivery() {
        let ctx = eframe::egui::Context::default();
        let mb = Arc::new(Mutex::new(Mailbox::default()));
        let (relay, _rrx) = Net::start(crypto::new_identity(), ctx.clone(), Some(48610), String::new(), Some(mb.clone()), None);
        let addr = format!("127.0.0.1:{}", relay.port.unwrap());
        let a = crypto::new_identity();
        let b = crypto::new_identity();
        let b_pub = crypto::public_hex(&b);
        let (na, arx) = Net::start(a.clone(), ctx.clone(), None, String::new(), None, None);
        na.connect(addr.clone(), false);
        let relay_key = wait(&arx, |e| match e {
            NetEvent::Connected { key, .. } => Some(key),
            _ => None,
        });
        let wire = serde_json::to_string(&Wire::Dm { id: "m1".into(), text: "coucou".into(), ts: 1, expires: None, att: None }).unwrap();
        let a_dsa = pq::Dsa::from_identity(&a);
        let blob = crate::mailbox::seal(&a, &a_dsa, &b_pub, &crate::pq::identity_ek(&b), &wire).unwrap();
        assert!(na.send(&relay_key, Wire::Deposit { to: b_pub.clone(), blob }));
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while mb.lock().unwrap().total() == 0 && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(relay.mailbox_stats(), (1, 1));
        // B arrive et relève son courrier.
        let (nb, brx) = Net::start(b.clone(), ctx, None, String::new(), None, None);
        nb.connect(addr, false);
        let rk = wait(&brx, |e| match e {
            NetEvent::Connected { key, .. } => Some(key),
            _ => None,
        });
        nb.send(&rk, Wire::Fetch);
        let blobs = wait(&brx, |e| match e {
            NetEvent::Wire { wire: Wire::Mail { blobs }, .. } => Some(blobs),
            _ => None,
        });
        let a_vk = a_dsa.vk().to_vec();
        let (from, _, json) = crate::mailbox::open(&b, &crate::pq::identity_dk(&b), &blobs[0], &|_| Some(a_vk.clone())).unwrap();
        // Avec une autre clé ML-DSA épinglée pour l'expéditeur, l'enveloppe est refusée.
        let other = pq::Dsa::from_identity(&crypto::new_identity()).vk().to_vec();
        assert!(crate::mailbox::open(&b, &crate::pq::identity_dk(&b), &blobs[0], &|_| Some(other.clone())).is_none());
        assert_eq!(from, crypto::public_hex(&a));
        assert!(json.contains("coucou"));
        assert_eq!(relay.mailbox_stats(), (0, 0));
    }

    #[test]
    fn flood_limit() {
        let mut f = Flood::new();
        // Une rafale normale passe.
        for _ in 0..1000 {
            assert!(f.allow(1000));
        }
        // Des milliers de trames d'un coup : coupé.
        assert!((0..5000).any(|_| !f.allow(10)));
        // Une pièce jointe de 24 Mo passe, mais pas trois d'affilée.
        let mut g = Flood::new();
        assert!(g.allow(24 << 20));
        assert!(!(g.allow(24 << 20) && g.allow(24 << 20)));
    }

    #[test]
    fn handshake_over_tcp() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let a = crypto::new_identity();
        let b = crypto::new_identity();
        let (a_pub, b_pub) = (crypto::public_hex(&a), crypto::public_hex(&b));
        let b_vk = pq::Dsa::from_identity(&b).vk().to_vec();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (peer, vk, mut tx, _rx) = handshake(&mut s as &mut dyn Duplex, &b, &pq::Dsa::from_identity(&b)).unwrap();
            assert_eq!(peer, a_pub);
            assert_eq!(vk.len(), pq::VK_LEN);
            let ct = tx.seal(b"secret");
            s.write_all(&(ct.len() as u32).to_be_bytes()).unwrap();
            s.write_all(&ct).unwrap();
        });
        let mut s = TcpStream::connect(addr).unwrap();
        let a_dsa = pq::Dsa::from_identity(&a);
        let (peer, vk, _tx, mut rx) = handshake(&mut s as &mut dyn Duplex, &a, &a_dsa).unwrap();
        assert_eq!(vk, b_vk);
        assert_eq!(peer, b_pub);
        let f = read_frame(&mut s as &mut dyn Read).unwrap();
        assert_eq!(rx.open(&f).unwrap(), b"secret");
        t.join().unwrap();
    }
}
