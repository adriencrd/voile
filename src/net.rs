//! Réseau pair à pair. Par défaut on joint un contact par sa clé à travers Tor
//! (voir tor.rs). Sans le mode anonyme, iroh est essayé d'abord (voir p2p.rs).
//! TCP direct ou via SOCKS5 reste possible.
//! Poignée de main hybride post-quantique : X25519 éphémère + ML-KEM-768
//! éphémère dans les deux sens, le tout signé Ed25519, puis trames
//! ChaCha20-Poly1305 de taille arrondie.

use crate::crypto::{self, Sealer};
use crate::store::Attachment;
use crate::mailbox::{Mailbox, CHUNK};
use crate::p2p::P2p;
use crate::pq;
use crate::tor::{Tor, TorDir, TorStatus};
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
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
            Some(p) => p.tx.send(w).is_ok(),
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

/// Par où passe une connexion.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Via {
    Tor,
    /// Proxy SOCKS5 réglé à la main.
    Proxy,
    /// iroh, ou TCP sortant sans proxy.
    Direct,
    /// TCP entrant sur le port ouvert.
    Inbound,
}

struct Peer {
    id: u64,
    tx: Sender<Wire>,
    via: Via,
    /// C'est moi qui ai appelé.
    dialed: bool,
}

type Peers = Arc<Mutex<HashMap<String, Peer>>>;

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

#[cfg(unix)]
impl Duplex for std::os::unix::net::UnixStream {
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

/// Attente avant de rappeler automatiquement un contact injoignable : 30 s, puis le double, jusqu'à 10 min.
const RETRY_MAX: Duration = Duration::from_secs(600);

struct Shared {
    peers: Peers,
    ident: Arc<SigningKey>,
    dsa: Arc<pq::Dsa>,
    events: Sender<NetEvent>,
    ctx: eframe::egui::Context,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
    sink: AudioSink,
    dialing: Mutex<HashSet<String>>,
    /// Échecs récents : (prochain essai, attente).
    retry: Mutex<HashMap<String, (Instant, Duration)>>,
    proxy: Mutex<String>,
    /// Mode anonyme : tout passe par Tor, rien d'autre n'est permis.
    tor_only: AtomicBool,
}

impl Shared {
    fn uses_proxy(&self) -> bool {
        !self.proxy.lock().unwrap().trim().is_empty()
    }

    fn allowed(&self, via: Via) -> bool {
        match via {
            Via::Tor => true,
            Via::Proxy | Via::Inbound => !self.tor_only.load(Ordering::SeqCst),
            Via::Direct => !self.tor_only.load(Ordering::SeqCst) && !self.uses_proxy(),
        }
    }

    /// Coupe ce qui n'est plus permis.
    fn cut_forbidden(&self) {
        self.peers.lock().unwrap().retain(|_, p| self.allowed(p.via));
    }

    fn failed(&self, addr: &str) {
        let mut r = self.retry.lock().unwrap();
        let wait = r.get(addr).map(|(_, w)| (*w * 2).min(RETRY_MAX)).unwrap_or(Duration::from_secs(30));
        r.insert(addr.to_string(), (Instant::now() + wait, wait));
    }
}

/// Les chemins ouverts au démarrage.
pub struct Routes {
    pub listen: Option<u16>,
    pub proxy: String,
    /// iroh : `Some(cacher mon adresse IP)`.
    pub iroh: Option<bool>,
    pub tor: Option<TorDir>,
    pub tor_only: bool,
}

pub struct Net {
    sh: Arc<Shared>,
    p2p: Arc<Mutex<Option<Arc<P2p>>>>,
    tor: Option<Arc<Tor>>,
    pub error: Option<String>,
    port: Arc<Mutex<Option<u16>>>,
}

fn acceptor(sh: &Arc<Shared>, via: Via) -> crate::p2p::OnConn {
    let sh = sh.clone();
    Arc::new(move |s, who| run_conn(Box::new(s), who, sh.clone(), via, false))
}

impl Net {
    pub fn open(
        ident: SigningKey,
        ctx: eframe::egui::Context,
        mailbox: Option<Arc<Mutex<Mailbox>>>,
        routes: Routes,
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
            retry: Mutex::new(HashMap::new()),
            proxy: Mutex::new(routes.proxy),
            tor_only: AtomicBool::new(routes.tor_only),
        });
        let mut net = Net { sh: sh.clone(), p2p: Default::default(), tor: None, error: None, port: Default::default() };
        if let Some(dir) = routes.tor {
            match Tor::start(secret, dir, acceptor(&sh, Via::Tor)) {
                Ok(t) => net.tor = Some(Arc::new(t)),
                Err(e) => net.error = Some(format!("Tor : {e}")),
            }
        }
        if let (Some(hide_ip), true) = (routes.iroh, sh.allowed(Via::Direct)) {
            match P2p::start(secret, hide_ip, acceptor(&sh, Via::Direct)) {
                Ok(p) => *net.p2p.lock().unwrap() = Some(Arc::new(p)),
                Err(e) => net.error = Some(e),
            }
        }
        if let (Some(port), true) = (routes.listen, sh.allowed(Via::Inbound)) {
            net.listen(port);
        }
        (net, rx)
    }

    /// Ouvre un port pour les connexions par adresse. Il se ferme quand le mode anonyme est activé.
    fn listen(&self, port: u16) {
        let mut current = self.port.lock().unwrap();
        if current.is_some() {
            return;
        }
        let listener = (port..port.saturating_add(20)).find_map(|p| {
            let l = TcpListener::bind(("0.0.0.0", p)).ok()?;
            l.set_nonblocking(true).ok()?;
            Some((l, p))
        });
        let Some((l, p)) = listener else {
            let _ = self.sh.events.send(NetEvent::Info("Impossible d'ouvrir un port d'écoute.".into()));
            return;
        };
        *current = Some(p);
        let (sh, slot) = (self.sh.clone(), self.port.clone());
        std::thread::spawn(move || {
            while sh.allowed(Via::Inbound) {
                match l.accept() {
                    Ok((s, from)) => {
                        if s.set_nonblocking(false).is_ok() {
                            let sh = sh.clone();
                            std::thread::spawn(move || run_conn(Box::new(s), from.to_string(), sh, Via::Inbound, false));
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(150)),
                }
            }
            *slot.lock().unwrap() = None;
        });
    }

    pub fn port(&self) -> Option<u16> {
        *self.port.lock().unwrap()
    }

    /// Active ou coupe le mode anonyme, sans redémarrer.
    /// `iroh` et `listen` : les chemins à rouvrir quand on le coupe.
    pub fn set_tor_only(&self, on: bool, iroh: Option<bool>, listen: Option<u16>) {
        self.sh.tor_only.store(on, Ordering::SeqCst);
        self.sh.retry.lock().unwrap().clear();
        if on {
            self.close_direct();
            return;
        }
        if let Some(p) = listen {
            self.listen(p);
        }
        let Some(hide_ip) = iroh else { return };
        let (sh, slot) = (self.sh.clone(), self.p2p.clone());
        std::thread::spawn(move || {
            if !sh.allowed(Via::Direct) || slot.lock().unwrap().is_some() {
                return;
            }
            match P2p::start(sh.ident.to_bytes(), hide_ip, acceptor(&sh, Via::Direct)) {
                Ok(p) => {
                    let mut slot = slot.lock().unwrap();
                    // Le mode a pu changer, ou un autre démarrage finir avant.
                    if sh.allowed(Via::Direct) && slot.is_none() {
                        *slot = Some(Arc::new(p));
                    } else {
                        drop(slot);
                        p.shutdown();
                    }
                }
                Err(e) => {
                    let _ = sh.events.send(NetEvent::Info(format!("Connexion rapide indisponible : {e}")));
                }
            }
        });
    }

    /// Coupe iroh et toutes les connexions qui ne sont plus permises.
    fn close_direct(&self) {
        self.sh.cut_forbidden();
        if let Some(p) = self.p2p.lock().unwrap().take() {
            // L'arrêt peut prendre 2 s : hors du fil de l'interface.
            std::thread::spawn(move || p.shutdown());
        }
    }

    pub fn tor_status(&self) -> TorStatus {
        match &self.tor {
            Some(t) => t.status(),
            None => TorStatus::Failed(self.error.clone().unwrap_or_else(|| "Tor n'a pas démarré".into())),
        }
    }

    /// Se connecte à un code ami (clé) ou à une adresse hôte:port.
    /// `quiet` : pas de message d'erreur (reconnexions automatiques).
    pub fn connect(&self, addr: String, quiet: bool) {
        let addr = addr.trim().to_lowercase();
        if addr.is_empty() || self.sh.peers.lock().unwrap().contains_key(&addr) {
            return;
        }
        if quiet && self.sh.retry.lock().unwrap().get(&addr).is_some_and(|(at, _)| Instant::now() < *at) {
            return;
        }
        if !self.sh.dialing.lock().unwrap().insert(addr.clone()) {
            return;
        }
        let (sh, tor, p2p) = (self.sh.clone(), self.tor.clone(), self.p2p.lock().unwrap().clone());
        std::thread::spawn(move || {
            let res = open_route(&addr, &sh, tor.as_deref(), p2p.as_deref());
            sh.dialing.lock().unwrap().remove(&addr);
            match res {
                // Le mode a pu changer pendant la tentative.
                Ok((s, via)) if sh.allowed(via) => {
                    sh.retry.lock().unwrap().remove(&addr);
                    run_conn(s, addr, sh, via, true)
                }
                Ok(_) => {}
                Err(e) => {
                    sh.failed(&addr);
                    if !quiet {
                        let who = if is_key(&addr) { "ce contact".to_string() } else { addr.clone() };
                        let _ = sh.events.send(NetEvent::Info(format!("Connexion à {who} impossible : {e}")));
                        sh.ctx.request_repaint();
                    }
                }
            }
        });
    }

    /// Un code ami peut-il servir à se connecter ?
    pub fn reaches_codes(&self) -> bool {
        self.tor.is_some() || self.p2p.lock().unwrap().is_some()
    }

    /// Change le proxy. S'il vient d'être activé, tout ce qui passait en direct est coupé.
    pub fn set_proxy(&self, proxy: &str) {
        *self.sh.proxy.lock().unwrap() = proxy.to_string();
        if self.sh.uses_proxy() {
            self.close_direct();
        }
    }

    pub fn shutdown(&self) {
        self.disconnect_all();
        let p2p = self.p2p.lock().unwrap().take();
        if let Some(p) = p2p {
            p.shutdown();
        }
        if let Some(t) = &self.tor {
            t.shutdown();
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

/// Ouvre un flux vers `addr` par le premier chemin permis.
fn open_route(addr: &str, sh: &Shared, tor: Option<&Tor>, p2p: Option<&P2p>) -> Result<(Box<dyn Duplex>, Via), String> {
    let by_tor = |r: Result<crate::p2p::LocalStream, String>| r.map(|s| (Box::new(s) as Box<dyn Duplex>, Via::Tor));
    let no_tor = "Tor n'a pas démarré";
    if is_key(addr) {
        if let (Some(p), true) = (p2p, sh.allowed(Via::Direct)) {
            if let Ok(s) = p.dial(addr) {
                return Ok((Box::new(s), Via::Direct));
            }
        }
        // Le contact n'utilise peut-être que Tor.
        return by_tor(tor.ok_or(no_tor)?.dial_key(addr));
    }
    if sh.tor_only.load(Ordering::SeqCst) {
        return by_tor(tor.ok_or(no_tor)?.dial_addr(addr));
    }
    let proxy = sh.proxy.lock().unwrap().clone();
    let via = if proxy.trim().is_empty() { Via::Direct } else { Via::Proxy };
    dial(addr, &proxy).map(|s| (Box::new(s) as Box<dyn Duplex>, via)).map_err(|e| e.to_string())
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

/// Un pair envoie au moins un signe de vie toutes les 25 s : sans rien pendant ce délai, il est parti.
const SILENCE_MAX: Duration = Duration::from_secs(120);

/// Deux connexions avec la même personne (chacun a appelé l'autre) : les deux côtés
/// gardent celle ouverte par la plus petite clé, sinon chacun couperait celle de l'autre.
/// Délai pour qu'une connexion croisée remplace celle qui vient de se fermer.
const CROSSED_GRACE: Duration = Duration::from_secs(10);

fn keep_new(me: &str, peer: &str, old_dialed: bool, new_dialed: bool) -> bool {
    old_dialed == new_dialed || new_dialed == (me < peer)
}

fn run_conn(mut s: Box<dyn Duplex>, addr: String, sh: Arc<Shared>, via: Via, dialed: bool) {
    let _ = s.read_timeout(Some(Duration::from_secs(60)));
    let (key, peer_vk, mut sealer, mut opener) = match handshake(s.as_mut(), &sh.ident, &sh.dsa) {
        Ok(v) => v,
        Err(e) => {
            let _ = sh.events.send(NetEvent::Info(format!("Poignée de main refusée : {e}")));
            sh.ctx.request_repaint();
            return;
        }
    };
    let _ = s.read_timeout(Some(SILENCE_MAX));
    let (tx, rx) = channel::<Wire>();
    let conn_id = CONN_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    {
        let mut p = sh.peers.lock().unwrap();
        // Vérifié sous le verrou : activer le mode anonyme ne laisse passer aucune connexion en cours.
        if !sh.allowed(via) {
            return;
        }
        let me = crypto::public_hex(&sh.ident);
        if p.get(&key).is_some_and(|old| !keep_new(&me, &key, old.dialed, dialed)) {
            return;
        }
        p.insert(key.clone(), Peer { id: conn_id, tx, via, dialed });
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
    sh.retry.lock().unwrap().remove(&key);
    let opened = Instant::now();
    let _ = sh.events.send(NetEvent::Connected { key: key.clone(), addr, pq: peer_vk });
    sh.ctx.request_repaint();
    let send_to = |who: &str, w: Wire| {
        if let Some(p) = sh.peers.lock().unwrap().get(who) {
            let _ = p.tx.send(w);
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
        match p.get(&key).map(|x| x.id) {
            Some(id) if id == conn_id => {
                p.remove(&key);
            }
            // Remplacée par une autre connexion : la personne est toujours là.
            Some(_) => return,
            // Coupée exprès (blocage, mode anonyme) : on le signale tout de suite.
            None => {
                drop(p);
                let _ = sh.events.send(NetEvent::Disconnected { key });
                sh.ctx.request_repaint();
                return;
            }
        }
    }
    // Fermée par l'autre juste après l'ouverture : c'est souvent un appel croisé dont l'autre
    // garde la seconde connexion. On attend un peu qu'elle arrive avant d'annoncer un départ.
    if opened.elapsed() < CROSSED_GRACE {
        let end = Instant::now() + CROSSED_GRACE;
        while Instant::now() < end {
            if sh.peers.lock().unwrap().contains_key(&key) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let _ = sh.events.send(NetEvent::Disconnected { key });
    sh.ctx.request_repaint();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sans Tor, comme avant.
    fn start(
        ident: SigningKey,
        ctx: eframe::egui::Context,
        listen: Option<u16>,
        proxy: String,
        mailbox: Option<Arc<Mutex<Mailbox>>>,
        iroh: Option<bool>,
    ) -> (Net, Receiver<NetEvent>) {
        Net::open(ident, ctx, mailbox, Routes { listen, proxy, iroh, tor: None, tor_only: false })
    }

    fn wait<T>(rx: &Receiver<NetEvent>, f: impl FnMut(NetEvent) -> Option<T>) -> T {
        wait_for(rx, 10, f)
    }

    fn wait_for<T>(rx: &Receiver<NetEvent>, secs: u64, mut f: impl FnMut(NetEvent) -> Option<T>) -> T {
        let end = std::time::Instant::now() + Duration::from_secs(secs);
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
        let (na, arx) = start(a.clone(), ctx.clone(), None, String::new(), None, Some(hide_ip));
        let (nb, brx) = start(b.clone(), ctx, None, String::new(), None, Some(hide_ip));
        assert!(na.error.is_none() && nb.error.is_none());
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
        let (n, rx) = start(crypto::new_identity(), Default::default(), None, proxy, None, Some(true));
        assert!(!n.p2p.lock().unwrap().is_some());
        n.connect(crypto::public_hex(&crypto::new_identity()), false);
        assert!(info(&rx).contains("impossible"));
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
        let (a, _arx) = start(crypto::new_identity(), ctx.clone(), Some(48650), String::new(), None, None);
        let (b, brx) = start(crypto::new_identity(), ctx, None, String::new(), None, None);
        b.connect(format!("127.0.0.1:{}", a.port().unwrap()), false);
        wait(&brx, |e| matches!(e, NetEvent::Connected { .. }).then_some(()));
        b.set_proxy("127.0.0.1:9050");
        wait(&brx, |e| matches!(e, NetEvent::Disconnected { .. }).then_some(()));
    }

    /// Même chose pour iroh déjà démarré (demande internet).
    #[test]
    #[ignore]
    fn enabling_proxy_stops_p2p() {
        let (n, rx) = start(crypto::new_identity(), Default::default(), None, String::new(), None, Some(true));
        assert!(n.p2p.lock().unwrap().is_some());
        n.set_proxy("127.0.0.1:9050");
        assert!(!n.p2p.lock().unwrap().is_some());
        n.connect(crypto::public_hex(&crypto::new_identity()), false);
        assert!(info(&rx).contains("impossible"));
    }

    /// Mode anonyme : aucun port, pas d'iroh, et le repasser ferme tout ce qui est direct.
    #[test]
    fn anonymous_mode_closes_everything_else() {
        let ctx = eframe::egui::Context::default();
        let (a, _arx) = start(crypto::new_identity(), ctx.clone(), Some(48690), String::new(), None, None);
        let routes = Routes { listen: Some(48720), proxy: String::new(), iroh: Some(true), tor: None, tor_only: true };
        let (b, brx) = Net::open(crypto::new_identity(), ctx, None, routes);
        assert!(b.port().is_none() && b.p2p.lock().unwrap().is_none());
        // Sans Tor disponible : refus, jamais de repli en direct.
        let addr = format!("127.0.0.1:{}", a.port().unwrap());
        b.connect(addr.clone(), false);
        assert!(info(&brx).contains("impossible"));
        b.set_tor_only(false, None, Some(48720));
        let port = b.port().unwrap();
        b.connect(addr, false);
        wait(&brx, |e| matches!(e, NetEvent::Connected { .. }).then_some(()));
        b.set_tor_only(true, None, None);
        wait(&brx, |e| matches!(e, NetEvent::Disconnected { .. }).then_some(()));
        std::thread::sleep(Duration::from_millis(600));
        assert!(b.port().is_none());
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    /// Les deux côtés gardent la même connexion quand ils s'appellent en même temps.
    #[test]
    fn both_sides_keep_the_same_connection() {
        // Connexion ouverte par « a » : elle est « dialed » chez a, pas chez b.
        for (a, b) in [("1", "2"), ("2", "1")] {
            assert_eq!(keep_new(a, b, false, true), keep_new(b, a, true, false));
            assert_ne!(keep_new(a, b, false, true), keep_new(a, b, true, false));
        }
        let ctx = eframe::egui::Context::default();
        let (x, y) = (crypto::new_identity(), crypto::new_identity());
        let (a, arx) = start(x, ctx.clone(), Some(48750), String::new(), None, None);
        let (b, brx) = start(y, ctx, Some(48780), String::new(), None, None);
        a.connect(format!("127.0.0.1:{}", b.port().unwrap()), true);
        b.connect(format!("127.0.0.1:{}", a.port().unwrap()), true);
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!((a.sh.peers.lock().unwrap().len(), b.sh.peers.lock().unwrap().len()), (1, 1));
        // Même plus tard, aucun départ n'est annoncé à tort.
        std::thread::sleep(CROSSED_GRACE + Duration::from_millis(500));
        assert_eq!((a.sh.peers.lock().unwrap().len(), b.sh.peers.lock().unwrap().len()), (1, 1));
        for rx in [&arx, &brx] {
            assert!(!rx.try_iter().any(|e| matches!(e, NetEvent::Disconnected { .. })));
        }
    }

    /// Vrai réseau Tor : B n'utilise que Tor, A le trouve avec son seul code ami (demande internet).
    #[test]
    #[ignore]
    fn tor_by_key() {
        let ctx = eframe::egui::Context::default();
        let (x, y) = (crypto::new_identity(), crypto::new_identity());
        let (xk, yk) = (crypto::public_hex(&x), crypto::public_hex(&y));
        let routes = || Routes { listen: Some(48810), proxy: String::new(), iroh: Some(true), tor: Some(TorDir::Temporary), tor_only: true };
        let t0 = Instant::now();
        let (a, arx) = Net::open(x, ctx.clone(), None, routes());
        let (b, brx) = Net::open(y, ctx, None, routes());
        assert!(a.error.is_none() && b.error.is_none(), "{:?} {:?}", a.error, b.error);
        while b.tor_status() != TorStatus::Ready || a.tor_status() != TorStatus::Ready {
            assert!(t0.elapsed() < Duration::from_secs(240), "{:?} {:?}", a.tor_status(), b.tor_status());
            std::thread::sleep(Duration::from_millis(300));
        }
        eprintln!("joignables par Tor en {:?}", t0.elapsed());
        let t1 = Instant::now();
        // Comme dans l'app : on insiste tant que l'annuaire onion n'est pas à jour.
        let key = loop {
            a.connect(yk.clone(), false);
            let r = wait_for(&arx, 150, |e| match e {
                NetEvent::Connected { key, .. } => Some(Ok(key)),
                NetEvent::Info(m) => Some(Err(m)),
                _ => None,
            });
            match r {
                Ok(k) => break k,
                Err(m) => {
                    eprintln!("{m}");
                    assert!(t1.elapsed() < Duration::from_secs(240));
                    std::thread::sleep(Duration::from_secs(5));
                }
            }
        };
        assert_eq!(key, yk);
        eprintln!("connectés par code ami via Tor en {:?}", t1.elapsed());
        assert_eq!(a.sh.peers.lock().unwrap()[&yk].via, Via::Tor);
        let from = wait(&brx, |e| match e {
            NetEvent::Connected { key, .. } => Some(key),
            _ => None,
        });
        assert_eq!(from, xk);
        let t2 = Instant::now();
        a.send(&yk, Wire::Dm { id: "x".into(), text: "salut par Tor".into(), ts: 1, expires: None, att: None });
        let text = wait_for(&brx, 30, |e| match e {
            NetEvent::Wire { wire: Wire::Dm { text, .. }, .. } => Some(text),
            _ => None,
        });
        assert_eq!(text, "salut par Tor");
        eprintln!("message reçu en {:?}", t2.elapsed());
        a.shutdown();
        b.shutdown();
    }

    /// A dépose un message pour B absent ; B se connecte plus tard et le relève.
    #[test]
    fn mailbox_offline_delivery() {
        let ctx = eframe::egui::Context::default();
        let mb = Arc::new(Mutex::new(Mailbox::default()));
        let (relay, _rrx) = start(crypto::new_identity(), ctx.clone(), Some(48610), String::new(), Some(mb.clone()), None);
        let addr = format!("127.0.0.1:{}", relay.port().unwrap());
        let a = crypto::new_identity();
        let b = crypto::new_identity();
        let b_pub = crypto::public_hex(&b);
        let (na, arx) = start(a.clone(), ctx.clone(), None, String::new(), None, None);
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
        let (nb, brx) = start(b.clone(), ctx, None, String::new(), None, None);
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
