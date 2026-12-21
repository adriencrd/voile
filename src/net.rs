//! Réseau pair à pair. Par défaut on joint un contact par sa clé à travers Tor
//! (voir tor.rs). Sans le mode anonyme, iroh est essayé d'abord (voir p2p.rs).
//! TCP direct ou via SOCKS5 reste possible.
//! Poignée de main hybride post-quantique : X25519 éphémère + ML-KEM-768
//! éphémère dans les deux sens, le tout signé Ed25519, puis trames
//! ChaCha20-Poly1305 de taille arrondie.

use crate::crypto::{self, Sealer};
use crate::store::Attachment;
use crate::ids::{Allow, IdSpec, LocalId};
use crate::mailbox::{blob_id, Mailbox, CHUNK};
use crate::p2p::P2p;
use crate::pq;
use crate::tor::{Tor, TorDir, TorStatus};
use ed25519_dalek::Signer;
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
        /// Boîtes où déposer mon courrier quand je suis absent.
        #[serde(default)]
        boxes: Vec<String>,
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
    /// Enveloppes bien reçues : la boîte peut les effacer.
    MailAck {
        ids: Vec<String>,
    },
    /// Réponse à un dépôt.
    Stored {
        ok: bool,
    },
    /// Demande à une boîte autonome une adresse réservée, et sa réponse.
    BoxNew,
    BoxAddr {
        code: String,
    },
    /// Accusé de réception d'un message privé.
    Got {
        id: String,
    },
    /// Le propriétaire d'un espace change sa clé secrète (exclusion, invitation renouvelée).
    SpaceKey {
        old: String,
        new: String,
        #[serde(default)]
        gone: Vec<String>,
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
    /// `me` : celle de mes identités qu'il a jointe.
    Connected { me: String, key: String, addr: String, pq: Vec<u8> },
    Wire { key: String, wire: Wire },
    Disconnected { key: String },
    /// Courrier scellé pour l'identité `me`.
    Mail { me: String, blobs: Vec<String> },
    Deposited { token: String, ok: bool },
    BoxAddr { relay: String, me: String, addr: Option<String> },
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
    /// Celle de mes identités que cette personne connaît.
    me: String,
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
/// Hors mode anonyme, un point d'accès iroh par identité, jusqu'à cette limite (les autres passent par Tor).
const MAX_IROH: usize = 32;

struct Slot {
    id: Arc<LocalId>,
    allow: Allow,
    publish: bool,
}

/// Quelqu'un qui relève ou dépose du courrier, sans être un contact.
struct MailPeer {
    id: u64,
    tx: Sender<Wire>,
    /// Identité par laquelle il est entré.
    me: String,
    via: Via,
}

struct Shared {
    peers: Peers,
    /// Identité présentée sur le port ouvert (connexions par adresse).
    main: Arc<LocalId>,
    ids: Mutex<HashMap<String, Slot>>,
    events: Sender<NetEvent>,
    ctx: eframe::egui::Context,
    mailbox: Option<Arc<Mutex<Mailbox>>>,
    mail_peers: Mutex<HashMap<String, MailPeer>>,
    /// Relèves voulues : (mon identité, boîte), avec la connexion en cours.
    fetching: Mutex<HashMap<(String, String), Option<Box<dyn Duplex>>>>,
    wanted_fetch: Mutex<HashSet<(String, String)>>,
    sink: AudioSink,
    dialing: Mutex<HashSet<String>>,
    /// Échecs récents : (prochain essai, attente).
    retry: Mutex<HashMap<String, (Instant, Duration)>>,
    proxy: Mutex<String>,
    /// Mode anonyme : tout passe par Tor, rien d'autre n'est permis.
    tor_only: AtomicBool,
    closed: AtomicBool,
}

impl Shared {
    fn uses_proxy(&self) -> bool {
        !self.proxy.lock().unwrap().trim().is_empty()
    }

    fn allowed(&self, via: Via) -> bool {
        if self.closed.load(Ordering::SeqCst) {
            return false;
        }
        match via {
            Via::Tor => true,
            Via::Proxy | Via::Inbound => !self.tor_only.load(Ordering::SeqCst),
            Via::Direct => !self.tor_only.load(Ordering::SeqCst) && !self.uses_proxy(),
        }
    }

    /// Coupe ce qui n'est plus permis.
    fn cut_forbidden(&self) {
        self.peers.lock().unwrap().retain(|_, p| self.allowed(p.via));
        self.mail_peers.lock().unwrap().retain(|_, p| self.allowed(p.via));
    }

    fn failed(&self, addr: &str) {
        let mut r = self.retry.lock().unwrap();
        let wait = r.get(addr).map(|(_, w)| (*w * 2).min(RETRY_MAX)).unwrap_or(Duration::from_secs(30));
        r.insert(addr.to_string(), (Instant::now() + wait, wait));
    }

    fn must_wait(&self, addr: &str) -> bool {
        self.retry.lock().unwrap().get(addr).is_some_and(|(at, _)| Instant::now() < *at)
    }

    fn emit(&self, e: NetEvent) {
        let _ = self.events.send(e);
        self.ctx.request_repaint();
    }

    /// Range une enveloppe et la remet tout de suite si son destinataire est là.
    /// Elle n'est effacée qu'une fois sa réception confirmée.
    fn store_mail(&self, to: &str, blob: String) -> bool {
        let Some(mb) = &self.mailbox else { return false };
        if !mb.lock().unwrap().deposit(to, blob.clone()) {
            return false;
        }
        if let Some(p) = self.mail_peers.lock().unwrap().get(to) {
            let _ = p.tx.send(Wire::Mail { blobs: vec![blob.clone()] });
        }
        if let Some(p) = self.peers.lock().unwrap().get(to) {
            let _ = p.tx.send(Wire::Mail { blobs: vec![blob] });
        }
        self.ctx.request_repaint();
        true
    }

    /// Envoie tout le courrier gardé pour `who`, par paquets.
    fn hand_over(&self, who: &str, tx: &Sender<Wire>) {
        let Some(mb) = &self.mailbox else { return };
        let blobs = mb.lock().unwrap().pending(who);
        // Paquets de CHUNK enveloppes au plus, et de 8 Mo au plus.
        let mut batch: Vec<String> = vec![];
        let mut bytes = 0;
        for b in blobs {
            if !batch.is_empty() && (batch.len() >= CHUNK || bytes + b.len() > 8 * 1024 * 1024) {
                let _ = tx.send(Wire::Mail { blobs: std::mem::take(&mut batch) });
                bytes = 0;
            }
            bytes += b.len();
            batch.push(b);
        }
        if !batch.is_empty() {
            let _ = tx.send(Wire::Mail { blobs: batch });
        }
    }

    fn mail_received(&self, who: &str, ids: &[String]) {
        if let Some(mb) = &self.mailbox {
            mb.lock().unwrap().confirm(who, ids);
        }
        self.ctx.request_repaint();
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

#[derive(Clone)]
struct Paths {
    tor: Option<Arc<Tor>>,
    /// Points d'accès iroh, un par identité.
    p2p: Arc<Mutex<HashMap<String, Arc<P2p>>>>,
    /// iroh voulu : `Some(cacher mon adresse IP)`.
    iroh: Arc<Mutex<Option<bool>>>,
    /// Une seule mise à jour des adresses à la fois, à refaire si la liste a changé.
    sync: Arc<Mutex<()>>,
    again: Arc<AtomicBool>,
}

pub struct Net {
    sh: Arc<Shared>,
    paths: Paths,
    pub error: Option<String>,
    port: Arc<Mutex<Option<u16>>>,
}

fn acceptor(sh: &Arc<Shared>, via: Via, me: &Arc<LocalId>) -> crate::p2p::OnConn {
    let (sh, me) = (sh.clone(), me.clone());
    Arc::new(move |s, who| run_conn(Box::new(s), who, sh.clone(), via, false, me.clone()))
}

/// Mettre en ligne toutes les adresses d'un coup épuise les circuits de Tor : au plus tant à la fois.
const PUBLISH_AT_ONCE: usize = 2;
/// Passé ce délai, on n'attend plus une adresse pour lancer la suivante.
const PUBLISH_PATIENCE: Duration = Duration::from_secs(20);

/// Les identités à rendre joignables, les codes amis en attente d'abord.
fn wanted_ids(sh: &Shared) -> Vec<Arc<LocalId>> {
    let ids = sh.ids.lock().unwrap();
    let mut v: Vec<_> = ids.values().filter(|s| s.publish).collect();
    v.sort_by_key(|s| (s.allow != Allow::Invite, s.id.me.clone()));
    v.into_iter().map(|s| s.id.clone()).collect()
}

/// Met les adresses joignables (Tor, iroh) en accord avec les identités en service.
/// Un seul fil s'en charge ; il relit la liste tant qu'elle change.
fn sync_paths(sh: &Arc<Shared>, paths: &Paths) {
    paths.again.store(true, Ordering::SeqCst);
    if let Some(t) = &paths.tor {
        // Les adresses supprimées s'éteignent tout de suite.
        t.keep_only(&wanted_ids(sh).iter().map(|i| i.me.clone()).collect());
    }
    while paths.again.load(Ordering::SeqCst) {
        let Ok(_one) = paths.sync.try_lock() else { return };
        while paths.again.swap(false, Ordering::SeqCst) {
            #[cfg(test)]
            if paths.tor.is_none() {
                fake_tor::publish(sh, &wanted_ids(sh));
            }
            sync_iroh(sh, paths);
            if let Some(t) = &paths.tor {
                publish_by_turns(sh, paths, t);
            }
        }
    }
}

/// Une adresse injoignable aussi longtemps est relancée (délai doublé à chaque fois, jusqu'à 10 min).
const PUBLISH_STUCK: Duration = Duration::from_secs(60);

const PUBLISH_IN_USE: Duration = Duration::from_secs(300);

struct Launch {
    /// Injoignable depuis.
    down: Option<Instant>,
    patience: Duration,
}

/// Met les adresses Tor en ligne peu à peu, puis les surveille jusqu'à la fermeture.
fn publish_by_turns(sh: &Arc<Shared>, paths: &Paths, t: &Tor) {
    let mut launches: HashMap<String, Launch> = HashMap::new();
    while !sh.closed.load(Ordering::SeqCst) {
        if paths.again.swap(false, Ordering::SeqCst) {
            sync_iroh(sh, paths);
        }
        let wanted = wanted_ids(sh);
        let names: HashSet<String> = wanted.iter().map(|i| i.me.clone()).collect();
        t.keep_only(&names);
        launches.retain(|me, _| names.contains(me));
        if !t.is_connected() {
            // Pas de réseau : les adresses n'y sont pour rien.
            launches.values_mut().for_each(|l| l.down = l.down.map(|_| Instant::now()));
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        for (me, l) in &mut launches {
            // Relancer coupe la conversation en cours : on attend alors plus longtemps.
            let in_use = || sh.peers.lock().unwrap().values().any(|p| p.me == *me);
            if t.is_reachable(me) {
                *l = Launch { down: None, patience: PUBLISH_STUCK };
            } else if l.down.get_or_insert_with(Instant::now).elapsed() > l.patience.max(if in_use() { PUBLISH_IN_USE } else { l.patience }) {
                t.unpublish(me);
                *l = Launch { down: None, patience: (l.patience * 2).min(RETRY_MAX) };
            }
        }
        let starting = launches.values().filter(|l| l.down.is_some_and(|d| d.elapsed() < PUBLISH_PATIENCE)).count();
        match wanted.iter().find(|i| !t.is_published(&i.me)) {
            Some(next) if starting < PUBLISH_AT_ONCE => {
                if let Err(e) = t.publish(next, acceptor(sh, Via::Tor, next)) {
                    sh.emit(NetEvent::Info(format!("Adresse Tor indisponible : {e}")));
                    std::thread::sleep(Duration::from_secs(10));
                }
                let l = launches.entry(next.me.clone()).or_insert(Launch { down: None, patience: PUBLISH_STUCK });
                l.down = Some(Instant::now());
            }
            Some(_) => std::thread::sleep(Duration::from_millis(250)),
            // Tout est lancé : simple surveillance, réactive aux nouveaux codes.
            None => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

fn sync_iroh(sh: &Arc<Shared>, paths: &Paths) {
    let wanted = wanted_ids(sh);
    let hide_ip = *paths.iroh.lock().unwrap();
    let on = hide_ip.is_some() && sh.allowed(Via::Direct);
    let gone: Vec<Arc<P2p>> = {
        let mut p = paths.p2p.lock().unwrap();
        let old: Vec<String> = p.keys().filter(|k| !on || !wanted.iter().any(|i| i.me == **k)).cloned().collect();
        old.iter().filter_map(|k| p.remove(k)).collect()
    };
    for p in gone {
        p.shutdown();
    }
    let Some(hide_ip) = hide_ip.filter(|_| on) else { return };
    for id in wanted.iter().take(MAX_IROH) {
        if paths.p2p.lock().unwrap().contains_key(&id.me) {
            continue;
        }
        match P2p::start(id.sk.to_bytes(), hide_ip, acceptor(sh, Via::Direct, id)) {
            Ok(p) => {
                let mut map = paths.p2p.lock().unwrap();
                // Le mode a pu changer pendant le démarrage.
                if sh.allowed(Via::Direct) {
                    map.insert(id.me.clone(), Arc::new(p));
                } else {
                    drop(map);
                    p.shutdown();
                    return;
                }
            }
            Err(e) => {
                sh.emit(NetEvent::Info(format!("Connexion rapide indisponible : {e}")));
                return;
            }
        }
    }
}

impl Net {
    /// `main` : l'identité présentée aux connexions par adresse ip:port.
    pub fn open(
        main: Arc<LocalId>,
        ctx: eframe::egui::Context,
        mailbox: Option<Arc<Mutex<Mailbox>>>,
        routes: Routes,
        ids: Vec<IdSpec>,
    ) -> (Net, Receiver<NetEvent>) {
        let (tx, rx) = channel();
        let sh = Arc::new(Shared {
            peers: Arc::new(Mutex::new(HashMap::new())),
            main,
            ids: Mutex::new(HashMap::new()),
            events: tx,
            ctx,
            mailbox,
            mail_peers: Mutex::new(HashMap::new()),
            fetching: Mutex::new(HashMap::new()),
            wanted_fetch: Mutex::new(HashSet::new()),
            sink: Arc::new(Mutex::new(None)),
            dialing: Mutex::new(HashSet::new()),
            retry: Mutex::new(HashMap::new()),
            proxy: Mutex::new(routes.proxy),
            tor_only: AtomicBool::new(routes.tor_only),
            closed: AtomicBool::new(false),
        });
        let mut error = None;
        let tor = routes.tor.and_then(|dir| match Tor::start(dir) {
            Ok(t) => Some(Arc::new(t)),
            Err(e) => {
                error = Some(format!("Tor : {e}"));
                None
            }
        });
        let paths = Paths { tor, p2p: Default::default(), iroh: Arc::new(Mutex::new(routes.iroh)), sync: Default::default(), again: Default::default() };
        let net = Net { sh: sh.clone(), paths, error, port: Default::default() };
        net.set_ids(ids);
        if let (Some(port), true) = (routes.listen, sh.allowed(Via::Inbound)) {
            net.listen(port);
        }
        (net, rx)
    }

    /// Déclare toutes les identités en service. Celles qui n'y sont plus disparaissent :
    /// leur adresse s'éteint et leurs connexions sont coupées.
    pub fn set_ids(&self, specs: Vec<IdSpec>) {
        {
            let mut peers = self.sh.peers.lock().unwrap();
            let mut ids = self.sh.ids.lock().unwrap();
            let mut next = HashMap::new();
            let mut fetch = HashSet::new();
            for s in specs {
                let me = s.id.me.clone();
                // Un code qui vient de servir ne redevient pas libre.
                let allow = match (ids.get(&me).map(|x| &x.allow), s.allow) {
                    (Some(used @ Allow::Only(_)), Allow::Invite) => used.clone(),
                    (_, a) => a,
                };
                if let Some(b) = s.fetch {
                    fetch.insert((me.clone(), b));
                }
                next.insert(me, Slot { id: s.id, allow, publish: s.publish });
            }
            *ids = next;
            peers.retain(|k, p| match ids.get(&p.me).map(|s| &s.allow) {
                Some(Allow::Only(set)) => set.contains(k),
                Some(_) => true,
                None => false,
            });
            self.sh.mail_peers.lock().unwrap().retain(|_, p| ids.contains_key(&p.me));
            for (k, s) in self.sh.fetching.lock().unwrap().iter() {
                if let (false, Some(s)) = (fetch.contains(k), s) {
                    s.close();
                }
            }
            *self.sh.wanted_fetch.lock().unwrap() = fetch;
        }
        self.sync_in_background();
    }

    fn sync_in_background(&self) {
        self.paths.again.store(true, Ordering::SeqCst);
        let (sh, paths) = (self.sh.clone(), self.paths.clone());
        std::thread::spawn(move || sync_paths(&sh, &paths));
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
            self.sh.emit(NetEvent::Info("Impossible d'ouvrir un port d'écoute.".into()));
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
                            std::thread::spawn(move || {
                                let me = sh.main.clone();
                                run_conn(Box::new(s), from.to_string(), sh, Via::Inbound, false, me)
                            });
                        }
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(150)),
                }
            }
            *slot.lock().unwrap() = None;
        });
    }

    #[cfg(test)]
    fn port(&self) -> Option<u16> {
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
        *self.paths.iroh.lock().unwrap() = iroh;
        self.sync_in_background();
    }

    /// Coupe iroh et toutes les connexions qui ne sont plus permises.
    fn close_direct(&self) {
        self.sh.cut_forbidden();
        let all: Vec<Arc<P2p>> = self.paths.p2p.lock().unwrap().drain().map(|(_, p)| p).collect();
        // L'arrêt peut prendre 2 s : hors du fil de l'interface.
        std::thread::spawn(move || all.iter().for_each(|p| p.shutdown()));
    }

    pub fn tor_status(&self) -> TorStatus {
        match &self.paths.tor {
            Some(t) => t.status(),
            None => TorStatus::Failed(self.error.clone().unwrap_or_else(|| "Tor n'a pas démarré".into())),
        }
    }

    /// Cette identité est-elle déjà joignable par Tor ?
    pub fn is_reachable(&self, me: &str) -> bool {
        self.paths.tor.as_ref().is_some_and(|t| t.is_reachable(me))
    }

    /// Se connecte, sous l'identité `me`, à un code ami (clé) ou à une adresse hôte:port.
    /// `quiet` : pas de message d'erreur (reconnexions automatiques).
    pub fn connect(&self, me: &Arc<LocalId>, addr: String, quiet: bool) {
        let addr = addr.trim().to_lowercase();
        if addr.is_empty() || self.sh.peers.lock().unwrap().contains_key(&addr) {
            return;
        }
        if quiet && self.sh.must_wait(&addr) {
            return;
        }
        if !self.sh.dialing.lock().unwrap().insert(addr.clone()) {
            return;
        }
        let (sh, paths, me) = (self.sh.clone(), self.paths.clone(), me.clone());
        std::thread::spawn(move || {
            let res = open_route(&me.me, &addr, &sh, &paths);
            sh.dialing.lock().unwrap().remove(&addr);
            match res {
                // Le mode a pu changer pendant la tentative.
                Ok((s, via)) if sh.allowed(via) => {
                    sh.retry.lock().unwrap().remove(&addr);
                    run_conn(s, addr, sh, via, true, me)
                }
                Ok(_) => {}
                Err(e) => {
                    sh.failed(&addr);
                    if !quiet {
                        let who = if is_key(&addr) { "ce contact".to_string() } else { addr.clone() };
                        sh.emit(NetEvent::Info(format!("Connexion à {who} impossible : {e}")));
                    }
                }
            }
        });
    }

    /// Relance les relèves de courrier voulues qui ne sont pas en cours.
    pub fn fetch_mail(&self) {
        let wanted: Vec<(String, String)> = self.sh.wanted_fetch.lock().unwrap().iter().cloned().collect();
        for job in wanted {
            let tag = format!("{}@{}", job.0, job.1);
            let Some(id) = self.sh.ids.lock().unwrap().get(&job.0).map(|s| s.id.clone()) else { continue };
            if self.sh.must_wait(&tag) {
                continue;
            }
            {
                let mut f = self.sh.fetching.lock().unwrap();
                if f.contains_key(&job) {
                    continue;
                }
                f.insert(job.clone(), None);
            }
            let (sh, paths) = (self.sh.clone(), self.paths.clone());
            std::thread::spawn(move || {
                let t0 = Instant::now();
                let _ = fetch_loop(&sh, &paths, &id, &job);
                sh.fetching.lock().unwrap().remove(&job);
                if t0.elapsed() < Duration::from_secs(60) {
                    sh.failed(&tag);
                } else {
                    sh.retry.lock().unwrap().remove(&tag);
                }
            });
        }
    }

    /// Dépose une enveloppe dans la première boîte qui l'accepte, sous une identité jetable :
    /// la boîte ne sait pas qui écrit. Résultat : `NetEvent::Deposited`.
    pub fn deposit(&self, boxes: Vec<String>, to: String, blob: String, token: String) {
        let (sh, paths) = (self.sh.clone(), self.paths.clone());
        std::thread::spawn(move || {
            let ok = boxes.iter().any(|code| {
                let wire = Wire::Deposit { to: to.clone(), blob: blob.clone() };
                matches!(ask(&sh, &paths, code, wire), Some(Wire::Stored { ok: true }))
            });
            sh.emit(NetEvent::Deposited { token, ok });
        });
    }

    /// Demande à une boîte autonome une adresse réservée à une seule relation.
    /// Résultat : `NetEvent::BoxAddr`.
    pub fn new_box_addr(&self, relay: String, me: String) {
        let (sh, paths) = (self.sh.clone(), self.paths.clone());
        std::thread::spawn(move || {
            let addr = match ask(&sh, &paths, &relay, Wire::BoxNew) {
                Some(Wire::BoxAddr { code }) if is_key(&code) => Some(code),
                _ => None,
            };
            sh.emit(NetEvent::BoxAddr { relay, me, addr });
        });
    }

    /// Un code ami peut-il servir à se connecter ?
    pub fn reaches_codes(&self) -> bool {
        self.paths.tor.is_some() || !self.paths.p2p.lock().unwrap().is_empty()
    }

    /// Change le proxy. S'il vient d'être activé, tout ce qui passait en direct est coupé.
    pub fn set_proxy(&self, proxy: &str) {
        *self.sh.proxy.lock().unwrap() = proxy.to_string();
        if self.sh.uses_proxy() {
            self.close_direct();
        }
    }

    pub fn shutdown(&self) {
        self.sh.closed.store(true, Ordering::SeqCst);
        self.disconnect_all();
        self.sh.mail_peers.lock().unwrap().clear();
        self.sh.wanted_fetch.lock().unwrap().clear();
        for s in self.sh.fetching.lock().unwrap().values().flatten() {
            s.close();
        }
        let all: Vec<Arc<P2p>> = self.paths.p2p.lock().unwrap().drain().map(|(_, p)| p).collect();
        let stops: Vec<_> = all.into_iter().map(|p| std::thread::spawn(move || p.shutdown())).collect();
        for s in stops {
            let _ = s.join();
        }
        if let Some(t) = &self.paths.tor {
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

/// Ouvre un flux vers `addr`, sous l'identité `me`, par le premier chemin permis.
fn open_route(me: &str, addr: &str, sh: &Shared, paths: &Paths) -> Result<(Box<dyn Duplex>, Via), String> {
    let by_tor = |r: Result<crate::p2p::LocalStream, String>| r.map(|s| (Box::new(s) as Box<dyn Duplex>, Via::Tor));
    let tor = || paths.tor.as_deref().ok_or("Tor n'a pas démarré");
    if is_key(addr) {
        let p2p = paths.p2p.lock().unwrap().get(me).cloned();
        if let (Some(p), true) = (p2p, sh.allowed(Via::Direct)) {
            if let Ok(s) = p.dial(addr) {
                return Ok((Box::new(s), Via::Direct));
            }
        }
        #[cfg(test)]
        if let (None, Some(s)) = (&paths.tor, fake_tor::dial(addr)) {
            return Ok((Box::new(s), Via::Tor));
        }
        // Le contact n'utilise peut-être que Tor.
        return by_tor(tor()?.dial_key(me, addr));
    }
    if sh.tor_only.load(Ordering::SeqCst) {
        return by_tor(tor()?.dial_addr(me, addr));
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
fn handshake(s: &mut dyn Duplex, me: &LocalId) -> io::Result<(String, Vec<u8>, Sealer, Sealer)> {
    let (ident, dsa) = (&me.sk, &me.dsa);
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

/// Délai pour qu'une connexion croisée remplace celle qui vient de se fermer.
const CROSSED_GRACE: Duration = Duration::from_secs(10);

/// Deux connexions avec la même personne (chacun a appelé l'autre) : les deux côtés
/// gardent celle ouverte par la plus petite clé, sinon chacun couperait celle de l'autre.
fn keep_new(me: &str, peer: &str, old_dialed: bool, new_dialed: bool) -> bool {
    old_dialed == new_dialed || new_dialed == (me < peer)
}

/// Fil d'écriture : chiffre et envoie, avec un signe de vie régulier.
/// Lâcher l'expéditeur ferme la connexion.
fn spawn_writer(mut ws: Box<dyn Duplex>, mut sealer: Sealer, rx: Receiver<Wire>) {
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
}

fn read_wire(s: &mut dyn Duplex, opener: &mut Sealer) -> Option<(usize, Option<Wire>)> {
    let f = read_frame(s).ok()?;
    let pt = opener.open(&f)?;
    Some((f.len(), serde_json::from_slice::<Wire>(&pt).ok()))
}

/// Ouvre une connexion chiffrée vers une boîte aux lettres.
fn open_box(sh: &Shared, paths: &Paths, me: &LocalId, code: &str) -> Option<(Box<dyn Duplex>, Sender<Wire>, Sealer)> {
    #[cfg(test)]
    let t0 = Instant::now();
    let route = open_route(&me.me, code, sh, paths);
    #[cfg(test)]
    if let Err(e) = &route {
        eprintln!("boîte injoignable en {:?} : {e}", t0.elapsed());
    }
    let (mut s, via) = route.ok()?;
    let _ = s.read_timeout(Some(Duration::from_secs(60)));
    let hs = handshake(s.as_mut(), me);
    #[cfg(test)]
    if let Err(e) = &hs {
        eprintln!("poignée de main avec la boîte ratée en {:?} : {e}", t0.elapsed());
    }
    let (key, _, sealer, opener) = hs.ok()?;
    if (is_key(code) && key != code) || !sh.allowed(via) {
        return None;
    }
    let (tx, rx) = channel();
    spawn_writer(s.clone_box().ok()?, sealer, rx);
    Some((s, tx, opener))
}

/// Pose une question à une boîte aux lettres, sous une identité jetable. Tor échoue parfois :
/// trois essais. Un dépôt en double est sans effet.
fn ask(sh: &Shared, paths: &Paths, code: &str, wire: Wire) -> Option<Wire> {
    (0..3).find_map(|i| {
        if i > 0 {
            std::thread::sleep(Duration::from_secs(4));
        }
        if sh.closed.load(Ordering::SeqCst) {
            return None;
        }
        ask_once(sh, paths, code, wire.clone())
    })
}

fn ask_once(sh: &Shared, paths: &Paths, code: &str, wire: Wire) -> Option<Wire> {
    let (mut s, tx, mut opener) = open_box(sh, paths, &LocalId::random(), code)?;
    tx.send(wire).ok()?;
    let end = Instant::now() + Duration::from_secs(90);
    while Instant::now() < end {
        match read_wire(s.as_mut(), &mut opener)?.1 {
            Some(w @ (Wire::Stored { .. } | Wire::BoxAddr { .. })) => return Some(w),
            _ => {}
        }
    }
    None
}

/// Reste connecté à la boîte `job.1` et reçoit le courrier de l'identité `id`.
fn fetch_loop(sh: &Shared, paths: &Paths, id: &LocalId, job: &(String, String)) -> Option<()> {
    let (mut s, tx, mut opener) = open_box(sh, paths, id, &job.1)?;
    let _ = s.read_timeout(Some(SILENCE_MAX));
    sh.fetching.lock().unwrap().insert(job.clone(), Some(s.clone_box().ok()?));
    if !sh.wanted_fetch.lock().unwrap().contains(job) {
        return None;
    }
    tx.send(Wire::Fetch).ok()?;
    let mut flood = Flood::new();
    loop {
        let (len, w) = read_wire(s.as_mut(), &mut opener)?;
        if !flood.allow(len) {
            return None;
        }
        if let Some(Wire::Mail { blobs }) = w {
            let ids = blobs.iter().map(|b| blob_id(b)).collect();
            sh.emit(NetEvent::Mail { me: id.me.clone(), blobs });
            tx.send(Wire::MailAck { ids }).ok()?;
        }
    }
}

/// Sert quelqu'un qui n'est pas un contact : il peut déposer du courrier scellé ou relever le sien,
/// rien d'autre. L'interface n'en sait rien, et lui n'apprend rien sur moi.
fn serve_mail(mut s: Box<dyn Duplex>, key: String, me: String, via: Via, sealer: Sealer, mut opener: Sealer, sh: Arc<Shared>) {
    let _ = s.read_timeout(Some(SILENCE_MAX));
    let (tx, rx) = channel::<Wire>();
    let Ok(ws) = s.clone_box() else { return };
    spawn_writer(ws, sealer, rx);
    let id = CONN_ID.fetch_add(1, Ordering::Relaxed);
    let mut flood = Flood::new();
    while let Some((len, w)) = read_wire(s.as_mut(), &mut opener) {
        if !flood.allow(len) || !sh.allowed(via) {
            break;
        }
        match w {
            Some(Wire::Deposit { to, blob }) => {
                let ok = to != key && sh.store_mail(&to, blob);
                let _ = tx.send(Wire::Stored { ok });
            }
            Some(Wire::Fetch) => {
                let p = MailPeer { id, tx: tx.clone(), me: me.clone(), via };
                sh.mail_peers.lock().unwrap().insert(key.clone(), p);
                sh.hand_over(&key, &tx);
            }
            Some(Wire::MailAck { ids }) => sh.mail_received(&key, &ids),
            _ => {}
        }
        if !sh.ids.lock().unwrap().contains_key(&me) {
            break;
        }
    }
    let mut m = sh.mail_peers.lock().unwrap();
    if m.get(&key).is_some_and(|p| p.id == id) {
        m.remove(&key);
    }
}

fn run_conn(mut s: Box<dyn Duplex>, addr: String, sh: Arc<Shared>, via: Via, dialed: bool, me: Arc<LocalId>) {
    let _ = s.read_timeout(Some(Duration::from_secs(60)));
    let (key, peer_vk, sealer, mut opener) = match handshake(s.as_mut(), &me) {
        Ok(v) => v,
        Err(e) => {
            sh.emit(NetEvent::Info(format!("Poignée de main refusée : {e}")));
            return;
        }
    };
    if dialed && is_key(&addr) && key != addr {
        sh.emit(NetEvent::Info("Connexion refusée : ce n'est pas la personne attendue.".into()));
        return;
    }
    let (tx, rx) = channel::<Wire>();
    let conn_id = CONN_ID.fetch_add(1, Ordering::Relaxed);
    let full = {
        let mut p = sh.peers.lock().unwrap();
        // Vérifié sous le verrou : activer le mode anonyme ne laisse passer aucune connexion en cours.
        if !sh.allowed(via) {
            return;
        }
        let mut ids = sh.ids.lock().unwrap();
        // Mes identités ne se parlent pas entre elles, et une personne connue sous l'une
        // d'elles ne peut pas se présenter à une autre.
        let elsewhere = ids.contains_key(&key)
            || ids.iter().any(|(m, x)| *m != me.me && matches!(&x.allow, Allow::Only(k) if k.contains(&key)))
            || p.get(&key).is_some_and(|old| old.me != me.me);
        let Some(slot) = ids.get_mut(&me.me).filter(|_| !elsewhere) else { return };
        let full = dialed
            || match &slot.allow {
                Allow::Open => true,
                Allow::Invite => {
                    slot.allow = Allow::Only([key.clone()].into());
                    true
                }
                Allow::Only(k) => k.contains(&key),
                Allow::Mail => false,
            };
        if full {
            if p.get(&key).is_some_and(|old| !keep_new(&me.me, &key, old.dialed, dialed)) {
                return;
            }
            p.insert(key.clone(), Peer { id: conn_id, tx: tx.clone(), via, dialed, me: me.me.clone() });
        }
        full
    };
    if !full {
        if sh.mailbox.is_some() {
            serve_mail(s, key, me.me.clone(), via, sealer, opener, sh);
        }
        return;
    }
    let _ = s.read_timeout(Some(SILENCE_MAX));
    let Ok(ws) = s.clone_box() else { return };
    // Seul `peers` garde l'expéditeur : l'en retirer ferme la connexion.
    drop(tx);
    spawn_writer(ws, sealer, rx);
    sh.retry.lock().unwrap().remove(&key);
    let opened = Instant::now();
    sh.emit(NetEvent::Connected { me: me.me.clone(), key: key.clone(), addr, pq: peer_vk });
    let reply = |w: Wire| {
        if let Some(p) = sh.peers.lock().unwrap().get(&key) {
            let _ = p.tx.send(w);
        }
    };
    // Protection contre l'inondation : un pair qui envoie trop (trames ou octets) est coupé.
    let mut flood = Flood::new();
    while let Some((len, wire)) = read_wire(s.as_mut(), &mut opener) {
        if !flood.allow(len) {
            sh.emit(NetEvent::Info(format!(
                "Connexion coupée : {} envoyait beaucoup trop de données (protection contre l'inondation).",
                crypto::fingerprint(&key)
            )));
            break;
        }
        match wire {
            None | Some(Wire::Ping) => {}
            Some(Wire::Audio { room, seq, data }) => {
                if let Some(f) = sh.sink.lock().unwrap().as_ref() {
                    f(&key, &room, seq, &data);
                }
            }
            Some(Wire::Deposit { to, blob }) => {
                if to != key {
                    let ok = sh.store_mail(&to, blob);
                    reply(Wire::Stored { ok });
                }
            }
            Some(Wire::Fetch) => {
                let tx = sh.peers.lock().unwrap().get(&key).map(|p| p.tx.clone());
                if let Some(tx) = tx {
                    sh.hand_over(&key, &tx);
                }
            }
            Some(Wire::MailAck { ids }) => sh.mail_received(&key, &ids),
            Some(Wire::Mail { blobs }) => {
                let ids = blobs.iter().map(|b| blob_id(b)).collect();
                sh.emit(NetEvent::Mail { me: me.me.clone(), blobs });
                reply(Wire::MailAck { ids });
            }
            Some(wire) => sh.emit(NetEvent::Wire { key: key.clone(), wire }),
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
                sh.emit(NetEvent::Disconnected { key });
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
    sh.emit(NetEvent::Disconnected { key });
}

/// Faux réseau Tor en mémoire, pour les tests : chaque adresse mène à son propriétaire.
#[cfg(test)]
mod fake_tor {
    use super::*;
    type Book = Mutex<HashMap<String, (std::sync::Weak<Shared>, crate::p2p::OnConn)>>;
    static BOOK: std::sync::OnceLock<Book> = std::sync::OnceLock::new();

    pub fn publish(sh: &Arc<Shared>, ids: &[Arc<LocalId>]) {
        let mut b = BOOK.get_or_init(Default::default).lock().unwrap();
        b.retain(|_, (w, _)| !std::ptr::eq(w.as_ptr(), Arc::as_ptr(sh)));
        for id in ids {
            b.insert(id.me.clone(), (Arc::downgrade(sh), acceptor(sh, Via::Tor, id)));
        }
    }

    pub fn dial(key: &str) -> Option<crate::p2p::LocalStream> {
        let on_conn = {
            let b = BOOK.get()?.lock().unwrap();
            let (sh, f) = b.get(key)?;
            if sh.upgrade()?.closed.load(Ordering::SeqCst) {
                return None;
            }
            f.clone()
        };
        let (mine, theirs) = crate::p2p::local_pair().ok()?;
        std::thread::spawn(move || on_conn(theirs, String::new()));
        Some(mine)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    /// Une seule identité, ouverte à tous.
    fn open_one(
        ident: SigningKey,
        ctx: eframe::egui::Context,
        mailbox: Option<Arc<Mutex<Mailbox>>>,
        routes: Routes,
    ) -> (Net, Receiver<NetEvent>) {
        let id = LocalId::new(ident);
        let n = Net::open(id.clone(), ctx, mailbox, routes, vec![spec(&id, Allow::Open)]);
        n.0.settle();
        n
    }

    fn spec(id: &Arc<LocalId>, allow: Allow) -> IdSpec {
        IdSpec { id: id.clone(), allow, publish: true, fetch: None }
    }

    impl Net {
        /// Attend la fin de la mise à jour des adresses.
        fn settle(&self) {
            // Avec Tor, la mise en ligne continue en arrière-plan : inutile de l'attendre.
            while self.paths.tor.is_none() && (self.paths.again.load(Ordering::SeqCst) || self.paths.sync.try_lock().is_err()) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        fn iroh_on(&self) -> bool {
            !self.paths.p2p.lock().unwrap().is_empty()
        }
        fn dial_main(&self, addr: String, quiet: bool) {
            self.connect(&self.sh.main.clone(), addr, quiet);
        }
    }

    /// Sans Tor, comme avant.
    fn start(
        ident: SigningKey,
        ctx: eframe::egui::Context,
        listen: Option<u16>,
        proxy: String,
        mailbox: Option<Arc<Mutex<Mailbox>>>,
        iroh: Option<bool>,
    ) -> (Net, Receiver<NetEvent>) {
        open_one(ident, ctx, mailbox, Routes { listen, proxy, iroh, tor: None, tor_only: false })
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
        na.dial_main(crypto::public_hex(&b), false);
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
        assert!(!n.iroh_on());
        n.dial_main(crypto::public_hex(&crypto::new_identity()), false);
        assert!(info(&rx).contains("impossible"));
        n.dial_main("exemple.onion:47800".into(), false);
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
        b.dial_main(format!("127.0.0.1:{}", a.port().unwrap()), false);
        wait(&brx, |e| matches!(e, NetEvent::Connected { .. }).then_some(()));
        b.set_proxy("127.0.0.1:9050");
        wait(&brx, |e| matches!(e, NetEvent::Disconnected { .. }).then_some(()));
    }

    /// Même chose pour iroh déjà démarré (demande internet).
    #[test]
    #[ignore]
    fn enabling_proxy_stops_p2p() {
        let (n, rx) = start(crypto::new_identity(), Default::default(), None, String::new(), None, Some(true));
        assert!(n.iroh_on());
        n.set_proxy("127.0.0.1:9050");
        assert!(!n.iroh_on());
        n.dial_main(crypto::public_hex(&crypto::new_identity()), false);
        assert!(info(&rx).contains("impossible"));
    }

    /// Mode anonyme : aucun port, pas d'iroh, et le repasser ferme tout ce qui est direct.
    #[test]
    fn anonymous_mode_closes_everything_else() {
        let ctx = eframe::egui::Context::default();
        let (a, _arx) = start(crypto::new_identity(), ctx.clone(), Some(48690), String::new(), None, None);
        let routes = Routes { listen: Some(48720), proxy: String::new(), iroh: Some(true), tor: None, tor_only: true };
        let (b, brx) = open_one(crypto::new_identity(), ctx, None, routes);
        assert!(b.port().is_none() && !b.iroh_on());
        // Sans Tor disponible : refus, jamais de repli en direct.
        let addr = format!("127.0.0.1:{}", a.port().unwrap());
        b.dial_main(addr.clone(), false);
        assert!(info(&brx).contains("impossible"));
        b.set_tor_only(false, None, Some(48720));
        let port = b.port().unwrap();
        b.dial_main(addr, false);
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
        a.dial_main(format!("127.0.0.1:{}", b.port().unwrap()), true);
        b.dial_main(format!("127.0.0.1:{}", a.port().unwrap()), true);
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
        let (a, arx) = open_one(x, ctx.clone(), None, routes());
        let (b, brx) = open_one(y, ctx, None, routes());
        assert!(a.error.is_none() && b.error.is_none(), "{:?} {:?}", a.error, b.error);
        while b.tor_status() != TorStatus::Ready || a.tor_status() != TorStatus::Ready {
            assert!(t0.elapsed() < Duration::from_secs(240), "{:?} {:?}", a.tor_status(), b.tor_status());
            std::thread::sleep(Duration::from_millis(300));
        }
        eprintln!("joignables par Tor en {:?}", t0.elapsed());
        let t1 = Instant::now();
        // Comme dans l'app : on insiste tant que l'annuaire onion n'est pas à jour.
        let key = loop {
            a.dial_main(yk.clone(), false);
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

    /// Vrai réseau Tor : huit identités sur un seul programme, chacune avec son adresse, et du courrier
    /// déposé sous une identité jetable puis relevé (demande internet).
    #[test]
    #[ignore]
    fn tor_many_identities() {
                let ctx = eframe::egui::Context::default();
        let routes = || Routes { listen: None, proxy: String::new(), iroh: None, tor: Some(TorDir::Temporary), tor_only: true };
        let ids: Vec<_> = (0..8).map(|_| LocalId::random()).collect();
        let guests: Vec<_> = (0..8).map(|_| LocalId::random()).collect();
        let only = |k: &LocalId| Allow::Only([k.me.clone()].into());
        let t0 = Instant::now();
        let mb = Arc::new(Mutex::new(Mailbox::default()));
        let mut specs = vec![spec(&ids[0], Allow::Invite)];
        specs.extend((1..8).map(|i| spec(&ids[i], only(&guests[i]))));
        let (host, hrx) = Net::open(LocalId::random(), ctx.clone(), Some(mb), routes(), specs);
        // Les invités appellent, chacun sous sa propre identité, sans être joignables eux-mêmes.
        let silent = |i: usize| IdSpec { publish: false, ..spec(&guests[i], only(&ids[i])) };
        let (guest, grx) = Net::open(LocalId::random(), ctx, None, routes(), (0..8).map(silent).collect());
        let mut done = HashSet::new();
        while done.len() < 8 {
            assert!(t0.elapsed() < Duration::from_secs(300), "{} sur 8 : {:#?}", done.len(), host.paths.tor.as_ref().unwrap().states());
            for i in (0..8).filter(|i| !done.contains(i)) {
                guest.connect(&guests[i], ids[i].me.clone(), false);
            }
            let end = Instant::now() + Duration::from_secs(4);
            while Instant::now() < end {
                if let Ok(NetEvent::Connected { me, key, .. }) = grx.recv_timeout(Duration::from_millis(100)) {
                    let i = guests.iter().position(|g| g.me == me).unwrap();
                    assert_eq!(key, ids[i].me);
                    done.insert(i);
                    eprintln!("{} identité(s) jointe(s) après {:?}", done.len(), t0.elapsed());
                }
            }
        }
        for _ in 0..8 {
            let (me, key) = wait_for(&hrx, 30, |e| match e {
                NetEvent::Connected { me, key, .. } => Some((me, key)),
                _ => None,
            });
            assert_eq!(ids.iter().position(|x| x.me == me), guests.iter().position(|x| x.me == key));
        }
        // Lettre pour `u`, une identité que la boîte n'a jamais vue.
        let u = &LocalId::random();
        let t2 = Instant::now();
        guest.deposit(vec![ids[1].me.clone()], u.me.clone(), "enveloppe".into(), "x".into());
        assert!(wait_for(&grx, 150, |e| match e {
            NetEvent::Deposited { ok, .. } => Some(ok),
            _ => None,
        }));
        eprintln!("lettre déposée par Tor en {:?}", t2.elapsed());
        let t3 = Instant::now();
        let mut s = spec(u, Allow::Mail);
        s.fetch = Some(ids[1].me.clone());
        s.publish = false;
        guest.set_ids(vec![s]);
        // Comme dans l'app : on relance régulièrement.
        let got = loop {
            assert!(t3.elapsed() < Duration::from_secs(200), "lettre jamais relevée : {:?}", host.paths.tor.as_ref().unwrap().states());
            guest.fetch_mail();
            if let Ok(NetEvent::Mail { me, blobs }) = grx.recv_timeout(Duration::from_secs(1)) {
                break (me, blobs);
            }
        };
        assert_eq!(got, (u.me.clone(), vec!["enveloppe".to_string()]));
        eprintln!("lettre relevée par Tor en {:?}", t3.elapsed());
        host.shutdown();
        guest.shutdown();
    }

    /// Boîte autonome lancée à part (`VOILE_BOITE` = son code) : adresse réservée, dépôt, relève par Tor.
    #[test]
    #[ignore]
    fn standalone_box_over_tor() {
        let Ok(relay) = std::env::var("VOILE_BOITE") else { return };
        let routes = Routes { listen: None, proxy: String::new(), iroh: None, tor: Some(TorDir::Temporary), tor_only: true };
        let u = LocalId::random();
        let (n, rx) = Net::open(LocalId::random(), Default::default(), None, routes, vec![]);
        let t0 = Instant::now();
        let late = || assert!(t0.elapsed() < Duration::from_secs(280), "délai dépassé");
        let addr = loop {
            late();
            n.new_box_addr(relay.clone(), u.me.clone());
            let a = wait_for(&rx, 280, |e| match e {
                NetEvent::BoxAddr { addr, .. } => Some(addr),
                _ => None,
            });
            if let Some(a) = a {
                break a;
            }
        };
        assert_ne!(addr, relay);
        eprintln!("adresse réservée en {:?}", t0.elapsed());
        loop {
            late();
            n.deposit(vec![addr.clone()], u.me.clone(), "enveloppe".into(), "x".into());
            if wait_for(&rx, 280, |e| match e {
                NetEvent::Deposited { ok, .. } => Some(ok),
                _ => None,
            }) {
                break;
            }
        }
        eprintln!("lettre déposée en {:?}", t0.elapsed());
        n.set_ids(vec![IdSpec { id: u.clone(), allow: Allow::Mail, publish: false, fetch: Some(addr) }]);
        loop {
            late();
            n.fetch_mail();
            if let Ok(NetEvent::Mail { blobs, .. }) = rx.recv_timeout(Duration::from_secs(1)) {
                assert_eq!(blobs, vec!["enveloppe".to_string()]);
                break;
            }
        }
        eprintln!("lettre relevée en {:?}", t0.elapsed());
        n.shutdown();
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
        na.dial_main(addr.clone(), false);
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
        nb.dial_main(addr, false);
        let rk = wait(&brx, |e| match e {
            NetEvent::Connected { key, .. } => Some(key),
            _ => None,
        });
        nb.send(&rk, Wire::Fetch);
        let blobs = wait(&brx, |e| match e {
            NetEvent::Mail { blobs, .. } => Some(blobs),
            _ => None,
        });
        let a_vk = a_dsa.vk().to_vec();
        let (from, _, json) = crate::mailbox::open(&b, &crate::pq::identity_dk(&b), &blobs[0], &|_| Some(a_vk.clone())).unwrap();
        // Avec une autre clé ML-DSA épinglée pour l'expéditeur, l'enveloppe est refusée.
        let other = pq::Dsa::from_identity(&crypto::new_identity()).vk().to_vec();
        assert!(crate::mailbox::open(&b, &crate::pq::identity_dk(&b), &blobs[0], &|_| Some(other.clone())).is_none());
        assert_eq!(from, crypto::public_hex(&a));
        assert!(json.contains("coucou"));
        // Réception confirmée : la boîte efface l'enveloppe.
        let end = Instant::now() + Duration::from_secs(5);
        while relay.mailbox_stats().0 > 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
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
        let (a, b) = (LocalId::new(a), LocalId::new(b));
        let b_vk = b.dsa.vk().to_vec();
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let (peer, vk, mut tx, _rx) = handshake(&mut s as &mut dyn Duplex, &b).unwrap();
            assert_eq!(peer, a_pub);
            assert_eq!(vk.len(), pq::VK_LEN);
            let ct = tx.seal(b"secret");
            s.write_all(&(ct.len() as u32).to_be_bytes()).unwrap();
            s.write_all(&ct).unwrap();
        });
        let mut s = TcpStream::connect(addr).unwrap();
        let (peer, vk, _tx, mut rx) = handshake(&mut s as &mut dyn Duplex, &a).unwrap();
        assert_eq!(vk, b_vk);
        assert_eq!(peer, b_pub);
        let f = read_frame(&mut s as &mut dyn Read).unwrap();
        assert_eq!(rx.open(&f).unwrap(), b"secret");
        t.join().unwrap();
    }
}
