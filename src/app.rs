//! Interface : barre des espaces, salons, messages, membres, amis, réglages.

use crate::audio::Voice;
use crate::crypto;
use crate::guard;
use crate::mailbox::{self, Mailbox};
use crate::pq;
use crate::media;
use crate::audio::{Player, Recorder};
use crate::store::Attachment;
use crate::net::{Net, NetEvent, Post, Routes, Wire};
use crate::tor::{TorDir, TorStatus};
use crate::video::{self, VideoSender};
use crate::store::{self, Channel, Contact, Message, Profile, Settings, Space};
use base64::Engine;
use eframe::egui::{
    self, Align, Align2, Color32, ColorImage, FontId, Layout, RichText, Sense, Stroke, Vec2,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};

const RAIL: Color32 = Color32::from_rgb(0x1E, 0x1F, 0x22);
const SIDEBAR: Color32 = Color32::from_rgb(0x2B, 0x2D, 0x31);
const MAIN: Color32 = Color32::from_rgb(0x31, 0x33, 0x38);
const INPUT: Color32 = Color32::from_rgb(0x38, 0x3A, 0x40);
const HOVER: Color32 = Color32::from_rgb(0x35, 0x37, 0x3C);
const SELECTED: Color32 = Color32::from_rgb(0x40, 0x42, 0x49);
const USERBAR: Color32 = Color32::from_rgb(0x23, 0x24, 0x28);
const TEXT: Color32 = Color32::from_rgb(0xDB, 0xDE, 0xE1);
const MUTED: Color32 = Color32::from_rgb(0x94, 0x9B, 0xA4);
/// Texte d'exemple des champs vides (plus discret que le texte tapé).
const HINT: Color32 = Color32::from_rgb(0x6D, 0x6F, 0x78);
const ACCENT: Color32 = Color32::from_rgb(0x6A, 0x5A, 0xE0);
const GREEN: Color32 = Color32::from_rgb(0x23, 0xA5, 0x5A);
const RED: Color32 = Color32::from_rgb(0xDA, 0x37, 0x3C);
const PALETTE: [Color32; 6] = [
    Color32::from_rgb(0x6A, 0x5A, 0xE0),
    Color32::from_rgb(0x2D, 0x9C, 0xDB),
    Color32::from_rgb(0x23, 0xA5, 0x5A),
    Color32::from_rgb(0xF0, 0xB2, 0x32),
    Color32::from_rgb(0xE6, 0x7E, 0x22),
    Color32::from_rgb(0xD6, 0x4A, 0x8B),
];

fn now() -> i64 {
    chrono::Local::now().timestamp()
}

fn color_for(key: &str) -> Color32 {
    let h: usize = key.bytes().fold(7usize, |a, b| a.wrapping_mul(31).wrapping_add(b as usize));
    PALETTE[h % PALETTE.len()]
}

fn initials(name: &str) -> String {
    name.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into())
}

fn short_initials(name: &str) -> String {
    let parts: Vec<&str> = name.split_whitespace().collect();
    match parts.as_slice() {
        [a, b, ..] => format!("{}{}", initials(a), initials(b)),
        [a] => a.chars().take(2).collect(),
        _ => "?".into(),
    }
}

fn fmt_time(ts: i64) -> String {
    use chrono::TimeZone;
    match chrono::Local.timestamp_opt(ts, 0).single() {
        Some(t) => {
            let today = chrono::Local::now().date_naive();
            if t.date_naive() == today {
                format!("Aujourd'hui à {}", t.format("%H:%M"))
            } else {
                t.format("%d/%m/%Y %H:%M").to_string()
            }
        }
        None => String::new(),
    }
}

fn timer_label(secs: i64) -> &'static str {
    match secs {
        0 => "Désactivés",
        300 => "5 minutes",
        3600 => "1 heure",
        86400 => "24 heures",
        604800 => "7 jours",
        _ => "Personnalisé",
    }
}

pub fn random_pseudonym() -> String {
    const NAMES: [&str; 16] = [
        "Lynx", "Renard", "Hibou", "Loutre", "Corbeau", "Héron", "Martre", "Chouette", "Faucon",
        "Lièvre", "Blaireau", "Grive", "Belette", "Cerf", "Mésange", "Castor",
    ];
    let b = crypto::random_bytes::<2>();
    format!(
        "{}-{}",
        NAMES[b[0] as usize % NAMES.len()],
        crypto::hex(&b[1..]).to_uppercase()
    )
}

#[derive(Serialize, Deserialize)]
struct Invite {
    v: u8,
    id: String,
    name: String,
    owner: String,
    channels: Vec<String>,
    host: Option<String>,
}

const INVITE_PREFIX: &str = "voile:";

fn encode_invite(inv: &Invite) -> String {
    let json = serde_json::to_vec(inv).unwrap_or_default();
    format!(
        "{INVITE_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
    )
}

fn decode_invite(s: &str) -> Option<Invite> {
    let body = s.trim().strip_prefix(INVITE_PREFIX)?;
    let json = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(body).ok()?;
    serde_json::from_slice(&json).ok()
}

// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq)]
enum View {
    Home(Option<String>),
    Space(usize, usize),
}

#[derive(Clone, Copy, PartialEq)]
enum FriendsTab {
    Online,
    All,
    Add,
}

enum Modal {
    AddSpace,
    Invite(String),
    NewChannel,
    Settings,
    Verify(String),
    Panic,
    /// Ma carte de profil (menu du bas à gauche).
    Me,
    /// Modifier mon profil.
    EditProfile,
    /// Profil d'une autre personne.
    User(String),
    /// Image en grand : (id du message, image).
    Image(String, Attachment),
}

/// Passage automatique à « Inactif » (estimé : l'original lit le même compteur d'inactivité).
const AUTO_IDLE_SECS: f64 = 600.0;

/// Statuts de Discord : en ligne, inactif, ne pas déranger, invisible.
const STATUSES: [(&str, &str); 4] = [
    ("online", "En ligne"),
    ("idle", "Inactif"),
    ("dnd", "Ne pas déranger"),
    ("invisible", "Invisible"),
];

fn status_color(st: &str) -> Color32 {
    match st {
        "idle" => Color32::from_rgb(0xF0, 0xB2, 0x32),
        "dnd" => RED,
        "invisible" => MUTED,
        _ => GREEN,
    }
}

/// Garde la photo de profil d'une personne dans la mémoire de la fenêtre.
fn set_face(ctx: &egui::Context, key: &str, b64: &str) {
    let hid = egui::Id::new(("avh", key));
    let h = {
        use std::hash::{Hash, Hasher};
        let mut d = std::collections::hash_map::DefaultHasher::new();
        b64.hash(&mut d);
        d.finish()
    };
    if ctx.data(|d| d.get_temp::<u64>(hid)) == Some(h) {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(hid, h));
    let id = egui::Id::new(("av", key));
    match (!b64.is_empty()).then(|| media::decode_image(b64)).flatten() {
        Some(img) => {
            let tex = ctx.load_texture(format!("av-{key}"), img, egui::TextureOptions::LINEAR);
            ctx.data_mut(|d| d.insert_temp(id, tex));
        }
        None => ctx.data_mut(|d| d.remove::<egui::TextureHandle>(id)),
    }
}

fn set_status(ctx: &egui::Context, key: &str, st: &str) {
    ctx.data_mut(|d| d.insert_temp(egui::Id::new(("st", key)), st.to_string()));
}

struct PeerState {
    addr: String,
    name: String,
    tags: HashSet<String>,
    mailbox: bool,
    status: String,
}

/// Présence d'un pair dans un salon vocal : (micro coupé, sourdine).
type VoiceRooms = HashMap<String, HashMap<String, (bool, bool)>>;

fn dm_room(a: &str, b: &str) -> String {
    let (lo, hi) = if a < b { (a, b) } else { (b, a) };
    format!("dm:{lo}:{hi}")
}

fn space_room(space_id: &str) -> String {
    format!("sp:{space_id}")
}

pub struct Session {
    ident: SigningKey,
    me: String,
    p: Profile,
    vault: Option<([u8; 32], [u8; 16])>,
    net: Option<Net>,
    rx: Option<Receiver<NetEvent>>,
    online: HashMap<String, PeerState>,
    seen: HashSet<String>,
    view: View,
    input: String,
    modal: Option<Modal>,
    toast: Option<(String, f64)>,
    dirty: bool,
    last_save: f64,
    friends_tab: FriendsTab,
    add_addr: String,
    field: String,
    field2: String,
    demo: bool,
    fetched: HashSet<String>,
    voice: Option<Voice>,
    voice_rooms: VoiceRooms,
    self_mute: bool,
    self_deaf: bool,
    ctx: Option<egui::Context>,
    screen: Option<VideoSender>,
    camera: Option<VideoSender>,
    /// Vidéos reçues : (pair, type) → (texture, dernière image).
    videos: HashMap<(String, u8), (egui::TextureHandle, std::time::Instant)>,
    own_videos: HashMap<u8, egui::TextureHandle>,
    kem_dk: Option<pq::Dk>,
    kem_b64: String,
    /// Ma clé de signature post-quantique (ML-DSA-65), dérivée de l'identité.
    dsa: Arc<pq::Dsa>,
    /// Statut passé tout seul à « Inactif » (on revient « En ligne » au retour).
    auto_idled: bool,
    /// Verrouillé tout seul par inactivité.
    idle_locked: bool,
    /// Dernière action dans Voile (sert quand le système ne donne pas l'inactivité).
    last_input: std::time::Instant,
    last_reconnect: f64,
    /// Pièce jointe prête à partir avec le prochain message.
    attach: Option<Attachment>,
    recorder: Option<Recorder>,
    player: Option<(String, Player)>,
    media_tex: HashMap<String, egui::TextureHandle>,
    waves: HashMap<String, Vec<f32>>,
    bio_edit: String,
}

impl Session {
    fn new(
        ctx: &egui::Context,
        ident: SigningKey,
        p: Profile,
        vault: Option<([u8; 32], [u8; 16])>,
    ) -> Self {
        let me = crypto::public_hex(&ident);
        let listen = p.settings.listen.then_some(p.settings.port);
        let ident_for_kem = ident.clone();
        let mb = p.settings.serve_mailbox.then(|| Arc::new(Mutex::new(Mailbox::default())));
        let routes = Routes {
            listen,
            proxy: p.settings.proxy.clone(),
            iroh: Some(p.settings.hide_ip),
            tor: Some(if vault.is_some() { TorDir::Keep(store::tor_dir()) } else { TorDir::Temporary }),
            tor_only: p.settings.tor,
        };
        let (net, rx) = Net::open(ident.clone(), ctx.clone(), mb, routes);
        let p2p_error = net.error.clone();
        ctx.send_viewport_cmd(egui::ViewportCommand::ContentProtected(p.settings.screen_protect));
        let dsa = Arc::new(pq::Dsa::from_identity(&ident));
        let mut s = Self {
            ident,
            me,
            p,
            vault,
            net: Some(net),
            rx: Some(rx),
            online: HashMap::new(),
            seen: HashSet::new(),
            view: View::Home(None),
            input: String::new(),
            modal: None,
            toast: None,
            dirty: false,
            last_save: 0.0,
            friends_tab: FriendsTab::Online,
            add_addr: String::new(),
            field: String::new(),
            field2: String::new(),
            demo: false,
            fetched: HashSet::new(),
            voice: None,
            voice_rooms: HashMap::new(),
            self_mute: false,
            self_deaf: false,
            ctx: Some(ctx.clone()),
            screen: None,
            camera: None,
            videos: HashMap::new(),
            own_videos: HashMap::new(),
            kem_dk: Some(pq::identity_dk(&ident_for_kem)),
            kem_b64: base64::engine::general_purpose::STANDARD.encode(pq::identity_ek(&ident_for_kem)),
            dsa,
            auto_idled: false,
            idle_locked: false,
            last_input: std::time::Instant::now(),
            last_reconnect: 0.0,
            attach: None,
            recorder: None,
            player: None,
            media_tex: HashMap::new(),
            waves: HashMap::new(),
            bio_edit: String::new(),
        };
        set_face(ctx, &s.me, &s.p.avatar);
        set_status(ctx, &s.me, &s.p.status);
        for (k, c) in &s.p.cards {
            set_face(ctx, k, &c.avatar);
        }
        if !s.p.spaces.is_empty() {
            s.view = View::Space(0, 0);
        }
        // Reconnexion aux pairs connus et aux hôtes des espaces.
        let mut addrs: Vec<String> = s.p.contacts.iter().filter_map(|c| c.addr.clone()).collect();
        addrs.extend(s.p.spaces.iter().filter_map(|sp| sp.host.clone()));
        addrs.extend(s.p.settings.relays.iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()));
        addrs.sort();
        addrs.dedup();
        if let Some(n) = &s.net {
            for a in addrs {
                n.connect(a, true);
            }
        }
        if let Some(e) = p2p_error {
            s.toast(format!("Connexion indisponible : {e}"), ctx);
        }
        s.reconnect_all();
        s
    }

    /// Rejoint automatiquement contacts, membres des espaces et boîtes aux lettres hors ligne.
    fn reconnect_all(&mut self) {
        let Some(n) = &self.net else { return };
        if !n.reaches_codes() {
            return;
        }
        let mut keys: Vec<String> = self.p.contacts.iter().map(|c| c.key.clone()).collect();
        for sp in &self.p.spaces {
            keys.extend(sp.members.keys().cloned());
            keys.push(sp.owner.clone());
            keys.extend(sp.host.iter().filter(|h| crate::net::is_key(h)).cloned());
        }
        keys.extend(self.p.settings.relays.iter().map(|r| r.trim().to_lowercase()).filter(|r| crate::net::is_key(r)));
        keys.sort();
        keys.dedup();
        for k in keys.into_iter().filter(|k| *k != self.me && !self.online.contains_key(k) && !self.p.blocked.contains(k)).take(64) {
            n.connect(k, true);
        }
    }

    /// Données d'exemple, sans réseau ni disque (utilisé pour la capture d'écran).
    fn demo() -> Self {
        let ident = crypto::new_identity();
        let me = crypto::public_hex(&ident);
        let others: Vec<(String, &str)> = ["Renard-3A", "Hibou-C1", "Loutre-9F", "Héron-52", "Martre-0D"]
            .iter()
            .map(|n| (crypto::random_id() + &crypto::random_id(), *n))
            .collect();
        let t = now() - 3600;
        let mk = |k: &str, n: &str, text: &str, dt: i64, exp: bool| Message {
            id: crypto::random_id(),
            author: k.to_string(),
            author_name: n.to_string(),
            text: text.to_string(),
            ts: t + dt,
            expires: exp.then_some(now() + 86400),
            pending: false,
            via_mail: false,
            att: None,
        };
        let mut general = Channel::new("général");
        general.messages = vec![
            mk(&others[0].0, others[0].1, "Salut tout le monde ! L'espace est en place.", 0, false),
            mk(&others[0].0, others[0].1, "Personne n'a de compte ici : chacun a juste une clé générée sur son appareil.", 20, false),
            mk(&others[1].0, others[1].1, "Parfait. J'ai vérifié vos numéros de sécurité, tout correspond.", 400, false),
            mk(&me, "Lynx-7Q", "Je viens d'activer les messages éphémères pour 24 h sur ce salon.", 900, true),
            mk(&others[2].0, others[2].1, "Bonne idée. On prépare la réunion de jeudi ?", 1500, true),
            mk(&others[2].0, others[2].1, "Je propose 18 h, ordre du jour dans #projets.", 1530, true),
            mk(&others[3].0, others[3].1, "Ça me va. Je passerai par Tor ce soir, connexion un peu plus lente.", 2100, true),
        ];
        // Une image (dégradé généré) et un message vocal synthétique pour la démo.
        let img = image::DynamicImage::ImageRgb8(image::RgbImage::from_fn(640, 360, |x, y| {
            let v = ((x as f32 / 640.0) * 255.0) as u8;
            let w = ((y as f32 / 360.0) * 255.0) as u8;
            image::Rgb([40 + v / 2, 60 + w / 3, 160 + v / 3])
        }));
        if let Ok(att) = media::image_attachment(img, "plan-salle.png") {
            let mut m = mk(&others[1].0, others[1].1, "Voici le plan de la salle :", 2400, false);
            m.att = Some(att);
            general.messages.push(m);
        }
        let rate = crate::audio::RATE as f32;
        let voice: Vec<f32> = (0..(rate as usize * 7))
            .map(|i| {
                let t = i as f32 / rate;
                let env = (t * 3.1).sin().abs() * (1.0 - t / 7.0);
                0.4 * env * (t * 2.0 * std::f32::consts::PI * 220.0).sin()
            })
            .collect();
        let mut m = mk(&others[0].0, others[0].1, "", 2600, false);
        m.att = Some(media::voice_attachment(&voice));
        general.messages.push(m);
        let mut projets = Channel::new("projets");
        projets.unread = true;
        let mut members = std::collections::BTreeMap::new();
        members.insert(me.clone(), "Lynx-7Q".to_string());
        for (k, n) in &others {
            members.insert(k.clone(), n.to_string());
        }
        let space = Space {
            id: crypto::random_id(),
            name: "Atelier".into(),
            owner: others[0].0.clone(),
            channels: vec![general, projets, Channel::new("hors-sujet"), Channel::new("ressources")],
            members,
            host: None,
        };
        let space2 = Space {
            id: crypto::random_id(),
            name: "Club lecture".into(),
            owner: me.clone(),
            channels: vec![Channel::new("général")],
            members: Default::default(),
            host: None,
        };
        let contacts = others
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, (k, n))| Contact {
                key: k.clone(),
                name: n.to_string(),
                addr: None,
                verified: i < 2,
                dm: vec![],
                unread: i == 1,
            })
            .collect();
        let p = Profile {
            secret: String::new(),
            name: "Lynx-7Q".into(),
            contacts,
            spaces: vec![space, space2],
            settings: Settings { timer_secs: 86400, ..Settings::default() },
            kems: Default::default(),
            avatar: String::new(),
            bio: "Démo de Voile : tout est chiffré de bout en bout.".into(),
            status: "online".into(),
            banner: 0x5865F2,
            cards: Default::default(),
            dsas: Default::default(),
            dsa_ids: Default::default(),
            blocked: Default::default(),
        };
        let mut voice_rooms: VoiceRooms = HashMap::new();
        let mut in_voice = HashMap::new();
        in_voice.insert(others[1].0.clone(), (false, false));
        in_voice.insert(others[2].0.clone(), (true, false));
        voice_rooms.insert(space_room(&p.spaces[0].id), in_voice);
        let mut online = HashMap::new();
        for (k, n) in others.iter().take(3) {
            online.insert(
                k.clone(),
                PeerState { addr: String::new(), name: n.to_string(), tags: HashSet::new(), mailbox: true, status: "online".into() },
            );
        }
        let dsa = Arc::new(pq::Dsa::from_identity(&ident));
        Self {
            dsa,
            auto_idled: false,
            idle_locked: false,
            last_input: std::time::Instant::now(),
            ident,
            me,
            p,
            vault: None,
            net: None,
            rx: None,
            online,
            seen: HashSet::new(),
            view: View::Space(0, 0),
            input: String::new(),
            modal: None,
            toast: None,
            dirty: false,
            last_save: 0.0,
            friends_tab: FriendsTab::Online,
            add_addr: String::new(),
            field: String::new(),
            field2: String::new(),
            demo: true,
            fetched: HashSet::new(),
            voice: None,
            voice_rooms,
            self_mute: false,
            self_deaf: false,
            ctx: None,
            screen: None,
            camera: None,
            videos: HashMap::new(),
            own_videos: HashMap::new(),
            kem_dk: None,
            kem_b64: String::new(),
            last_reconnect: 0.0,
            attach: None,
            recorder: None,
            player: None,
            media_tex: HashMap::new(),
            waves: HashMap::new(),
            bio_edit: String::new(),
        }
    }

    /// Adresse mise dans les invitations : le code ami, que Tor sait toujours joindre.
    /// Jamais l'adresse IP. Hors mode anonyme, une adresse réglée à la main peut la remplacer.
    fn my_addr(&self) -> Option<String> {
        let manual = self.p.settings.public_addr.trim();
        if !self.p.settings.tor && !manual.is_empty() {
            return Some(manual.to_string());
        }
        Some(self.me.clone())
    }

    fn tor_status(&self) -> TorStatus {
        match &self.net {
            Some(n) => n.tor_status(),
            None => TorStatus::Ready,
        }
    }

    /// Active ou coupe le mode anonyme, sans redémarrer.
    fn set_tor(&mut self, on: bool, ctx: &egui::Context) {
        if on == self.p.settings.tor {
            return;
        }
        if on && self.voice.is_some() {
            self.leave_voice();
        }
        self.p.settings.tor = on;
        self.dirty = true;
        let st = &self.p.settings;
        let listen = st.listen.then_some(st.port);
        if let Some(n) = &self.net {
            n.set_tor_only(on, Some(st.hide_ip), listen);
        }
        // Reconnexion à tout le monde dans quelques secondes, par le nouveau chemin.
        self.last_reconnect = ctx.input(|i| i.time) - 27.0;
        let msg = if on {
            "Mode anonyme activé : tout passe par Tor. Les connexions directes sont coupées."
        } else {
            "Mode anonyme coupé : connexions plus rapides, mais le relais peut voir votre adresse IP."
        };
        self.toast(msg, ctx);
    }

    fn toast(&mut self, msg: impl Into<String>, ctx: &egui::Context) {
        self.toast = Some((msg.into(), ctx.input(|i| i.time) + 4.0));
    }

    fn save(&mut self) {
        if let Some((k, salt)) = &self.vault {
            let mut p = self.p.clone();
            p.secret = crypto::hex(&self.ident.to_bytes());
            let _ = store::save(&p, k, salt);
        }
        self.dirty = false;
    }

    fn send_hello(&self, key: &str) {
        let tags = self.p.spaces.iter().map(|s| crypto::membership_tag(&s.id, key)).collect();
        if let Some(n) = &self.net {
            n.send(
                key,
                Wire::Hello {
                    name: self.p.name.clone(),
                    tags,
                    mailbox: n.serves_mailbox(),
                    kem: self.kem_b64.clone(),
                    avatar: self.p.avatar.clone(),
                    bio: self.p.bio.clone(),
                    status: self.p.status.clone(),
                    banner: self.p.banner,
                },
            );
            if let Some(v) = &self.voice {
                if self.room_concerns(&v.room, key) {
                    n.send(key, self.voice_state_wire(true));
                }
            }
        }
    }

    fn hello_all(&self) {
        for k in self.online.keys() {
            self.send_hello(k);
        }
    }

    fn peer_in_space(&self, peer: &str, space_id: &str) -> bool {
        self.online
            .get(peer)
            .map(|p| p.tags.contains(&crypto::membership_tag(space_id, &self.me)))
            .unwrap_or(false)
    }

    fn contact_mut(&mut self, key: &str) -> &mut Contact {
        if let Some(i) = self.p.contacts.iter().position(|c| c.key == key) {
            return &mut self.p.contacts[i];
        }
        let name = self.online.get(key).map(|p| p.name.clone()).unwrap_or_else(|| "Inconnu".into());
        self.p.contacts.push(Contact {
            key: key.to_string(),
            name,
            addr: None,
            verified: false,
            dm: vec![],
            unread: false,
        });
        self.dirty = true;
        self.p.contacts.last_mut().unwrap()
    }

    fn expiry(&self) -> Option<i64> {
        (self.p.settings.timer_secs > 0).then(|| now() + self.p.settings.timer_secs)
    }

    fn handle_events(&mut self, ctx: &egui::Context) {
        let mut evs = vec![];
        if let Some(rx) = &self.rx {
            while let Ok(e) = rx.try_recv() {
                evs.push(e);
            }
        }
        for e in evs {
            match e {
                NetEvent::Connected { key, addr, pq: vk } => {
                    if self.p.blocked.contains(&key) {
                        if let Some(n) = &self.net {
                            n.disconnect(&key);
                        }
                        continue;
                    }
                    // Clé post-quantique : épinglée à la première rencontre, puis exigée.
                    let b64 = base64::engine::general_purpose::STANDARD;
                    let id = pq::dsa_id(&vk);
                    let pinned_ok = self.p.dsas.get(&key).map(|v| b64.decode(v).ok().as_deref() == Some(vk.as_slice())).unwrap_or(true);
                    let expected_ok = self.p.dsa_ids.get(&key).map(|e| *e == id).unwrap_or(true);
                    if !pinned_ok || !expected_ok {
                        if let Some(n) = &self.net {
                            n.disconnect(&key);
                        }
                        let who = self.display_name(&key);
                        let msg = format!("Connexion refusée : la clé post-quantique de {who} a changé. Quelqu'un tente peut-être de se faire passer pour cette personne.");
                        if let Some(c) = &self.ctx {
                            let c = c.clone();
                            self.toast(msg, &c);
                        }
                        continue;
                    }
                    if !self.p.dsas.contains_key(&key) {
                        self.p.dsas.insert(key.clone(), b64.encode(&vk));
                        self.p.dsa_ids.remove(&key);
                        self.dirty = true;
                    }
                    let name = self
                        .p
                        .contacts
                        .iter()
                        .find(|c| c.key == key)
                        .map(|c| c.name.clone())
                        .unwrap_or_else(|| "…".into());
                    self.online.insert(key.clone(), PeerState { addr, name, tags: HashSet::new(), mailbox: false, status: "online".into() });
                    self.send_hello(&key);
                    // Envoi des messages privés en attente.
                    let pending: Vec<Message> = self
                        .p
                        .contacts
                        .iter()
                        .find(|c| c.key == key)
                        .map(|c| c.dm.iter().filter(|m| m.pending).cloned().collect())
                        .unwrap_or_default();
                    for m in pending {
                        if let Some(n) = &self.net {
                            n.send(&key, Wire::Dm { id: m.id.clone(), text: m.text, ts: m.ts, expires: m.expires, att: m.att });
                        }
                    }
                    for m in self.contact_mut(&key).dm.iter_mut() {
                        m.pending = false;
                    }
                }
                NetEvent::Disconnected { key } => {
                    self.online.remove(&key);
                    self.fetched.remove(&key);
                    for r in self.voice_rooms.values_mut() {
                        r.remove(&key);
                    }
                }
                NetEvent::Info(msg) => self.toast(msg, ctx),
                NetEvent::Wire { key, wire } => self.handle_wire(&key, wire, false),
            }
        }
    }

    fn handle_wire(&mut self, from: &str, wire: Wire, via_mail: bool) {
        // Personne bloquée : rien ne passe, même relayé par quelqu'un d'autre.
        if self.p.blocked.contains(from) {
            return;
        }
        if let Wire::Post(p) = &wire {
            if self.p.blocked.contains(&p.author) {
                return;
            }
        }
        match wire {
            Wire::Hello { name, tags, mailbox, kem, avatar, bio, status, banner } => {
                let avatar = if avatar.len() <= 200_000 && media::decode_image(&avatar).is_some() { avatar } else { String::new() };
                let bio: String = bio.chars().filter(|c| *c == '\n' || !c.is_control()).take(media::BIO_MAX).collect();
                let status = if STATUSES.iter().any(|(k, _)| *k == status) { status } else { "online".to_string() };
                if let Some(ctx) = &self.ctx {
                    set_face(ctx, from, &avatar);
                    set_status(ctx, from, &status);
                }
                self.p.cards.insert(from.to_string(), store::Card { avatar, bio, banner: banner & 0xFF_FFFF });
                if let Some(p) = self.online.get_mut(from) {
                    p.status = status;
                }
                let name: String = name.chars().filter(|c| !c.is_control()).take(32).collect();
                let kem_ok = base64::engine::general_purpose::STANDARD
                    .decode(&kem)
                    .map(|b| b.len() == pq::EK_LEN)
                    .unwrap_or(false);
                if kem_ok && self.p.kems.get(from) != Some(&kem) {
                    self.p.kems.insert(from.to_string(), kem);
                    self.dirty = true;
                }
                if let Some(p) = self.online.get_mut(from) {
                    p.name = name.clone();
                    p.tags = tags.into_iter().collect();
                    p.mailbox = mailbox;
                }
                if let Some(v) = &self.voice {
                    if self.room_concerns(&v.room, from) {
                        if let Some(n) = &self.net {
                            n.send(from, self.voice_state_wire(true));
                        }
                    }
                }
                if mailbox && self.fetched.insert(from.to_string()) {
                    // Relève du courrier gardé pour nous, puis dépôt de ce qui attend.
                    if let Some(n) = &self.net {
                        n.send(from, Wire::Fetch);
                    }
                    self.deposit_pending();
                }
                if let Some(c) = self.p.contacts.iter_mut().find(|c| c.key == from) {
                    c.name = name.clone();
                    if c.addr.is_none() {
                        c.addr = self.online.get(from).map(|p| p.addr.clone()).filter(|a| !a.is_empty());
                    }
                }
                let me = self.me.clone();
                for i in 0..self.p.spaces.len() {
                    let id = self.p.spaces[i].id.clone();
                    if self.peer_in_space(from, &id) {
                        self.p.spaces[i].members.insert(from.to_string(), name.clone());
                        self.p.spaces[i].members.insert(me.clone(), self.p.name.clone());
                    }
                }
            }
            Wire::Post(post) => {
                let member_ok = if via_mail {
                    post.author == from
                        && self.p.spaces.iter().any(|s| s.id == post.space && (s.owner == from || s.members.contains_key(from)))
                } else {
                    self.peer_in_space(from, &post.space)
                };
                let dup = self.p.spaces.iter().any(|s| {
                    s.id == post.space && s.channels.iter().any(|c| c.messages.iter().any(|m| m.id == post.id))
                });
                if self.seen.contains(&post.id)
                    || post.att.as_ref().map(|a| !media::valid(a)).unwrap_or(false)
                    || dup
                    || !crypto::verify(&post.author, &post.signing_bytes(), &post.sig)
                    || !self.pq_sig_ok(&post.author, b"voile-post", &post.signing_bytes(), &post.pqsig)
                    || !member_ok
                    || post.text.len() > 8000
                {
                    return;
                }
                self.seen.insert(post.id.clone());
                let Some(si) = self.p.spaces.iter().position(|s| s.id == post.space) else { return };
                let viewing = self.view.clone();
                let sp = &mut self.p.spaces[si];
                sp.members.insert(post.author.clone(), post.author_name.clone());
                let ci = match sp.channels.iter().position(|c| c.name == post.channel) {
                    Some(i) => i,
                    None => {
                        sp.channels.push(Channel::new(&post.channel));
                        sp.channels.len() - 1
                    }
                };
                let ch = &mut sp.channels[ci];
                ch.messages.push(Message {
                    id: post.id.clone(),
                    author: post.author.clone(),
                    author_name: post.author_name.clone(),
                    text: post.text.clone(),
                    ts: post.ts,
                    expires: post.expires,
                    pending: false,
                    via_mail: false,
                    att: post.att.clone(),
                });
                ch.messages.sort_by_key(|m| m.ts);
                if viewing != View::Space(si, ci) {
                    ch.unread = true;
                }
                self.dirty = true;
                // Relais vers les autres membres connectés.
                let targets: Vec<String> = if via_mail {
                    vec![]
                } else {
                    self.online
                        .keys()
                        .filter(|k| k.as_str() != from && **k != post.author && self.peer_in_space(k, &post.space))
                        .cloned()
                        .collect()
                };
                if let Some(n) = &self.net {
                    for k in targets {
                        n.send(&k, Wire::Post(post.clone()));
                    }
                }
            }
            Wire::Dm { id, text, ts, expires, att } => {
                if att.as_ref().map(|a| !media::valid(a)).unwrap_or(false) {
                    return;
                }
                let dup = self.p.contacts.iter().any(|c| c.key == from && c.dm.iter().any(|m| m.id == id));
                if self.seen.contains(&id) || dup || text.len() > 8000 {
                    return;
                }
                self.seen.insert(id.clone());
                let viewing = self.view.clone();
                let name = self.online.get(from).map(|p| p.name.clone()).unwrap_or_default();
                let c = self.contact_mut(from);
                let name = if name.is_empty() { c.name.clone() } else { name };
                c.dm.push(Message { id, author: from.to_string(), author_name: name, text, ts, expires, pending: false, via_mail: false, att });
                c.dm.sort_by_key(|m| m.ts);
                if viewing != View::Home(Some(from.to_string())) {
                    c.unread = true;
                }
                self.dirty = true;
            }
            Wire::SpaceUpdate { space, name, channels } => {
                if let Some(sp) = self.p.spaces.iter_mut().find(|s| s.id == space && s.owner == from) {
                    sp.name = name.chars().take(48).collect();
                    for c in channels.iter().take(50) {
                        if !sp.channels.iter().any(|x| &x.name == c) {
                            sp.channels.push(Channel::new(c));
                        }
                    }
                    self.dirty = true;
                }
            }
            Wire::Mail { blobs } => {
                if via_mail {
                    return;
                }
                for b in blobs.iter().take(mailbox::CHUNK) {
                    let Some(dk) = &self.kem_dk else { continue };
                    let pinned = |k: &str| self.pinned_vk(k);
                    let Some((sender, _ts, json)) = mailbox::open(&self.ident, dk, b, &pinned) else { continue };
                    match serde_json::from_str::<Wire>(&json) {
                        Ok(w @ (Wire::Dm { .. } | Wire::Post(_))) => self.handle_wire(&sender, w, true),
                        _ => {}
                    }
                }
            }
            Wire::Voice { room, joined, muted, deaf } => {
                if via_mail || !self.room_concerns(&room, from) {
                    return;
                }
                let was_in = self.voice_rooms.get(&room).map(|r| r.contains_key(from)).unwrap_or(false);
                let entry = self.voice_rooms.entry(room.clone()).or_default();
                if joined {
                    entry.insert(from.to_string(), (muted, deaf));
                } else {
                    entry.remove(from);
                    if room.starts_with("dm:") && self.toast.as_ref().map(|t| t.1 == f64::MAX).unwrap_or(false) {
                        self.toast = None;
                    }
                }
                let mine = self.voice.as_ref().map(|v| v.room == room).unwrap_or(false);
                if joined && !was_in && !mine && room.starts_with("dm:") && self.p.status != "dnd" {
                    let n = self.display_name(from);
                    self.toast = Some((format!("📞 {n} vous appelle"), f64::MAX));
                    self.contact_mut(from).unread = true;
                }
            }
            Wire::Video { room, kind, data } => {
                let mine = self.voice.as_ref().map(|v| v.room == room).unwrap_or(false);
                let present = self.voice_rooms.get(&room).map(|r| r.contains_key(from)).unwrap_or(false);
                if via_mail || !mine || !present || (kind != video::KIND_SCREEN && kind != video::KIND_CAMERA) {
                    return;
                }
                let (Some(ctx), Some(img)) = (&self.ctx, video::decode(&data)) else { return };
                let key = (from.to_string(), kind);
                match self.videos.get_mut(&key) {
                    Some((tex, t)) => {
                        tex.set(img, egui::TextureOptions::LINEAR);
                        *t = std::time::Instant::now();
                    }
                    None => {
                        let tex = ctx.load_texture(format!("v-{from}-{kind}"), img, egui::TextureOptions::LINEAR);
                        self.videos.insert(key, (tex, std::time::Instant::now()));
                    }
                }
            }
            Wire::Deposit { .. } | Wire::Fetch | Wire::Audio { .. } => {}
            Wire::Ping => {}
        }
    }

    /// Pairs connectés qui gardent du courrier, sauf `except`.
    fn mailboxes(&self, except: &str) -> Vec<String> {
        self.online.iter().filter(|(k, p)| p.mailbox && k.as_str() != except).map(|(k, _)| k.clone()).collect()
    }

    /// Scelle `wire` pour `to` et le dépose dans toutes les boîtes joignables.
    fn deposit(&self, to: &str, wire: &Wire) -> usize {
        let Some(n) = &self.net else { return 0 };
        let boxes = self.mailboxes(to);
        if boxes.is_empty() {
            return 0;
        }
        // Sans la clé post-quantique du destinataire, on n'envoie rien par boîte aux lettres.
        let Some(kem) = self.p.kems.get(to).and_then(|k| base64::engine::general_purpose::STANDARD.decode(k).ok()) else {
            return 0;
        };
        let Ok(json) = serde_json::to_string(wire) else { return 0 };
        let Some(blob) = mailbox::seal(&self.ident, &self.dsa, to, &kem, &json) else { return 0 };
        boxes.iter().filter(|b| n.send(b, Wire::Deposit { to: to.to_string(), blob: blob.clone() })).count()
    }

    /// Dépose les messages privés encore en attente (pas encore confiés à une boîte).
    fn deposit_pending(&mut self) {
        let mut jobs = vec![];
        for c in &self.p.contacts {
            if self.online.contains_key(&c.key) {
                continue;
            }
            for m in c.dm.iter().filter(|m| m.pending && !m.via_mail && m.author == self.me) {
                jobs.push((c.key.clone(), m.id.clone(), Wire::Dm { id: m.id.clone(), text: m.text.clone(), ts: m.ts, expires: m.expires, att: m.att.clone() }));
            }
        }
        for (key, id, w) in jobs {
            if self.deposit(&key, &w) > 0 {
                if let Some(m) = self.contact_mut(&key).dm.iter_mut().find(|m| m.id == id) {
                    m.via_mail = true;
                }
                self.dirty = true;
            }
        }
    }

    // --- Vocal ------------------------------------------------------------

    /// Le pair `peer` a-t-il le droit d'être dans ce salon ?
    fn room_concerns(&self, room: &str, peer: &str) -> bool {
        if let Some(rest) = room.strip_prefix("dm:") {
            return rest.split(':').any(|k| k == peer) && rest.split(':').any(|k| k == self.me);
        }
        if let Some(id) = room.strip_prefix("sp:") {
            return self.p.spaces.iter().any(|s| s.id == id) && (self.peer_in_space(peer, id) || self.demo);
        }
        false
    }

    fn voice_state_wire(&self, joined: bool) -> Wire {
        Wire::Voice {
            room: self.voice.as_ref().map(|v| v.room.clone()).unwrap_or_default(),
            joined,
            muted: self.self_mute || self.self_deaf,
            deaf: self.self_deaf,
        }
    }

    fn broadcast_voice(&self, joined: bool) {
        let Some(v) = &self.voice else { return };
        let w = self.voice_state_wire(joined);
        if let Some(n) = &self.net {
            for k in self.online.keys().filter(|k| self.room_concerns(&v.room, k)) {
                n.send(k, w.clone());
            }
        }
    }

    fn join_voice(&mut self, room: String, ctx: &egui::Context) {
        if self.voice.as_ref().map(|v| v.room == room).unwrap_or(false) {
            return;
        }
        self.leave_voice();
        let v = Voice::join(&room, self.net.as_ref().map(|n| n.handle()), self.p.settings.vad_db, self.p.settings.ptt);
        if let Some(e) = &v.error {
            self.toast(e.clone(), ctx);
        }
        v.sh.muted.store(self.self_mute, std::sync::atomic::Ordering::Relaxed);
        v.sh.deaf.store(self.self_deaf, std::sync::atomic::Ordering::Relaxed);
        if let Some(n) = &self.net {
            *n.audio_sink().lock().unwrap() = Some(v.sink());
        }
        self.voice = Some(v);
        if self.toast.as_ref().map(|t| t.1 == f64::MAX).unwrap_or(false) {
            self.toast = None;
        }
        self.broadcast_voice(true);
        self.update_voice();
    }

    fn leave_voice(&mut self) {
        if self.voice.is_some() {
            self.broadcast_voice(false);
        }
        if let Some(n) = &self.net {
            *n.audio_sink().lock().unwrap() = None;
        }
        self.screen = None;
        self.camera = None;
        self.videos.clear();
        self.own_videos.clear();
        self.voice = None;
    }

    fn set_mute(&mut self, mute: bool, deaf: bool) {
        self.self_mute = mute;
        self.self_deaf = deaf;
        if let Some(v) = &self.voice {
            v.sh.muted.store(mute, std::sync::atomic::Ordering::Relaxed);
            v.sh.deaf.store(deaf, std::sync::atomic::Ordering::Relaxed);
        }
        self.broadcast_voice(true);
    }

    /// Lance ou arrête la caméra / le partage d'écran.
    fn toggle_video(&mut self, kind: u8) {
        let Some(v) = &self.voice else { return };
        let slot_on = if kind == video::KIND_SCREEN { self.screen.is_some() } else { self.camera.is_some() };
        let new = if slot_on {
            None
        } else {
            Some(video::start(kind, v.room.clone(), v.sh.clone(), self.net.as_ref().map(|n| n.handle())))
        };
        if new.is_none() {
            self.own_videos.remove(&kind);
        }
        if kind == video::KIND_SCREEN {
            self.screen = new;
        } else {
            self.camera = new;
        }
    }

    /// Rafraîchit l'aperçu de ses propres vidéos.
    fn refresh_own_videos(&mut self, ctx: &egui::Context) {
        for (kind, slot) in [(video::KIND_SCREEN, &self.screen), (video::KIND_CAMERA, &self.camera)] {
            let Some(sender) = slot else { continue };
            let Some(img) = sender.preview.lock().unwrap().take() else { continue };
            match self.own_videos.get_mut(&kind) {
                Some(t) => t.set(img, egui::TextureOptions::LINEAR),
                None => {
                    let t = ctx.load_texture(format!("own-{kind}"), img, egui::TextureOptions::LINEAR);
                    self.own_videos.insert(kind, t);
                }
            }
        }
    }

    /// Met à jour les destinataires de l'audio (participants connectés).
    fn update_voice(&mut self) {
        self.videos.retain(|_, (_, t)| t.elapsed() < video::STALE);
        for slot in [&mut self.screen, &mut self.camera] {
            let err = slot.as_ref().and_then(|s| s.error.lock().unwrap().take());
            if let Some(e) = err {
                *slot = None;
                if let Some(ctx) = &self.ctx {
                    self.toast = Some((e, ctx.input(|i| i.time) + 8.0));
                }
            }
        }
        let Some(v) = &self.voice else { return };
        let targets: Vec<String> = self
            .voice_rooms
            .get(&v.room)
            .map(|r| r.keys().filter(|k| self.online.contains_key(*k)).cloned().collect())
            .unwrap_or_default();
        v.set_targets(targets);
        v.sh.threshold_db.lock().map(|mut t| *t = self.p.settings.vad_db).ok();
        v.sh.ptt_mode.store(self.p.settings.ptt, std::sync::atomic::Ordering::Relaxed);
    }

    /// Participants d'un salon : (clé, nom, micro coupé, sourdine, parle).
    fn room_members(&self, room: &str) -> Vec<(String, String, bool, bool, bool)> {
        let mut out = vec![];
        if let Some(v) = self.voice.as_ref().filter(|v| v.room == room) {
            out.push((self.me.clone(), self.p.name.clone(), self.self_mute || self.self_deaf, self.self_deaf, v.speaking()));
        }
        if let Some(r) = self.voice_rooms.get(room) {
            let mut others: Vec<_> = r
                .iter()
                .map(|(k, (m, d))| {
                    let speaking = self.voice.as_ref().map(|v| v.room == room && v.remote_speaking(k)).unwrap_or(false);
                    (k.clone(), self.display_name(k), *m, *d, speaking)
                })
                .collect();
            others.sort_by(|a, b| a.1.cmp(&b.1));
            out.extend(others);
        }
        out
    }

    fn room_label(&self, room: &str) -> String {
        if let Some(rest) = room.strip_prefix("dm:") {
            let other = rest.split(':').find(|k| *k != self.me).unwrap_or("");
            return format!("Appel avec {}", self.display_name(other));
        }
        if let Some(id) = room.strip_prefix("sp:") {
            if let Some(s) = self.p.spaces.iter().find(|s| s.id == id) {
                return format!("Vocal / {}", s.name);
            }
        }
        "Vocal".into()
    }

    fn purge_expired(&mut self) {
        let t = now();
        let alive = |m: &Message| m.expires.map(|e| e > t).unwrap_or(true);
        for s in &mut self.p.spaces {
            for c in &mut s.channels {
                c.messages.retain(alive);
            }
        }
        for c in &mut self.p.contacts {
            c.dm.retain(alive);
        }
    }

    fn send_current(&mut self) {
        let text = self.input.trim().to_string();
        let att = self.attach.take();
        if text.is_empty() && att.is_none() {
            return;
        }
        self.input.clear();
        let expires = self.expiry();
        match self.view.clone() {
            View::Space(si, ci) => {
                let Some(sp) = self.p.spaces.get(si) else { return };
                let Some(ch) = sp.channels.get(ci) else { return };
                let mut post = Post {
                    id: crypto::random_id(),
                    space: sp.id.clone(),
                    channel: ch.name.clone(),
                    author: self.me.clone(),
                    author_name: self.p.name.clone(),
                    text,
                    ts: now(),
                    expires,
                    sig: String::new(),
                    att: att.clone(),
                    pqsig: String::new(),
                };
                post.sig = crypto::sign(&self.ident, &post.signing_bytes());
                post.pqsig = base64::engine::general_purpose::STANDARD.encode(self.dsa.sign(b"voile-post", &post.signing_bytes()));
                self.seen.insert(post.id.clone());
                let targets: Vec<String> =
                    self.online.keys().filter(|k| self.peer_in_space(k, &post.space)).cloned().collect();
                if let Some(n) = &self.net {
                    for k in targets {
                        n.send(&k, Wire::Post(post.clone()));
                    }
                }
                // Membres absents : courrier scellé dans les boîtes aux lettres.
                let absent: Vec<String> = sp
                    .members
                    .keys()
                    .filter(|k| **k != self.me && !self.online.contains_key(*k))
                    .cloned()
                    .collect();
                let wire = Wire::Post(post.clone());
                let mut mailed = 0;
                for k in absent {
                    mailed += self.deposit(&k, &wire).min(1);
                }
                let me = self.me.clone();
                let name = self.p.name.clone();
                let sp = &mut self.p.spaces[si];
                sp.members.insert(me, name);
                sp.channels[ci].messages.push(Message {
                    id: post.id,
                    author: post.author,
                    author_name: post.author_name,
                    text: post.text,
                    ts: post.ts,
                    expires,
                    pending: false,
                    via_mail: mailed > 0,
                    att: post.att,
                });
            }
            View::Home(Some(key)) => {
                let id = crypto::random_id();
                let ts = now();
                let sent = self
                    .net
                    .as_ref()
                    .map(|n| n.send(&key, Wire::Dm { id: id.clone(), text: text.clone(), ts, expires, att: att.clone() }))
                    .unwrap_or(false);
                self.seen.insert(id.clone());
                let mailed = !sent
                    && self.deposit(&key, &Wire::Dm { id: id.clone(), text: text.clone(), ts, expires, att: att.clone() }) > 0;
                let (me, name) = (self.me.clone(), self.p.name.clone());
                self.contact_mut(&key).dm.push(Message {
                    id,
                    author: me,
                    author_name: name,
                    text,
                    ts,
                    expires,
                    pending: !sent,
                    via_mail: mailed,
                    att,
                });
            }
            View::Home(None) => {}
        }
        self.dirty = true;
    }

    fn create_space(&mut self, name: &str) {
        let mut members = std::collections::BTreeMap::new();
        members.insert(self.me.clone(), self.p.name.clone());
        self.p.spaces.push(Space {
            id: crypto::random_id(),
            name: name.chars().take(48).collect(),
            owner: self.me.clone(),
            channels: vec![Channel::new("général"), Channel::new("hors-sujet")],
            members,
            host: None,
        });
        self.view = View::Space(self.p.spaces.len() - 1, 0);
        self.dirty = true;
        self.hello_all();
    }

    fn join_space(&mut self, code: &str) -> Result<(), String> {
        let inv = decode_invite(code).ok_or("Code d'invitation invalide.")?;
        if let Some(i) = self.p.spaces.iter().position(|s| s.id == inv.id) {
            self.view = View::Space(i, 0);
            return Ok(());
        }
        let mut members = std::collections::BTreeMap::new();
        members.insert(self.me.clone(), self.p.name.clone());
        let mut channels: Vec<Channel> = inv.channels.iter().take(50).map(|c| Channel::new(c)).collect();
        if channels.is_empty() {
            channels.push(Channel::new("général"));
        }
        self.p.spaces.push(Space {
            id: inv.id,
            name: inv.name.chars().take(48).collect(),
            owner: inv.owner,
            channels,
            members,
            host: inv.host.clone(),
        });
        self.view = View::Space(self.p.spaces.len() - 1, 0);
        self.dirty = true;
        self.hello_all();
        if let (Some(h), Some(n)) = (inv.host, &self.net) {
            n.connect(h, false);
        }
        Ok(())
    }

    fn invite_code(&self, si: usize) -> String {
        let sp = &self.p.spaces[si];
        encode_invite(&Invite {
            v: 1,
            id: sp.id.clone(),
            name: sp.name.clone(),
            owner: sp.owner.clone(),
            channels: sp.channels.iter().map(|c| c.name.clone()).collect(),
            host: self.my_addr(),
        })
    }

    fn add_channel(&mut self, si: usize, name: &str) {
        let name: String = name
            .trim()
            .to_lowercase()
            .chars()
            .map(|c| if c.is_whitespace() { '-' } else { c })
            .take(32)
            .collect();
        if name.is_empty() {
            return;
        }
        let sp = &mut self.p.spaces[si];
        if !sp.channels.iter().any(|c| c.name == name) {
            sp.channels.push(Channel::new(&name));
        }
        self.view = View::Space(si, sp.channels.len() - 1);
        let upd = Wire::SpaceUpdate {
            space: sp.id.clone(),
            name: sp.name.clone(),
            channels: sp.channels.iter().map(|c| c.name.clone()).collect(),
        };
        let id = sp.id.clone();
        let targets: Vec<String> = self.online.keys().filter(|k| self.peer_in_space(k, &id)).cloned().collect();
        if let Some(n) = &self.net {
            for k in targets {
                n.send(&k, upd.clone());
            }
        }
        self.dirty = true;
    }

    /// Bloque ou débloque quelqu'un.
    fn set_blocked(&mut self, key: &str, block: bool) {
        if block {
            self.p.blocked.insert(key.to_string());
            if let Some(n) = &self.net {
                n.disconnect(key);
            }
            self.online.remove(key);
        } else {
            self.p.blocked.remove(key);
            if let Some(n) = &self.net {
                n.connect(key.to_string(), true);
            }
        }
        self.dirty = true;
    }

    /// Inactivité de l'ordinateur : statut « Inactif » après 10 min, verrouillage après le délai choisi.
    /// Renvoie vrai s'il faut verrouiller maintenant.
    fn idle_tick(&mut self) -> bool {
        if self.demo || self.net.is_none() {
            return false;
        }
        // Lu avant de noter la nouvelle action : au retour sur la fenêtre, le verrouillage a bien lieu.
        let idle = guard::system_idle_secs().unwrap_or_else(|| self.last_input.elapsed().as_secs_f64());
        let ctx = self.ctx.clone();
        if let Some(ctx) = &ctx {
            if self.p.status == "online" && idle >= AUTO_IDLE_SECS {
                self.set_my_status("idle", ctx);
                self.auto_idled = true;
            } else if self.auto_idled && idle < 5.0 {
                self.auto_idled = false;
                if self.p.status == "idle" {
                    self.set_my_status("online", ctx);
                }
            }
        }
        let m = self.p.settings.auto_lock_min;
        if self.vault.is_some() && m > 0 && self.voice.is_none() && idle >= m as f64 * 60.0 {
            self.idle_locked = true;
            return true;
        }
        if ctx.is_some_and(|c| c.input(|i| !i.raw.events.is_empty())) {
            self.last_input = std::time::Instant::now();
        }
        false
    }

    /// Clé ML-DSA épinglée d'une personne.
    fn pinned_vk(&self, key: &str) -> Option<Vec<u8>> {
        self.p.dsas.get(key).and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok())
    }

    /// Signature post-quantique : exigée dès que la clé de l'auteur est connue.
    fn pq_sig_ok(&self, author: &str, ctx: &[u8], msg: &[u8], sig_b64: &str) -> bool {
        if author == self.me {
            return pq::dsa_verify(self.dsa.vk(), ctx, msg, &base64::engine::general_purpose::STANDARD.decode(sig_b64).unwrap_or_default());
        }
        match self.pinned_vk(author) {
            None => true,
            Some(vk) => {
                let sig = base64::engine::general_purpose::STANDARD.decode(sig_b64).unwrap_or_default();
                pq::dsa_verify(&vk, ctx, msg, &sig)
            }
        }
    }

    /// Empreinte post-quantique d'une personne (vide si jamais rencontrée).
    fn pq_id(&self, key: &str) -> String {
        if key == self.me {
            return pq::dsa_id(self.dsa.vk());
        }
        self.pinned_vk(key).map(|v| pq::dsa_id(&v)).or_else(|| self.p.dsa_ids.get(key).cloned()).unwrap_or_default()
    }

    /// Code ami : clé Ed25519 + empreinte de la clé ML-DSA-65.
    fn friend_code(&self) -> String {
        format!("{}-{}", self.me, pq::dsa_id(self.dsa.vk()))
    }

    /// En ligne et pas invisible.
    fn visible(&self, key: &str) -> bool {
        self.online.get(key).map(|p| p.status != "invisible").unwrap_or(false)
    }

    fn status_of(&self, key: &str) -> String {
        if key == self.me {
            return self.p.status.clone();
        }
        match self.online.get(key) {
            Some(p) if p.status != "invisible" => p.status.clone(),
            _ => "offline".into(),
        }
    }

    fn set_my_status(&mut self, st: &str, ctx: &egui::Context) {
        self.p.status = st.to_string();
        set_status(ctx, &self.me, st);
        self.dirty = true;
        self.hello_all();
    }

    /// Joint un fichier (image, document…) au prochain message.
    fn attach_path(&mut self, path: &std::path::Path, ctx: &egui::Context) {
        match media::from_path(path) {
            Ok(a) => self.attach = Some(a),
            Err(e) => self.toast(e, ctx),
        }
    }

    fn stop_recording(&mut self, send: bool) {
        if let Some(r) = self.recorder.take() {
            let samples = r.finish();
            if send && samples.len() > (crate::audio::RATE as usize) / 2 {
                self.attach = Some(media::voice_attachment(&samples));
                let keep = std::mem::take(&mut self.input);
                self.send_current();
                self.input = keep;
            }
        }
    }

    fn display_name(&self, key: &str) -> String {
        if key == self.me {
            return self.p.name.clone();
        }
        self.p
            .contacts
            .iter()
            .find(|c| c.key == key)
            .map(|c| c.name.clone())
            .or_else(|| self.online.get(key).map(|p| p.name.clone()))
            .unwrap_or_else(|| "Inconnu".into())
    }
}

// ---------------------------------------------------------------------------

struct Welcome {
    vault_exists: bool,
    name: String,
    pass: String,
    pass2: String,
    error: String,
}

impl Welcome {
    fn new() -> Self {
        Self {
            vault_exists: store::vault_exists(),
            name: random_pseudonym(),
            pass: String::new(),
            pass2: String::new(),
            error: String::new(),
        }
    }
}

enum Stage {
    Welcome(Welcome),
    Main(Box<Session>),
}

pub struct VoileApp {
    stage: Stage,
    screenshot: Option<PathBuf>,
    frame_no: u32,
    shot_sent_at: Option<u32>,
}

impl VoileApp {
    pub fn new(cc: &eframe::CreationContext<'_>, screenshot: Option<PathBuf>) -> Self {
        setup_style(&cc.egui_ctx);
        let stage = if screenshot.is_some() {
            let mut d = Session::demo();
            // Capture d'une fenêtre précise : VOILE_SHOT_MODAL=moi | profil | autre.
            d.modal = match std::env::var("VOILE_SHOT_MODAL").as_deref() {
                Ok("moi") => Some(Modal::Me),
                Ok("profil") => {
                    d.field = d.p.name.clone();
                    d.bio_edit = d.p.bio.clone();
                    Some(Modal::EditProfile)
                }
                Ok("autre") => d.p.contacts.first().map(|c| Modal::User(c.key.clone())),
                Ok("reglages") => {
                    d.field = d.p.name.clone();
                    Some(Modal::Settings)
                }
                Ok("texte") => {
                    d.input = "Texte en cours de saisie, bien lisible".into();
                    None
                }
                _ => None,
            };
            Stage::Main(Box::new(d))
        } else {
            Stage::Welcome(Welcome::new())
        };
        Self { stage, screenshot, frame_no: 0, shot_sent_at: None }
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let Some(path) = self.screenshot.clone() else { return };
        ctx.request_repaint();
        self.frame_no += 1;
        let need = match self.shot_sent_at {
            None => self.frame_no >= 120,
            Some(at) => self.frame_no > at + 120,
        };
        if need {
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            self.shot_sent_at = Some(self.frame_no);
        }
        let images: Vec<Arc<ColorImage>> = ctx.input(|i| {
            i.raw
                .events
                .iter()
                .filter_map(|e| match e {
                    egui::Event::Screenshot { image, .. } => Some(image.clone()),
                    _ => None,
                })
                .collect()
        });
        if let Some(img) = images.first() {
            let [w, h] = img.size;
            let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
            if let Some(buf) = image::RgbaImage::from_raw(w as u32, h as u32, bytes) {
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                if let Err(e) = buf.save(&path) {
                    eprintln!("capture : {e}");
                }
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if self.frame_no > 1200 {
            eprintln!("capture : aucune image reçue");
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for VoileApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut next: Option<Stage> = None;
        match &mut self.stage {
            Stage::Welcome(w) => {
                if let Some(s) = welcome_ui(ctx, w) {
                    next = Some(Stage::Main(Box::new(s)));
                }
            }
            Stage::Main(s) => {
                s.handle_events(ctx);
                s.purge_expired();
                s.update_voice();
                s.refresh_own_videos(ctx);
                // Fichiers glissés sur la fenêtre : joints au prochain message.
                let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().filter_map(|f| f.path.clone()).collect());
                if let Some(pth) = dropped.first() {
                    s.attach_path(pth, ctx);
                }
                if s.player.as_ref().map(|(_, p)| p.done()).unwrap_or(false) {
                    s.player = None;
                }
                if s.recorder.as_ref().map(|r| r.elapsed_ms() >= media::MAX_VOICE_MS).unwrap_or(false) {
                    s.stop_recording(true);
                }
                if s.recorder.is_some() || s.player.is_some() {
                    ctx.request_repaint_after(std::time::Duration::from_millis(50));
                }
                let t = ctx.input(|i| i.time);
                if t - s.last_reconnect > 30.0 {
                    s.last_reconnect = t;
                    if s.last_reconnect > 1.0 {
                        s.reconnect_all();
                    }
                }
                if let Some(v) = &s.voice {
                    // Appuyer pour parler : Ctrl maintenu (fenêtre active) ou le bouton du panneau vocal.
                    let held = ctx.input(|i| i.modifiers.ctrl) || ctx.data(|d| d.get_temp::<bool>(egui::Id::new("ptt_btn")).unwrap_or(false));
                    v.set_ptt(held);
                }
                let t = ctx.input(|i| i.time);
                if s.dirty && t - s.last_save > 2.0 {
                    s.save();
                    s.last_save = t;
                }
                if ctx.input(|i| i.viewport().close_requested()) {
                    s.save();
                    // Arrête Tor proprement (et efface ses données d'une session éphémère).
                    if let Some(n) = &s.net {
                        n.shutdown();
                    }
                }
                let act = main_ui(ctx, s);
                let act = if matches!(act, Action::None) && s.idle_tick() { Action::Lock } else { act };
                match act {
                    Action::None => {}
                    Action::Lock => {
                        s.leave_voice();
                        s.recorder = None;
                        s.player = None;
                        s.save();
                        if let Some(n) = &s.net {
                            n.shutdown();
                        }
                        // Efface les clés de la mémoire.
                        if let Some((k, _)) = &mut s.vault {
                            zeroize::Zeroize::zeroize(k);
                        }
                        zeroize::Zeroize::zeroize(&mut s.p.secret);
                        let mut w = Welcome::new();
                        if s.idle_locked {
                            w.error = format!(
                                "Verrouillé automatiquement après {} min d'inactivité.",
                                s.p.settings.auto_lock_min
                            );
                        }
                        next = Some(Stage::Welcome(w));
                    }
                    Action::Panic => {
                        s.leave_voice();
                        s.recorder = None;
                        s.player = None;
                        if let Some(n) = &s.net {
                            n.shutdown();
                        }
                        s.vault = None;
                        if !s.demo {
                            store::wipe();
                        }
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                let every = if s.voice.is_some() { 80 } else { 1000 };
                ctx.request_repaint_after(std::time::Duration::from_millis(every));
            }
        }
        if let Some(n) = next {
            self.stage = n;
        }
        self.handle_screenshot(ctx);
    }
}

fn setup_style(ctx: &egui::Context) {
    let mut v = egui::Visuals::dark();
    v.panel_fill = MAIN;
    v.window_fill = SIDEBAR;
    v.extreme_bg_color = RAIL;
    v.override_text_color = Some(TEXT);
    v.selection.bg_fill = ACCENT;
    v.hyperlink_color = Color32::from_rgb(0x00, 0xA8, 0xFC);
    v.widgets.inactive.bg_fill = INPUT;
    v.widgets.inactive.weak_bg_fill = INPUT;
    v.widgets.hovered.weak_bg_fill = SELECTED;
    v.widgets.active.weak_bg_fill = SELECTED;
    v.window_stroke = Stroke::new(1.0_f32, RAIL);
    v.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);
    v.text_cursor.stroke = Stroke::new(2.0_f32, Color32::WHITE);
    v.widgets.noninteractive.fg_stroke.color = TEXT;
    v.widgets.inactive.fg_stroke.color = TEXT;
    v.widgets.hovered.fg_stroke.color = Color32::WHITE;
    v.widgets.active.fg_stroke.color = Color32::WHITE;
    // Toujours le thème sombre, même si le système est en mode clair : sinon le texte
    // tapé devient noir sur les champs sombres.
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.set_visuals_of(egui::Theme::Dark, v.clone());
    ctx.set_visuals_of(egui::Theme::Light, v);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(12.0, 6.0);
        if let Some(f) = s.text_styles.get_mut(&egui::TextStyle::Body) {
            f.size = 14.5;
        }
        if let Some(f) = s.text_styles.get_mut(&egui::TextStyle::Button) {
            f.size = 14.0;
        }
    });
}

fn accent_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(Color32::WHITE).strong())
            .fill(ACCENT)
            .corner_radius(4.0)
            .min_size(Vec2::new(0.0, 32.0)),
    )
}

fn danger_button(ui: &mut egui::Ui, text: &str) -> egui::Response {
    ui.add(
        egui::Button::new(RichText::new(text).color(Color32::WHITE).strong())
            .fill(RED)
            .corner_radius(4.0)
            .min_size(Vec2::new(0.0, 32.0)),
    )
}

fn field_label(ui: &mut egui::Ui, t: &str) {
    ui.label(RichText::new(t).size(12.0).strong().color(MUTED));
}

fn text_field(ui: &mut egui::Ui, s: &mut String, hint: &str, password: bool) -> egui::Response {
    egui::Frame::new()
        .fill(RAIL)
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::singleline(s)
                    .text_color(Color32::WHITE)
                    .hint_text(RichText::new(hint).color(HINT))
                    .password(password)
                    .frame(false)
                    .desired_width(f32::INFINITY),
            )
        })
        .inner
}

fn avatar(ui: &mut egui::Ui, key: &str, name: &str, size: f32, online: Option<bool>) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    let tex = ui.ctx().data(|d| d.get_temp::<egui::TextureHandle>(egui::Id::new(("av", key))));
    let status = ui.ctx().data(|d| d.get_temp::<String>(egui::Id::new(("st", key)))).unwrap_or_default();
    match tex {
        Some(t) => {
            egui::Image::new((t.id(), Vec2::splat(size))).corner_radius(size / 2.0).paint_at(ui, rect);
        }
        None => {
            let p = ui.painter();
            p.circle_filled(rect.center(), size / 2.0, color_for(key));
            p.text(rect.center(), Align2::CENTER_CENTER, initials(name), FontId::proportional(size * 0.45), Color32::WHITE);
        }
    }
    let p = ui.painter();
    if let Some(on) = online {
        let on = on && status != "invisible";
        let c = rect.right_bottom() - Vec2::splat(size * 0.14);
        p.circle_filled(c, size * 0.2, SIDEBAR);
        if on {
            p.circle_filled(c, size * 0.13, status_color(&status));
            if status == "dnd" {
                p.line_segment([c - Vec2::new(size * 0.07, 0.0), c + Vec2::new(size * 0.07, 0.0)], Stroke::new(size * 0.05, SIDEBAR));
            } else if status == "idle" {
                p.circle_filled(c - Vec2::splat(size * 0.05), size * 0.08, SIDEBAR);
            }
        } else {
            p.circle_stroke(c, size * 0.09, Stroke::new(size * 0.06, MUTED));
        }
    }
    resp
}

// ---------------------------------------------------------------------------

fn welcome_ui(ctx: &egui::Context, w: &mut Welcome) -> Option<Session> {
    let mut result = None;
    egui::CentralPanel::default()
        .frame(egui::Frame::new().fill(RAIL))
        .show(ctx, |ui| {
            let painter = ui.painter();
            let r = ui.max_rect();
            for i in 0..6 {
                let c = r.left_top() + Vec2::new(r.width() * (0.1 + 0.17 * i as f32), r.height() * (0.2 + 0.12 * (i % 3) as f32));
                painter.circle_filled(c, 120.0 + 30.0 * (i % 2) as f32, PALETTE[i].gamma_multiply(0.06));
            }
            ui.add_space((r.height() - 520.0).max(20.0) / 2.0);
            ui.vertical_centered(|ui| {
                egui::Frame::new()
                    .fill(MAIN)
                    .corner_radius(8.0)
                    .inner_margin(32.0)
                    .show(ui, |ui| {
                        ui.set_width(440.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("Voile").size(28.0).strong().color(Color32::WHITE));
                            ui.label(
                                RichText::new("Messagerie anonyme, chiffrée de bout en bout, sans compte ni serveur.")
                                    .color(MUTED),
                            );
                        });
                        ui.add_space(20.0);
                        if w.vault_exists {
                            field_label(ui, "PHRASE SECRÈTE DU COFFRE");
                            let r = text_field(ui, &mut w.pass, "Votre phrase secrète", true);
                            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            ui.add_space(12.0);
                            ui.vertical_centered_justified(|ui| {
                                if accent_button(ui, "Déverrouiller").clicked() || enter {
                                    match store::load(&w.pass) {
                                        Ok((p, k, salt)) => match crypto::identity_from_hex(&p.secret) {
                                            Some(id) => {
                                                result = Some(Session::new(ctx, id, p, Some((k, salt))));
                                            }
                                            None => w.error = "Identité corrompue.".into(),
                                        },
                                        Err(e) => w.error = e,
                                    }
                                    zeroize::Zeroize::zeroize(&mut w.pass);
                                }
                            });
                        } else {
                            field_label(ui, "PSEUDONYME (VISIBLE PAR VOS CONTACTS)");
                            ui.horizontal(|ui| {
                                ui.allocate_ui(Vec2::new(360.0, 36.0), |ui| text_field(ui, &mut w.name, "Pseudonyme", false));
                                if ui.button("🎲").on_hover_text("Tirer un autre pseudonyme").clicked() {
                                    w.name = random_pseudonym();
                                }
                            });
                            ui.add_space(8.0);
                            field_label(ui, "PHRASE SECRÈTE (12 CARACTÈRES MINIMUM)");
                            text_field(ui, &mut w.pass, "Chiffre votre coffre sur cet appareil", true);
                            ui.add_space(8.0);
                            field_label(ui, "CONFIRMER LA PHRASE SECRÈTE");
                            text_field(ui, &mut w.pass2, "Retapez-la", true);
                            ui.add_space(12.0);
                            ui.vertical_centered_justified(|ui| {
                                if accent_button(ui, "Créer mon identité").clicked() {
                                    let name = w.name.trim().to_string();
                                    if name.is_empty() {
                                        w.error = "Choisissez un pseudonyme.".into();
                                    } else if w.pass.chars().count() < 12 {
                                        w.error = "La phrase secrète doit faire au moins 12 caractères.".into();
                                    } else if w.pass != w.pass2 {
                                        w.error = "Les deux phrases ne correspondent pas.".into();
                                    } else {
                                        let id = crypto::new_identity();
                                        let salt = crypto::random_bytes::<16>();
                                        let key = crypto::derive_vault_key(&w.pass, &salt);
                                        let p = Profile {
                                            secret: crypto::hex(&id.to_bytes()),
                                            name,
                                            contacts: vec![],
                                            spaces: vec![],
                                            settings: Settings::default(),
                                            kems: Default::default(),
                                            avatar: String::new(),
                                            bio: String::new(),
                                            status: "online".into(),
                                            banner: 0,
                                            cards: Default::default(),
                                            dsas: Default::default(),
                                            dsa_ids: Default::default(),
                                            blocked: Default::default(),
                                        };
                                        match store::save(&p, &key, &salt) {
                                            Ok(()) => result = Some(Session::new(ctx, id, p, Some((key, salt)))),
                                            Err(e) => w.error = format!("Enregistrement impossible : {e}"),
                                        }
                                        zeroize::Zeroize::zeroize(&mut w.pass);
                                        zeroize::Zeroize::zeroize(&mut w.pass2);
                                    }
                                }
                            });
                        }
                        ui.add_space(8.0);
                        ui.vertical_centered_justified(|ui| {
                            if ui
                                .add(egui::Button::new("Session éphémère (rien n'est enregistré)").min_size(Vec2::new(0.0, 32.0)))
                                .clicked()
                            {
                                let id = crypto::new_identity();
                                let p = Profile {
                                    secret: String::new(),
                                    name: if w.name.trim().is_empty() { random_pseudonym() } else { w.name.trim().to_string() },
                                    contacts: vec![],
                                    spaces: vec![],
                                    settings: Settings::default(),
                                    kems: Default::default(),
                                    avatar: String::new(),
                                    bio: String::new(),
                                    status: "online".into(),
                                    banner: 0,
                                    cards: Default::default(),
                                    dsas: Default::default(),
                                    dsa_ids: Default::default(),
                                    blocked: Default::default(),
                                };
                                result = Some(Session::new(ctx, id, p, None));
                            }
                        });
                        if !w.error.is_empty() {
                            ui.add_space(8.0);
                            ui.label(RichText::new(&w.error).color(RED));
                        }
                        ui.add_space(14.0);
                        ui.label(
                            RichText::new(
                                "Aucun e-mail, aucun numéro. Votre identité est une clé créée sur cet appareil. \
                                 Les messages ne transitent par aucun serveur central.",
                            )
                            .size(12.0)
                            .color(MUTED),
                        );
                    });
            });
        });
    result
}

enum Action {
    None,
    Lock,
    Panic,
}

fn main_ui(ctx: &egui::Context, s: &mut Session) -> Action {
    let mut action = Action::None;
    rail(ctx, s);
    sidebar(ctx, s);
    if let View::Space(si, _) = s.view {
        if si < s.p.spaces.len() {
            members_panel(ctx, s, si);
        }
    }
    match s.view.clone() {
        View::Home(None) => friends_view(ctx, s),
        _ => chat_view(ctx, s),
    }
    modals(ctx, s, &mut action);
    if let Some((msg, until)) = s.toast.clone() {
        if ctx.input(|i| i.time) > until {
            s.toast = None;
        } else {
            egui::Area::new(egui::Id::new("toast"))
                .anchor(Align2::CENTER_BOTTOM, Vec2::new(0.0, -90.0))
                .show(ctx, |ui| {
                    egui::Frame::new().fill(RAIL).corner_radius(6.0).inner_margin(10.0).show(ui, |ui| {
                        ui.label(msg);
                    });
                });
        }
    }
    action
}

fn rail_item(ui: &mut egui::Ui, label: &str, color: Color32, selected: bool, unread: bool, tip: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(48.0), Sense::click());
    let hovered = resp.hovered();
    let p = ui.painter();
    let radius = if selected || hovered { 16.0 } else { 24.0 };
    let fill = if selected || hovered { color } else { SELECTED };
    p.rect_filled(rect, radius, fill);
    p.text(rect.center(), Align2::CENTER_CENTER, label, FontId::proportional(17.0), Color32::WHITE);
    let pill_h = if selected { 40.0 } else if hovered { 20.0 } else if unread { 8.0 } else { 0.0 };
    if pill_h > 0.0 {
        let x = rect.left() - 12.0;
        let pill = egui::Rect::from_center_size(egui::pos2(x + 2.0, rect.center().y), Vec2::new(8.0, pill_h));
        p.rect_filled(pill, 4.0, Color32::WHITE);
    }
    resp.on_hover_text(tip)
}

fn rail(ctx: &egui::Context, s: &mut Session) {
    egui::SidePanel::left("rail")
        .exact_width(72.0)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(RAIL).inner_margin(egui::Margin { left: 0, right: 0, top: 12, bottom: 12 }))
        .show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                let home = matches!(s.view, View::Home(_));
                let dm_unread = s.p.contacts.iter().any(|c| c.unread);
                if rail_item(ui, "V", ACCENT, home, dm_unread, "Messages privés").clicked() {
                    s.view = View::Home(None);
                }
                ui.add_space(2.0);
                let (r, _) = ui.allocate_exact_size(Vec2::new(32.0, 2.0), Sense::hover());
                ui.painter().rect_filled(r, 1.0, SELECTED);
                ui.add_space(2.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        for i in 0..s.p.spaces.len() {
                            let sp = &s.p.spaces[i];
                            let sel = matches!(s.view, View::Space(si, _) if si == i);
                            let unread = sp.channels.iter().any(|c| c.unread);
                            if rail_item(ui, &short_initials(&sp.name), color_for(&sp.id), sel, unread, &sp.name).clicked() {
                                s.view = View::Space(i, 0);
                            }
                        }
                        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(48.0), Sense::click());
                        let h = resp.hovered();
                        ui.painter().rect_filled(rect, if h { 16.0 } else { 24.0 }, if h { GREEN } else { SELECTED });
                        ui.painter().text(
                            rect.center(),
                            Align2::CENTER_CENTER,
                            "+",
                            FontId::proportional(24.0),
                            if h { Color32::WHITE } else { GREEN },
                        );
                        if resp.on_hover_text("Créer ou rejoindre un espace").clicked() {
                            s.field.clear();
                            s.field2.clear();
                            s.modal = Some(Modal::AddSpace);
                        }
                    });
                });
            });
        });
}

fn list_row(ui: &mut egui::Ui, selected: bool, height: f32) -> (egui::Rect, egui::Response) {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, height), Sense::click());
    let bg = if selected {
        Some(SELECTED)
    } else if resp.hovered() {
        Some(HOVER)
    } else {
        None
    };
    if let Some(bg) = bg {
        ui.painter().rect_filled(rect, 4.0, bg);
    }
    (rect, resp)
}

fn sidebar(ctx: &egui::Context, s: &mut Session) {
    egui::SidePanel::left("sidebar")
        .exact_width(240.0)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(SIDEBAR))
        .show(ctx, |ui| {
            egui::TopBottomPanel::bottom("userbar")
                .exact_height(54.0)
                .show_separator_line(false)
                .frame(egui::Frame::new().fill(USERBAR).inner_margin(egui::Margin::symmetric(8, 8)))
                .show_inside(ui, |ui| user_bar(ui, s));
            egui::TopBottomPanel::bottom("torbar")
                .exact_height(34.0)
                .show_separator_line(false)
                .frame(egui::Frame::new().fill(USERBAR).inner_margin(egui::Margin { left: 10, right: 10, top: 6, bottom: 0 }))
                .show_inside(ui, |ui| tor_bar(ui, s));
            if s.voice.is_some() {
                egui::TopBottomPanel::bottom("voicebar")
                    .show_separator_line(false)
                    .frame(egui::Frame::new().fill(USERBAR).inner_margin(egui::Margin { left: 10, right: 8, top: 8, bottom: 4 }))
                    .show_inside(ui, |ui| voice_bar(ui, s));
            }
            egui::CentralPanel::default()
                .frame(egui::Frame::new())
                .show_inside(ui, |ui| match s.view.clone() {
                    View::Space(si, ci) if si < s.p.spaces.len() => space_sidebar(ui, s, si, ci),
                    _ => home_sidebar(ui, s),
                });
        });
}

fn sidebar_header(ui: &mut egui::Ui, title: &str) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.0), Sense::click());
    let p = ui.painter();
    if resp.hovered() {
        p.rect_filled(rect, 0.0, HOVER);
    }
    p.text(
        rect.left_center() + Vec2::new(16.0, 0.0),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(15.5),
        Color32::WHITE,
    );
    p.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0_f32, RAIL));
    // Chevron
    let c = rect.right_center() - Vec2::new(22.0, 0.0);
    p.add(egui::Shape::convex_polygon(
        vec![c + Vec2::new(-5.0, -3.0), c + Vec2::new(5.0, -3.0), c + Vec2::new(0.0, 3.0)],
        MUTED,
        Stroke::NONE,
    ));
    resp
}

fn space_sidebar(ui: &mut egui::Ui, s: &mut Session, si: usize, ci: usize) {
    let name = s.p.spaces[si].name.clone();
    let header = sidebar_header(ui, &name);
    let owner = s.p.spaces[si].owner == s.me;
    if header.clicked() {
        s.modal = Some(Modal::Invite(s.invite_code(si)));
    }
    header.on_hover_text("Inviter des personnes");
    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Frame::new().inner_margin(egui::Margin { left: 8, right: 8, top: 16, bottom: 8 }).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("  SALONS TEXTUELS").size(12.0).strong().color(MUTED));
                if owner {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Label::new(RichText::new("+").size(18.0).color(MUTED)).sense(Sense::click()))
                            .on_hover_text("Créer un salon")
                            .clicked()
                        {
                            s.field.clear();
                            s.modal = Some(Modal::NewChannel);
                        }
                    });
                }
            });
            ui.add_space(2.0);
            for i in 0..s.p.spaces[si].channels.len() {
                let sel = i == ci;
                let (rect, resp) = list_row(ui, sel, 32.0);
                let ch = &s.p.spaces[si].channels[i];
                let col = if sel || ch.unread { Color32::WHITE } else { MUTED };
                let p = ui.painter();
                p.text(rect.left_center() + Vec2::new(10.0, 0.0), Align2::LEFT_CENTER, "#", FontId::proportional(19.0), MUTED);
                p.text(rect.left_center() + Vec2::new(30.0, 0.0), Align2::LEFT_CENTER, &ch.name, FontId::proportional(15.0), col);
                if ch.unread && !sel {
                    let pill = egui::Rect::from_center_size(egui::pos2(rect.left() - 6.0, rect.center().y), Vec2::new(6.0, 8.0));
                    p.rect_filled(pill, 3.0, Color32::WHITE);
                }
                if resp.clicked() {
                    s.view = View::Space(si, i);
                    s.p.spaces[si].channels[i].unread = false;
                }
            }
            ui.add_space(14.0);
            ui.label(RichText::new("  SALONS VOCAUX").size(12.0).strong().color(MUTED));
            ui.add_space(2.0);
            let room = space_room(&s.p.spaces[si].id);
            let here = s.voice.as_ref().map(|v| v.room == room).unwrap_or(false);
            let (rect, resp) = list_row(ui, here, 32.0);
            let p = ui.painter();
            p.text(rect.left_center() + Vec2::new(8.0, 0.0), Align2::LEFT_CENTER, "🔊", FontId::proportional(15.0), MUTED);
            p.text(rect.left_center() + Vec2::new(30.0, 0.0), Align2::LEFT_CENTER, "Vocal", FontId::proportional(15.0), if here { Color32::WHITE } else { MUTED });
            if resp.on_hover_text(if here { "Vous êtes dans ce salon" } else { "Rejoindre le salon vocal" }).clicked() && !here {
                let ctx = ui.ctx().clone();
                s.join_voice(room.clone(), &ctx);
            }
            voice_members(ui, s, &room);
            ui.add_space(16.0);
            ui.label(RichText::new("  🔒 Chiffré de pair à pair").size(12.0).color(MUTED));
        });
    });
}

fn home_sidebar(ui: &mut egui::Ui, s: &mut Session) {
    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 10)).show(ui, |ui| {
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 28.0), Sense::click());
        ui.painter().rect_filled(rect, 4.0, RAIL);
        ui.painter().text(
            rect.left_center() + Vec2::new(8.0, 0.0),
            Align2::LEFT_CENTER,
            "Ajouter un contact par adresse",
            FontId::proportional(13.0),
            MUTED,
        );
        if resp.clicked() {
            s.view = View::Home(None);
            s.friends_tab = FriendsTab::Add;
        }
    });
    ui.painter().line_segment(
        [ui.cursor().left_top(), ui.cursor().left_top() + Vec2::new(240.0, 0.0)],
        Stroke::new(1.0_f32, RAIL),
    );
    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Frame::new().inner_margin(egui::Margin { left: 8, right: 8, top: 8, bottom: 8 }).show(ui, |ui| {
            let sel = s.view == View::Home(None);
            let (rect, resp) = list_row(ui, sel, 42.0);
            ui.painter().text(rect.left_center() + Vec2::new(14.0, 0.0), Align2::LEFT_CENTER, "👥", FontId::proportional(18.0), TEXT);
            ui.painter().text(
                rect.left_center() + Vec2::new(46.0, 0.0),
                Align2::LEFT_CENTER,
                "Amis",
                FontId::proportional(15.5),
                if sel { Color32::WHITE } else { TEXT },
            );
            if resp.clicked() {
                s.view = View::Home(None);
            }
            ui.add_space(12.0);
            ui.label(RichText::new("  MESSAGES PRIVÉS").size(12.0).strong().color(MUTED));
            ui.add_space(2.0);
            for i in 0..s.p.contacts.len() {
                let key = s.p.contacts[i].key.clone();
                let sel = s.view == View::Home(Some(key.clone()));
                let (rect, resp) = list_row(ui, sel, 42.0);
                let c = &s.p.contacts[i];
                let online = s.visible(&key);
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect.shrink2(Vec2::new(8.0, 5.0))));
                child.horizontal_centered(|ui| {
                    avatar(ui, &c.key, &c.name, 32.0, Some(online));
                    ui.add_space(4.0);
                    let col = if sel || c.unread { Color32::WHITE } else { MUTED };
                    ui.label(RichText::new(&c.name).color(col).size(15.0));
                    if c.verified {
                        ui.label(RichText::new("✔").color(GREEN).size(12.0)).on_hover_text("Identité vérifiée");
                    }
                    if c.unread {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                            ui.painter().circle_filled(r.center(), 5.0, RED);
                        });
                    }
                });
                if resp.clicked() {
                    s.view = View::Home(Some(key.clone()));
                    s.p.contacts[i].unread = false;
                }
            }
            if s.p.contacts.is_empty() {
                ui.label(RichText::new("  Aucun contact pour l'instant.").size(13.0).color(MUTED));
            }
        });
    });
}

fn user_bar(ui: &mut egui::Ui, s: &mut Session) {
    ui.horizontal_centered(|ui| {
        let a = avatar(ui, &s.me, &s.p.name, 32.0, Some(true));
        let v = ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            ui.label(RichText::new(&s.p.name).strong().color(Color32::WHITE).size(14.0));
            let st = STATUSES.iter().find(|(k, _)| *k == s.p.status).map(|(_, l)| *l).unwrap_or("En ligne");
            ui.label(RichText::new(st).size(11.5).color(MUTED));
        });
        let v = ui.interact(v.response.rect, egui::Id::new("me_name"), Sense::click());
        if a.on_hover_text("Mon profil").clicked() || v.clicked() {
            s.modal = Some(Modal::Me);
        }
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.spacing_mut().item_spacing.x = 2.0;
            if ui.add(egui::Button::new(RichText::new("⚙").size(18.0)).frame(false)).on_hover_text("Réglages").clicked() {
                s.field = s.p.name.clone();
                s.field2 = s.p.settings.relays.join(", ");
                s.modal = Some(Modal::Settings);
            }
            let (m, d) = (s.self_mute, s.self_deaf);
            let deaf_tip = if d { "Réactiver le son" } else { "Mettre en sourdine" };
            if toggle_icon(ui, "🎧", d).on_hover_text(deaf_tip).clicked() {
                s.set_mute(m, !d);
            }
            let mic_tip = if m || d { "Réactiver le micro" } else { "Couper le micro" };
            if toggle_icon(ui, "🎤", m || d).on_hover_text(mic_tip).clicked() {
                if d {
                    s.set_mute(false, false);
                } else {
                    s.set_mute(!m, false);
                }
            }
            let label = if s.vault.is_some() { "🔒" } else { "👻" };
            let tip = if s.vault.is_some() {
                "Coffre chiffré sur cet appareil"
            } else {
                "Session éphémère : rien n'est enregistré"
            };
            ui.label(RichText::new(label).size(15.0)).on_hover_text(tip);
        });
    });
}

/// Interrupteur dessiné : vert à droite quand il est activé.
fn switch(ui: &mut egui::Ui, on: bool) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(Vec2::new(34.0, 18.0), Sense::click());
    let t = ui.ctx().animate_bool(resp.id, on);
    let p = ui.painter();
    p.rect_filled(r, 9.0, if on { GREEN } else { SELECTED });
    let x = egui::lerp(r.left() + 9.0..=r.right() - 9.0, t);
    p.circle_filled(egui::pos2(x, r.center().y), 7.0, Color32::WHITE);
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Bandeau du mode anonyme, toujours visible : état de Tor et interrupteur.
fn tor_bar(ui: &mut egui::Ui, s: &mut Session) {
    let on = s.p.settings.tor;
    let (text, col, tip) = match (on, s.tor_status()) {
        (false, _) => (
            "Mode anonyme coupé".to_string(),
            Color32::from_rgb(0xF0, 0xB2, 0x32),
            "Connexions rapides par un relais, qui peut voir votre adresse IP et à qui vous parlez.\nVos messages restent chiffrés.".to_string(),
        ),
        (true, TorStatus::Ready) => (
            "Anonyme · Tor".to_string(),
            GREEN,
            "Tout passe par Tor : personne ne voit votre adresse IP ni à qui vous parlez.".to_string(),
        ),
        (true, TorStatus::Publishing) => (
            "Tor : presque prêt…".to_string(),
            Color32::from_rgb(0xF0, 0xB2, 0x32),
            "Vous pouvez déjà joindre vos contacts. Eux pourront vous joindre dans un instant.".to_string(),
        ),
        (true, TorStatus::Connecting(p)) => (
            format!("Connexion à Tor… {p} %"),
            Color32::from_rgb(0xF0, 0xB2, 0x32),
            "La première connexion peut prendre une minute.".to_string(),
        ),
        (true, TorStatus::Failed(e)) => (
            "Tor bloqué".to_string(),
            RED,
            format!("Rien ne part tant que Tor ne marche pas : votre adresse IP reste protégée.\n{e}"),
        ),
    };
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 4.5, col);
        ui.label(RichText::new(text).size(12.5).color(col)).on_hover_text(&tip);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let hint = if on { "Couper le mode anonyme" } else { "Activer le mode anonyme (Tor)" };
            if switch(ui, on).on_hover_text(hint).clicked() {
                let ctx = ui.ctx().clone();
                s.set_tor(!on, &ctx);
            }
        });
    });
}

fn members_panel(ctx: &egui::Context, s: &mut Session, si: usize) {
    egui::SidePanel::right("members")
        .exact_width(240.0)
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(SIDEBAR).inner_margin(egui::Margin { left: 8, right: 8, top: 60, bottom: 8 }))
        .show(ctx, |ui| {
            let mut s_open: Option<String> = None;
            let sp = &s.p.spaces[si];
            let mut on: Vec<(String, String)> = vec![];
            let mut off: Vec<(String, String)> = vec![];
            for (k, n) in &sp.members {
                let name = if *k == s.me { s.p.name.clone() } else { n.clone() };
                if *k == s.me || s.visible(k) {
                    on.push((k.clone(), name));
                } else {
                    off.push((k.clone(), name));
                }
            }
            if !sp.members.contains_key(&s.me) {
                on.push((s.me.clone(), s.p.name.clone()));
            }
            egui::ScrollArea::vertical().show(ui, |ui| {
                for (title, list, online) in [("EN LIGNE", &on, true), ("HORS LIGNE", &off, false)] {
                    if list.is_empty() {
                        continue;
                    }
                    ui.label(RichText::new(format!("  {title} — {}", list.len())).size(12.0).strong().color(MUTED));
                    for (k, n) in list.iter() {
                        let (rect, resp) = list_row(ui, false, 42.0);
                        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect.shrink2(Vec2::new(8.0, 5.0))));
                        child.horizontal_centered(|ui| {
                            if !online {
                                ui.set_opacity(0.45);
                            }
                            avatar(ui, k, n, 32.0, Some(online));
                            ui.add_space(4.0);
                            let crown = if *k == sp.owner { " 👑" } else { "" };
                            ui.label(RichText::new(format!("{n}{crown}")).size(15.0).color(if online { TEXT } else { MUTED }));
                        });
                        if resp.on_hover_text(format!("Empreinte : {}", crypto::fingerprint(k))).clicked() {
                            s_open = Some(k.clone());
                        }
                    }
                    ui.add_space(12.0);
                }
            });
            if let Some(k) = s_open {
                s.modal = Some(if k == s.me { Modal::Me } else { Modal::User(k) });
            }
        });
}

fn header_bar(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.0), Sense::hover());
    ui.painter().line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0_f32, RAIL));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect.shrink2(Vec2::new(16.0, 8.0))));
    child.horizontal_centered(add);
}

fn timer_combo(ui: &mut egui::Ui, s: &mut Session) {
    let before = s.p.settings.timer_secs;
    egui::ComboBox::from_id_salt("timer")
        .selected_text(format!("⏱ {}", timer_label(s.p.settings.timer_secs)))
        .show_ui(ui, |ui| {
            for v in [0, 300, 3600, 86400, 604800] {
                ui.selectable_value(&mut s.p.settings.timer_secs, v, timer_label(v));
            }
        })
        .response
        .on_hover_text("Messages éphémères : vos nouveaux messages s'effacent partout après ce délai");
    if before != s.p.settings.timer_secs {
        s.dirty = true;
    }
}

fn chat_view(ctx: &egui::Context, s: &mut Session) {
    egui::CentralPanel::default().frame(egui::Frame::new().fill(MAIN)).show(ctx, |ui| {
        let (title, placeholder, verified_key) = match s.view.clone() {
            View::Space(si, ci) => {
                let ch = s.p.spaces.get(si).and_then(|sp| sp.channels.get(ci)).map(|c| c.name.clone()).unwrap_or_default();
                (format!("# {ch}"), format!("Envoyer un message dans #{ch}"), None)
            }
            View::Home(Some(k)) => {
                let n = s.display_name(&k);
                (format!("@ {n}"), format!("Envoyer un message à @{n}"), Some(k))
            }
            View::Home(None) => (String::new(), String::new(), None),
        };
        header_bar(ui, |ui| {
            ui.label(RichText::new(&title).size(16.0).strong().color(Color32::WHITE));
            if let Some(k) = &verified_key {
                let v = s.p.contacts.iter().find(|c| &c.key == k).map(|c| c.verified).unwrap_or(false);
                let online = s.visible(k);
                dot_label(ui, if online { "en ligne" } else { "hors ligne" }, if online { GREEN } else { MUTED }, 12.5);
                if v {
                    ui.label(RichText::new("✔ vérifié").size(12.5).color(GREEN));
                } else if ui.small_button("Vérifier l'identité").clicked() {
                    s.modal = Some(Modal::Verify(k.clone()));
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                timer_combo(ui, s);
                if let Some(k) = &verified_key {
                    let room = dm_room(&s.me, k);
                    let in_call = s.voice.as_ref().map(|v| v.room == room).unwrap_or(false);
                    if in_call {
                        if danger_button(ui, "Raccrocher").clicked() {
                            s.leave_voice();
                        }
                    } else if ui
                        .add(egui::Button::new(RichText::new("📞 Appeler").color(Color32::WHITE)).fill(GREEN).corner_radius(4.0))
                        .on_hover_text("Appel vocal chiffré de bout en bout")
                        .clicked()
                    {
                        let ctx = ui.ctx().clone();
                        s.join_voice(room, &ctx);
                    }
                }
                ui.label(RichText::new("🔒 Chiffré de bout en bout").size(12.5).color(MUTED));
            });
        });
        video_stage(ui, s);
        if let Some(k) = verified_key.clone() {
            let room = dm_room(&s.me, &k);
            let in_call = s.voice.as_ref().map(|v| v.room == room).unwrap_or(false);
            let they_in = s.voice_rooms.get(&room).map(|r| r.contains_key(&k)).unwrap_or(false);
            if in_call || they_in {
                call_panel(ui, s, &room, &k, in_call);
            }
        }

        // Zone de saisie en bas.
        egui::TopBottomPanel::bottom("composer")
            .show_separator_line(false)
            .frame(egui::Frame::new().inner_margin(egui::Margin { left: 16, right: 16, top: 0, bottom: 20 }))
            .show_inside(ui, |ui| {
                if let Some(a) = s.attach.clone() {
                    egui::Frame::new().fill(INPUT).corner_radius(8.0).inner_margin(10.0).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let icon = match a.kind.as_str() {
                                "image" => "🖼",
                                "voice" => "🎤",
                                _ => "📄",
                            };
                            ui.label(RichText::new(icon).size(20.0));
                            ui.label(RichText::new(&a.name).color(Color32::WHITE));
                            ui.label(RichText::new(media::human_size(a.size)).size(12.0).color(MUTED));
                            if a.kind == "image" {
                                ui.label(RichText::new("· métadonnées retirées").size(12.0).color(MUTED));
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if close_x(ui, 14.0, RED).on_hover_text("Retirer").clicked() {
                                    s.attach = None;
                                }
                            });
                        });
                    });
                    ui.add_space(6.0);
                }
                egui::Frame::new().fill(INPUT).corner_radius(8.0).inner_margin(egui::Margin::symmetric(12, 12)).show(ui, |ui| {
                    if let Some(rec) = &s.recorder {
                        let (ms, lvl) = (rec.elapsed_ms(), rec.level());
                        let mut action = 0;
                        ui.horizontal(|ui| {
                            let blink = (ms / 500) % 2 == 0;
                            let (dr, _) = ui.allocate_exact_size(Vec2::splat(12.0), Sense::hover());
                            ui.painter().circle_filled(dr.center(), 5.0, if blink { RED } else { INPUT });
                            ui.label(RichText::new(format!("Enregistrement {}", media::fmt_dur(ms))).color(Color32::WHITE));
                            let (r, _) = ui.allocate_exact_size(Vec2::new(160.0, 8.0), Sense::hover());
                            ui.painter().rect_filled(r, 4.0, RAIL);
                            let w = r.width() * ((lvl + 60.0) / 60.0).clamp(0.0, 1.0);
                            ui.painter().rect_filled(egui::Rect::from_min_size(r.min, Vec2::new(w, 8.0)), 4.0, GREEN);
                            ui.label(RichText::new(format!("max {}", media::fmt_dur(media::MAX_VOICE_MS))).size(12.0).color(MUTED));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if accent_button(ui, "Envoyer").clicked() {
                                    action = 1;
                                }
                                if ui.button("Annuler").clicked() {
                                    action = 2;
                                }
                            });
                        });
                        match action {
                            1 => s.stop_recording(true),
                            2 => s.stop_recording(false),
                            _ => {}
                        }
                        return;
                    }
                    ui.horizontal(|ui| {
                        let (pr, presp) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::click());
                        ui.painter().circle_filled(pr.center(), 12.0, if presp.hovered() { TEXT } else { MUTED });
                        ui.painter().text(pr.center(), Align2::CENTER_CENTER, "+", FontId::proportional(20.0), INPUT);
                        if presp.on_hover_text("Joindre une image ou un fichier (ou glissez-le sur la fenêtre)").clicked() {
                            if let Some(path) = rfd::FileDialog::new().set_title("Joindre un fichier").pick_file() {
                                let ctx = ui.ctx().clone();
                                s.attach_path(&path, &ctx);
                            }
                        }
                        ui.add_space(4.0);
                        let r = ui.add(
                            egui::TextEdit::singleline(&mut s.input)
                                .text_color(Color32::WHITE)
                                .hint_text(RichText::new(&placeholder).color(HINT))
                                .frame(false)
                                .desired_width(ui.available_width() - 72.0)
                                .char_limit(4000),
                        );
                        if ui
                            .add(egui::Button::new(RichText::new("🎤").size(17.0).color(MUTED)).frame(false))
                            .on_hover_text("Enregistrer un message vocal")
                            .clicked()
                        {
                            match Recorder::start() {
                                Ok(rc) => s.recorder = Some(rc),
                                Err(e) => s.toast = Some((e, ui.input(|i| i.time) + 5.0)),
                            }
                        }
                        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            s.send_current();
                            r.request_focus();
                        }
                        let (r, resp) = ui.allocate_exact_size(Vec2::new(24.0, 20.0), Sense::click());
                        let col = if resp.hovered() { Color32::WHITE } else { MUTED };
                        let c = r.center();
                        ui.painter().add(egui::Shape::convex_polygon(
                            vec![c + Vec2::new(-8.0, -8.0), c + Vec2::new(9.0, 0.0), c + Vec2::new(-8.0, 8.0), c + Vec2::new(-4.0, 0.0)],
                            col,
                            Stroke::NONE,
                        ));
                        if resp.on_hover_text("Envoyer (Entrée)").clicked() {
                            s.send_current();
                        }
                    });
                });
            });

        egui::CentralPanel::default().frame(egui::Frame::new()).show_inside(ui, |ui| {
            let msgs: Vec<Message> = match s.view.clone() {
                View::Space(si, ci) => s.p.spaces.get(si).and_then(|sp| sp.channels.get(ci)).map(|c| c.messages.clone()).unwrap_or_default(),
                View::Home(Some(k)) => s.p.contacts.iter().find(|c| c.key == k).map(|c| c.dm.clone()).unwrap_or_default(),
                View::Home(None) => vec![],
            };
            egui::ScrollArea::vertical().stick_to_bottom(true).auto_shrink(false).show(ui, |ui| {
                ui.add_space(16.0);
                welcome_banner(ui, &title);
                let mut prev: Option<&Message> = None;
                for m in &msgs {
                    let grouped = prev.map(|p| p.author == m.author && m.ts - p.ts < 420).unwrap_or(false);
                    message_row(ui, s, m, grouped);
                    prev = Some(m);
                }
                ui.add_space(8.0);
            });
        });
    });
}

fn welcome_banner(ui: &mut egui::Ui, title: &str) {
    egui::Frame::new().inner_margin(egui::Margin { left: 16, right: 16, top: 0, bottom: 12 }).show(ui, |ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(68.0), Sense::hover());
        ui.painter().circle_filled(r.center(), 34.0, SELECTED);
        ui.painter().text(r.center(), Align2::CENTER_CENTER, if title.starts_with('#') { "#" } else { "@" }, FontId::proportional(38.0), Color32::WHITE);
        ui.label(RichText::new(format!("Bienvenue dans {}", title.trim_start_matches(['#', '@', ' ']))).size(26.0).strong().color(Color32::WHITE));
        ui.label(RichText::new("C'est le début de la conversation. Les messages sont signés par leur auteur et chiffrés entre chaque pair ; aucun serveur ne les voit.").color(MUTED));
    });
    let y = ui.cursor().top();
    let x = ui.max_rect().x_range();
    ui.painter().line_segment([egui::pos2(x.min + 16.0, y), egui::pos2(x.max - 16.0, y)], Stroke::new(1.0_f32, SELECTED));
    ui.add_space(12.0);
}

fn message_row(ui: &mut egui::Ui, s: &mut Session, m: &Message, grouped: bool) {
    let name = if m.author == s.me { s.p.name.clone() } else { m.author_name.clone() };
    let mut open_user = false;
    let resp = egui::Frame::new()
        .inner_margin(egui::Margin { left: 16, right: 48, top: if grouped { 1 } else { 12 }, bottom: 1 })
        .show(ui, |ui| {
            ui.horizontal_top(|ui| {
                if grouped {
                    ui.add_space(56.0);
                } else {
                    open_user |= avatar(ui, &m.author, &name, 40.0, None).on_hover_cursor(egui::CursorIcon::PointingHand).clicked();
                    ui.add_space(8.0);
                }
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    if !grouped {
                        ui.horizontal(|ui| {
                            let n = ui.add(
                                egui::Label::new(RichText::new(&name).strong().size(15.5).color(color_for(&m.author)))
                                    .sense(Sense::click()),
                            );
                            open_user |= n.on_hover_cursor(egui::CursorIcon::PointingHand).clicked();
                            ui.label(RichText::new(fmt_time(m.ts)).size(12.0).color(MUTED));
                            if m.expires.is_some() {
                                ui.label(RichText::new("⏱").size(12.0).color(MUTED)).on_hover_text("Message éphémère");
                            }
                        });
                    }
                    let col = if m.pending { MUTED } else { TEXT };
                    if s.p.blocked.contains(&m.author) {
                        ui.label(RichText::new("🚫 Message masqué : vous avez bloqué cette personne.").italics().size(13.5).color(MUTED));
                        return;
                    }
                    if !m.text.is_empty() {
                        ui.add(egui::Label::new(RichText::new(&m.text).color(col).size(15.0)).wrap());
                    }
                    if let Some(a) = &m.att {
                        attachment_view(ui, s, &m.id, a);
                    }
                    if m.via_mail && m.author == s.me {
                        ui.label(
                            RichText::new("📮 Scellé dans une boîte aux lettres : il arrivera dès que la personne se connectera")
                                .size(11.5)
                                .color(MUTED),
                        );
                    } else if m.pending {
                        ui.label(RichText::new("En attente : sera envoyé quand ce contact ou une boîte aux lettres sera joignable").size(11.5).color(MUTED));
                    }
                });
            });
        })
        .response;
    if resp.hovered() {
        ui.painter().rect_filled(resp.rect, 0.0, Color32::from_black_alpha(18));
    }
    if open_user {
        s.modal = Some(if m.author == s.me { Modal::Me } else { Modal::User(m.author.clone()) });
    }
}

/// Image, message vocal ou fichier dans un message.
fn attachment_view(ui: &mut egui::Ui, s: &mut Session, id: &str, a: &Attachment) {
    let now_t = ui.input(|i| i.time);
    match a.kind.as_str() {
        "image" => {
            if !s.media_tex.contains_key(id) {
                if let Some(img) = media::decode_image(&a.data) {
                    let t = ui.ctx().load_texture(format!("img-{id}"), img, egui::TextureOptions::LINEAR);
                    s.media_tex.insert(id.to_string(), t);
                }
            }
            match s.media_tex.get(id) {
                Some(t) => {
                    let [w, h] = t.size();
                    let scale = (400.0 / w as f32).min(300.0 / h as f32).min(1.0);
                    let size = Vec2::new(w as f32 * scale, h as f32 * scale);
                    let r = ui.add(egui::Image::new((t.id(), size)).corner_radius(8.0).sense(Sense::click()));
                    if r.on_hover_cursor(egui::CursorIcon::ZoomIn).clicked() {
                        s.modal = Some(Modal::Image(id.to_string(), a.clone()));
                    }
                }
                None => {
                    ui.label(RichText::new("🖼 Image illisible").color(MUTED));
                }
            }
        }
        "voice" => {
            let bars = s
                .waves
                .entry(id.to_string())
                .or_insert_with(|| media::waveform(&media::voice_samples(a), 48))
                .clone();
            let playing = s.player.as_ref().filter(|(pid, _)| pid == id).map(|(_, p)| p.progress());
            egui::Frame::new().fill(SIDEBAR).corner_radius(20.0).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (br, bresp) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
                    ui.painter().circle_filled(br.center(), 15.0, ACCENT);
                    let c = br.center();
                    if playing.is_some() {
                        ui.painter().rect_filled(egui::Rect::from_center_size(c, Vec2::splat(10.0)), 1.0, Color32::WHITE);
                    } else {
                        ui.painter().add(egui::Shape::convex_polygon(
                            vec![c + Vec2::new(-4.0, -6.0), c + Vec2::new(7.0, 0.0), c + Vec2::new(-4.0, 6.0)],
                            Color32::WHITE,
                            Stroke::NONE,
                        ));
                    }
                    if bresp.on_hover_text(if playing.is_some() { "Arrêter" } else { "Écouter" }).clicked() {
                        if playing.is_some() {
                            s.player = None;
                        } else {
                            match Player::play(media::voice_samples(a)) {
                                Ok(p) => s.player = Some((id.to_string(), p)),
                                Err(e) => s.toast = Some((e, now_t + 5.0)),
                            }
                        }
                    }
                    let (wr, _) = ui.allocate_exact_size(Vec2::new(48.0 * 4.0, 28.0), Sense::hover());
                    let prog = playing.unwrap_or(0.0);
                    for (i, b) in bars.iter().enumerate() {
                        let x = wr.left() + i as f32 * 4.0 + 1.5;
                        let h = (b * 24.0).max(3.0);
                        let col = if (i as f32 / bars.len() as f32) < prog { Color32::WHITE } else { MUTED };
                        ui.painter().line_segment([egui::pos2(x, wr.center().y - h / 2.0), egui::pos2(x, wr.center().y + h / 2.0)], Stroke::new(2.5_f32, col));
                    }
                    ui.label(RichText::new(media::fmt_dur(a.dur_ms)).size(12.5).color(MUTED));
                    if ui.small_button("⬇").on_hover_text("Enregistrer dans Téléchargements").clicked() {
                        save_att(s, a, now_t);
                    }
                });
            });
        }
        _ => {
            egui::Frame::new().fill(SIDEBAR).stroke(Stroke::new(1.0_f32, RAIL)).corner_radius(8.0).inner_margin(12.0).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("📄").size(26.0));
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new(&a.name).color(Color32::from_rgb(0x00, 0xA8, 0xFC)));
                        ui.label(RichText::new(media::human_size(a.size)).size(12.0).color(MUTED));
                        if guard::is_dangerous(&a.name) {
                            ui.label(
                                RichText::new("⚠ Ce fichier peut lancer un programme. Ne l'ouvrez que si vous faites confiance à l'expéditeur.")
                                    .size(12.0)
                                    .color(Color32::from_rgb(0xF0, 0xB2, 0x32)),
                            );
                        }
                    });
                    ui.add_space(12.0);
                    if ui.button("⬇ Enregistrer").on_hover_text(guard::SAVE_HINT).clicked() {
                        save_att(s, a, now_t);
                    }
                });
            });
        }
    }
}

fn save_att(s: &mut Session, a: &Attachment, now_t: f64) {
    let msg = match media::save_to_downloads(a) {
        Ok(p) => format!("Enregistré : {}", p.file_name().and_then(|n| n.to_str()).unwrap_or("")),
        Err(e) => format!("Enregistrement impossible : {e}"),
    };
    s.toast = Some((msg, now_t + 5.0));
}

fn friends_view(ctx: &egui::Context, s: &mut Session) {
    egui::CentralPanel::default().frame(egui::Frame::new().fill(MAIN)).show(ctx, |ui| {
        header_bar(ui, |ui| {
            ui.label(RichText::new("👥  Amis").size(16.0).strong().color(Color32::WHITE));
            ui.add_space(8.0);
            for (tab, label) in [(FriendsTab::Online, "En ligne"), (FriendsTab::All, "Tous")] {
                let sel = s.friends_tab == tab;
                if ui
                    .add(egui::Button::new(RichText::new(label).color(if sel { Color32::WHITE } else { MUTED })).fill(if sel { SELECTED } else { Color32::TRANSPARENT }).corner_radius(4.0))
                    .clicked()
                {
                    s.friends_tab = tab;
                }
            }
            let sel = s.friends_tab == FriendsTab::Add;
            let b = egui::Button::new(RichText::new("Ajouter un ami").color(if sel { GREEN } else { Color32::WHITE }))
                .fill(if sel { Color32::TRANSPARENT } else { GREEN })
                .corner_radius(4.0);
            if ui.add(b).clicked() {
                s.friends_tab = FriendsTab::Add;
            }
        });
        egui::Frame::new().inner_margin(egui::Margin { left: 30, right: 30, top: 16, bottom: 16 }).show(ui, |ui| {
            match s.friends_tab {
                FriendsTab::Add => add_friend(ui, s),
                tab => {
                    let list: Vec<(String, String, bool, bool)> = s
                        .p
                        .contacts
                        .iter()
                        .map(|c| (c.key.clone(), c.name.clone(), s.visible(&c.key), c.verified))
                        .chain(
                            s.online
                                .iter()
                                .filter(|(k, _)| !s.p.contacts.iter().any(|c| &c.key == *k))
                                .map(|(k, p)| (k.clone(), p.name.clone(), true, false)),
                        )
                        .filter(|(_, _, on, _)| tab == FriendsTab::All || *on)
                        .collect();
                    let title = if tab == FriendsTab::Online { "EN LIGNE" } else { "TOUS LES CONTACTS" };
                    ui.label(RichText::new(format!("{title} — {}", list.len())).size(12.0).strong().color(MUTED));
                    ui.add_space(8.0);
                    if list.is_empty() {
                        ui.add_space(60.0);
                        ui.vertical_centered(|ui| {
                            ui.label(RichText::new("Personne par ici pour l'instant.").size(16.0).color(MUTED));
                            ui.label(RichText::new("Partagez votre adresse ou ajoutez celle d'un ami.").color(MUTED));
                        });
                    }
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for (k, n, on, verified) in list {
                            let (rect, _) = list_row(ui, false, 60.0);
                            ui.painter().line_segment([rect.left_top(), rect.right_top()], Stroke::new(1.0_f32, SELECTED));
                            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect.shrink2(Vec2::new(10.0, 10.0))));
                            child.horizontal_centered(|ui| {
                                if avatar(ui, &k, &n, 36.0, Some(on)).on_hover_text("Voir le profil").clicked() {
                                    s.modal = Some(Modal::User(k.clone()));
                                }
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(&n).strong().color(Color32::WHITE));
                                        if verified {
                                            ui.label(RichText::new("✔ vérifié").size(12.0).color(GREEN));
                                        }
                                    });
                                    ui.label(RichText::new(format!("{} · {}", if on { "En ligne" } else { "Hors ligne" }, crypto::fingerprint(&k))).size(12.5).color(MUTED));
                                });
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.button("Profil").clicked() {
                                        s.modal = Some(Modal::User(k.clone()));
                                    }
                                    if ui.button("Vérifier").clicked() {
                                        s.modal = Some(Modal::Verify(k.clone()));
                                    }
                                    if ui.button("💬 Message").clicked() {
                                        s.contact_mut(&k);
                                        s.view = View::Home(Some(k.clone()));
                                    }
                                });
                            });
                        }
                    });
                }
            }
        });
    });
}

fn add_friend(ui: &mut egui::Ui, s: &mut Session) {
    ui.label(RichText::new("AJOUTER UN AMI").size(15.0).strong().color(Color32::WHITE));
    ui.label(
        RichText::new("Collez le code ami de la personne. C'est tout : Voile la retrouve tout seul, où qu'elle soit, même derrière une box internet. Comparez ensuite vos numéros de sécurité.")
            .color(MUTED),
    );
    ui.add_space(10.0);
    let mut go = false;
    ui.horizontal(|ui| {
        ui.allocate_ui(Vec2::new(ui.available_width() - 200.0, 40.0), |ui| {
            let r = text_field(ui, &mut s.add_addr, "Code ami (collez-le en entier)", false);
            go |= r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        });
        go |= accent_button(ui, "Ajouter").clicked();
    });
    if go && !s.add_addr.trim().is_empty() {
        let raw = s.add_addr.trim().to_lowercase();
        let full: String = raw.trim_start_matches("voile-ami:").chars().filter(|c| !c.is_whitespace()).collect();
        // Code ami = clé (64 caractères) + « - » + empreinte post-quantique (32 caractères).
        let (code, pq_expect) = match full.split_once('-') {
            Some((k, p)) if crate::net::is_key(k) && p.len() == 32 && p.chars().all(|c| c.is_ascii_hexdigit()) => (k.to_string(), Some(p.to_string())),
            _ => (full.clone(), None),
        };
        let now_t = ui.input(|i| i.time);
        if crate::net::is_key(&code) {
            if code == s.me {
                s.toast = Some(("C'est votre propre code.".into(), now_t + 4.0));
            } else {
                let c = s.contact_mut(&code);
                if c.name == "Inconnu" {
                    c.name = "Nouveau contact".into();
                }
                c.addr = Some(code.clone());
                if let Some(p) = pq_expect {
                    if !s.p.dsas.contains_key(&code) {
                        s.p.dsa_ids.insert(code.clone(), p);
                    }
                }
                s.dirty = true;
                if let Some(n) = &s.net {
                    n.connect(code.clone(), false);
                }
                s.toast = Some(("Contact ajouté. Connexion automatique en cours…".into(), now_t + 5.0));
                s.add_addr.clear();
            }
        } else if code.contains(':') {
            // Adresse ip:port ou .onion:port, pour les réseaux locaux ou Tor.
            if let Some(n) = &s.net {
                n.connect(code.clone(), false);
            }
            s.toast = Some((format!("Connexion à {code}…"), now_t + 4.0));
            s.add_addr.clear();
        } else {
            s.toast = Some(("Ce code ami n'est pas valide : collez-le en entier (97 caractères).".into(), now_t + 5.0));
        }
    }
    ui.add_space(24.0);
    let code = s.friend_code();
    let fp = crypto::fingerprint(&s.me);
    egui::Frame::new().fill(SIDEBAR).corner_radius(8.0).inner_margin(16.0).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new("VOTRE CODE AMI : À ENVOYER À VOS AMIS").size(12.0).strong().color(MUTED));
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(&code).monospace().size(12.5).color(Color32::WHITE));
            if ui.small_button("Copier").clicked() {
                ui.ctx().copy_text(code.clone());
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Votre empreinte :").color(MUTED));
            ui.label(RichText::new(&fp).monospace().color(Color32::WHITE));
        });
        ui.add_space(6.0);
        let text = if s.p.settings.tor {
            "Mode anonyme : Voile trouve vos amis par Tor avec ce seul code. Personne ne voit votre adresse IP ni à qui vous parlez. La première connexion peut prendre une minute."
        } else if s.p.settings.hide_ip {
            "Connexion rapide par un relais chiffré : vos contacts ne voient pas votre adresse IP, mais le relais la voit. Les amis en mode anonyme sont joints par Tor."
        } else {
            "Connexion directe quand c'est possible : plus rapide, mais vos contacts peuvent voir votre adresse IP."
        };
        ui.label(RichText::new(text).size(12.5).color(MUTED));
        ui.label(RichText::new("🔒 Chiffrement hybride post-quantique (X25519 + ML-KEM-768)").size(12.5).color(MUTED));
        ui.label(RichText::new("🔏 Signatures hybrides post-quantiques (Ed25519 + ML-DSA-65)").size(12.5).color(MUTED));
    });
}

fn modal_window(ctx: &egui::Context, title: &str, open: &mut bool, add: impl FnOnce(&mut egui::Ui)) {
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new("modal_bg")).order(egui::Order::Middle).fixed_pos(screen.min).show(ctx, |ui| {
        let (r, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
        ui.painter().rect_filled(r, 0.0, Color32::from_black_alpha(170));
        if resp.clicked() {
            *open = false;
        }
    });
    egui::Window::new(title)
        .order(egui::Order::Foreground)
        .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
        .collapsible(false)
        .auto_sized()
        .title_bar(false)
        .frame(egui::Frame::new().fill(MAIN).corner_radius(8.0).inner_margin(24.0))
        .show(ctx, |ui| {
            ui.set_width(460.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).size(20.0).strong().color(Color32::WHITE));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if close_x(ui, 18.0, MUTED).clicked() {
                        *open = false;
                    }
                });
            });
            ui.add_space(10.0);
            egui::ScrollArea::vertical().max_height((screen.height() - 160.0).max(200.0)).show(ui, add);
        });
}

/// Pastille de couleur suivie d'un texte (la police n'a pas le caractère « ● »).
fn dot_label(ui: &mut egui::Ui, text: &str, col: Color32, size: f32) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 5.0;
        let (r, _) = ui.allocate_exact_size(Vec2::splat(size * 0.6), Sense::hover());
        ui.painter().circle_filled(r.center(), size * 0.3, col);
        ui.label(RichText::new(text).size(size).color(col));
    });
}

/// Croix de fermeture dessinée (la police n'a pas le caractère « ✕ »).
fn close_x(ui: &mut egui::Ui, size: f32, col: Color32) -> egui::Response {
    let (r, resp) = ui.allocate_exact_size(Vec2::splat(size + 6.0), Sense::click());
    let c = if resp.hovered() { Color32::WHITE } else { col };
    let q = r.shrink(3.0 + size * 0.15);
    ui.painter().line_segment([q.left_top(), q.right_bottom()], Stroke::new(2.0_f32, c));
    ui.painter().line_segment([q.right_top(), q.left_bottom()], Stroke::new(2.0_f32, c));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Couleurs de bannière proposées (0 = couleur de l'avatar).
const BANNERS: [u32; 8] = [0, 0x5865F2, 0x23A55A, 0xF0B232, 0xF23F43, 0xEB459E, 0x00A8FC, 0x1E1F22];

fn rgb(c: u32) -> Color32 {
    Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8)
}

/// Carte de profil : bannière, grande photo, nom, statut, à propos.
fn profile_card(ui: &mut egui::Ui, s: &Session, key: &str) {
    let name = s.display_name(key);
    let (bio, banner) = if key == s.me {
        (s.p.bio.clone(), s.p.banner)
    } else {
        s.p.cards.get(key).map(|c| (c.bio.clone(), c.banner)).unwrap_or_default()
    };
    let w = ui.available_width();
    let (r, _) = ui.allocate_exact_size(Vec2::new(w, 120.0), Sense::hover());
    let top = egui::Rect::from_min_size(r.min, Vec2::new(w, 64.0));
    ui.painter().rect_filled(top, egui::CornerRadius { nw: 8, ne: 8, sw: 0, se: 0 }, if banner == 0 { color_for(key) } else { rgb(banner) });
    let st = s.status_of(key);
    let online = key == s.me || st != "offline";
    let c = egui::pos2(r.left() + 52.0, top.bottom());
    ui.painter().circle_filled(c, 44.0, MAIN);
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(egui::Rect::from_center_size(c, Vec2::splat(80.0))));
    child.set_clip_rect(ui.clip_rect());
    avatar(&mut child, key, &name, 80.0, Some(online));
    ui.add_space(4.0);
    egui::Frame::new().fill(RAIL).corner_radius(8.0).inner_margin(12.0).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.label(RichText::new(&name).size(20.0).strong().color(Color32::WHITE));
        let label = if st == "offline" { "Hors ligne" } else { STATUSES.iter().find(|(k, _)| *k == st).map(|(_, l)| *l).unwrap_or("En ligne") };
        dot_label(ui, label, if st == "offline" { MUTED } else { status_color(&st) }, 12.5);
        ui.label(RichText::new(format!("Empreinte {}", crypto::fingerprint(key))).monospace().size(11.5).color(MUTED));
        if !bio.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new("À PROPOS DE MOI").size(11.5).strong().color(Color32::WHITE));
            ui.add(egui::Label::new(RichText::new(&bio).size(14.0).color(TEXT)).wrap());
        }
        if key != s.me {
            let v = s.p.contacts.iter().any(|c| c.key == key && c.verified);
            ui.add_space(4.0);
            ui.label(RichText::new(if v { "✔ Identité vérifiée" } else { "Identité pas encore vérifiée" }).size(12.0).color(if v { GREEN } else { MUTED }));
            if s.p.dsas.contains_key(key) {
                ui.label(RichText::new(format!("🔏 Clé post-quantique ML-DSA-65 épinglée ({})", &s.pq_id(key)[..8])).size(12.0).color(MUTED));
            }
        }
    });
}

/// Petite carte ancrée en bas à gauche (menu de mon profil).
fn popup_card(ctx: &egui::Context, open: &mut bool, add: impl FnOnce(&mut egui::Ui)) {
    let screen = ctx.screen_rect();
    egui::Area::new(egui::Id::new("popup_bg")).order(egui::Order::Middle).fixed_pos(screen.min).show(ctx, |ui| {
        let (_, resp) = ui.allocate_exact_size(screen.size(), Sense::click());
        if resp.clicked() {
            *open = false;
        }
    });
    egui::Area::new(egui::Id::new("popup_card"))
        .order(egui::Order::Foreground)
        .anchor(Align2::LEFT_BOTTOM, Vec2::new(80.0, -60.0))
        .show(ctx, |ui| {
            egui::Frame::new().fill(MAIN).corner_radius(8.0).inner_margin(12.0).stroke(Stroke::new(1.0_f32, RAIL)).shadow(egui::Shadow { offset: [0, 4], blur: 16, spread: 0, color: Color32::from_black_alpha(120) }).show(ui, |ui| {
                ui.set_width(300.0);
                add(ui);
            });
        });
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *open = false;
    }
}

fn modals(ctx: &egui::Context, s: &mut Session, action: &mut Action) {
    let Some(modal) = s.modal.take() else { return };
    let mut open = true;
    let mut keep: Option<Modal> = None;
    match modal {
        Modal::AddSpace => modal_window(ctx, "Créer ou rejoindre un espace", &mut open, |ui| {
            ui.label(RichText::new("Un espace regroupe des salons. Il n'est hébergé nulle part : ses membres se relaient les messages.").color(MUTED));
            ui.add_space(10.0);
            field_label(ui, "NOM DU NOUVEL ESPACE");
            text_field(ui, &mut s.field, "Ex. Atelier", false);
            ui.add_space(6.0);
            let mut done = false;
            ui.vertical_centered_justified(|ui| {
                if accent_button(ui, "Créer").clicked() && !s.field.trim().is_empty() {
                    let n = s.field.trim().to_string();
                    s.create_space(&n);
                    done = true;
                }
            });
            ui.add_space(16.0);
            field_label(ui, "OU COLLER UN CODE D'INVITATION");
            text_field(ui, &mut s.field2, "voile:…", false);
            ui.add_space(6.0);
            ui.vertical_centered_justified(|ui| {
                if ui.add(egui::Button::new("Rejoindre").min_size(Vec2::new(0.0, 32.0))).clicked() {
                    let code = s.field2.clone();
                    match s.join_space(&code) {
                        Ok(()) => done = true,
                        Err(e) => s.toast = Some((e, ui.input(|i| i.time) + 4.0)),
                    }
                }
            });
            if !done {
                keep = Some(Modal::AddSpace);
            }
        }),
        Modal::Invite(code) => modal_window(ctx, "Inviter des personnes", &mut open, |ui| {
            ui.label(RichText::new("Envoyez ce code par un canal sûr. Il contient la clé secrète de l'espace : quiconque l'a peut le rejoindre.").color(MUTED));
            ui.add_space(8.0);
            let mut c = code.clone();
            egui::Frame::new().fill(RAIL).corner_radius(4.0).inner_margin(10.0).show(ui, |ui| {
                ui.add(egui::TextEdit::multiline(&mut c).text_color(Color32::WHITE).desired_rows(3).frame(false).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if accent_button(ui, "Copier le code").clicked() {
                    ui.ctx().copy_text(code.clone());
                }
            });
            keep = Some(Modal::Invite(code.clone()));
        }),
        Modal::NewChannel => modal_window(ctx, "Créer un salon", &mut open, |ui| {
            field_label(ui, "NOM DU SALON");
            let r = text_field(ui, &mut s.field, "nouveau-salon", false);
            let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(8.0);
            let mut done = false;
            if accent_button(ui, "Créer le salon").clicked() || enter {
                if let View::Space(si, _) = s.view {
                    let n = s.field.clone();
                    s.add_channel(si, &n);
                }
                done = true;
            }
            if !done {
                keep = Some(Modal::NewChannel);
            }
        }),
        Modal::Verify(key) => modal_window(ctx, "Vérifier l'identité", &mut open, |ui| {
            let name = s.display_name(&key);
            ui.label(RichText::new(format!("Comparez ce numéro avec {name}, de vive voix ou en personne. S'il est identique des deux côtés, personne ne s'est interposé.")).color(MUTED));
            ui.add_space(10.0);
            egui::Frame::new().fill(RAIL).corner_radius(6.0).inner_margin(14.0).show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(crypto::safety_number(&s.me, &s.pq_id(&s.me), &key, &s.pq_id(&key))).monospace().size(20.0).color(Color32::WHITE));
                });
            });
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Empreinte de {name} : {}", crypto::fingerprint(&key))).size(12.5).color(MUTED));
            if s.pq_id(&key).is_empty() {
                ui.label(RichText::new("⚠ La clé post-quantique de cette personne n'est pas encore connue : connectez-vous une fois avant de comparer, le numéro changera.").size(12.5).color(Color32::from_rgb(0xF0, 0xB2, 0x32)));
            } else {
                ui.label(RichText::new("🔏 Le numéro couvre aussi les clés post-quantiques ML-DSA-65 des deux côtés.").size(12.5).color(MUTED));
            }
            ui.add_space(10.0);
            let mut done = false;
            if accent_button(ui, "Les numéros correspondent").clicked() {
                s.contact_mut(&key).verified = true;
                s.dirty = true;
                done = true;
            }
            if !done {
                keep = Some(Modal::Verify(key.clone()));
            }
        }),
        Modal::Settings => modal_window(ctx, "Réglages de confidentialité", &mut open, |ui| {
            if accent_button(ui, "✏ Modifier mon profil (photo, pseudonyme, à propos)").clicked() {
                s.field = s.p.name.clone();
                s.bio_edit = s.p.bio.clone();
                keep = Some(Modal::EditProfile);
                return;
            }
            ui.add_space(8.0);
            field_label(ui, "PSEUDONYME");
            text_field(ui, &mut s.field, "Pseudonyme", false);
            ui.add_space(10.0);
            let mut changed = false;
            changed |= ui
                .checkbox(&mut s.p.settings.keep_history, "Garder l'historique des messages (chiffré sur cet appareil)")
                .changed();
            ui.label(RichText::new("Désactivé : les messages disparaissent à la fermeture.").size(12.0).color(MUTED));
            ui.add_space(6.0);
            if !guard::CAN_HIDE_WINDOW {
                ui.label(RichText::new("Ce système ne permet pas de cacher Voile dans les captures d'écran.").size(12.0).color(MUTED));
            } else if ui
                .checkbox(&mut s.p.settings.screen_protect, "Protéger l'écran : les captures et partages d'écran ne voient pas Voile")
                .changed()
            {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::ContentProtected(s.p.settings.screen_protect));
                changed = true;
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label("Verrouiller après une inactivité de");
                let cur = s.p.settings.auto_lock_min;
                let label = |m: u32| if m == 0 { "jamais".to_string() } else { format!("{m} min") };
                egui::ComboBox::from_id_salt("auto_lock").selected_text(label(cur)).show_ui(ui, |ui| {
                    for m in [0u32, 1, 5, 15, 30, 60] {
                        if ui.selectable_label(cur == m, label(m)).clicked() {
                            s.p.settings.auto_lock_min = m;
                            changed = true;
                        }
                    }
                });
            });
            ui.label(RichText::new("Hors appel. Votre statut passe aussi à « Inactif » après 10 min sans activité.").size(12.0).color(MUTED));
            ui.add_space(6.0);
            let mut tor = s.p.settings.tor;
            if ui.checkbox(&mut tor, "Mode anonyme : tout passer par Tor (recommandé)").changed() {
                let ctx = ui.ctx().clone();
                s.set_tor(tor, &ctx);
            }
            ui.label(RichText::new("Personne ne voit votre adresse IP ni à qui vous parlez. Appels plus lents. Aussi en bas à gauche.").size(12.0).color(MUTED));
            if !s.p.settings.tor {
                ui.add_space(6.0);
                ui.label(RichText::new("HORS MODE ANONYME").size(12.0).strong().color(Color32::WHITE));
                changed |= ui
                    .checkbox(&mut s.p.settings.hide_ip, "Cacher mon adresse IP à mes contacts (au prochain démarrage)")
                    .changed();
                ui.label(RichText::new("Tout passe par un relais qui ne peut rien lire, mais voit votre adresse IP.").size(12.0).color(MUTED));
                ui.add_space(6.0);
                changed |= ui.checkbox(&mut s.p.settings.listen, "Accepter aussi les connexions par adresse ip:port, en réseau local").changed();
                ui.add_space(10.0);
                field_label(ui, "PROXY SOCKS5 POUR LES ADRESSES IP:PORT");
                changed |= text_field(ui, &mut s.p.settings.proxy, "Vide = connexion directe", false).changed();
                ui.label(RichText::new("Avec un proxy, les codes amis passent par le Tor de Voile.").size(12.0).color(MUTED));
                ui.add_space(8.0);
                field_label(ui, "ADRESSE À METTRE DANS LES INVITATIONS");
                changed |= text_field(ui, &mut s.p.settings.public_addr, "Vide = votre code ami", false).changed();
            }
            ui.add_space(12.0);
            ui.label(RichText::new("MESSAGES HORS LIGNE").size(12.0).strong().color(Color32::WHITE));
            changed |= ui
                .checkbox(&mut s.p.settings.serve_mailbox, "Servir de boîte aux lettres à mes contacts (au prochain démarrage)")
                .changed();
            ui.label(
                RichText::new("Garde jusqu'à 7 jours des messages scellés pour ceux qui sont absents. Vous ne pouvez ni les lire ni savoir qui les envoie.")
                    .size(12.0)
                    .color(MUTED),
            );
            ui.add_space(4.0);
            field_label(ui, "BOÎTES AUX LETTRES À JOINDRE (CODES SÉPARÉS PAR DES VIRGULES)");
            if text_field(ui, &mut s.field2, "Code d'une boîte aux lettres toujours allumée", false).changed() {
                s.p.settings.relays =
                    s.field2.split(',').map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).take(10).collect();
                changed = true;
            }
            if let Some(n) = &s.net {
                let (t, r) = n.mailbox_stats();
                if n.serves_mailbox() {
                    ui.label(RichText::new(format!("📮 Vous gardez {t} enveloppe(s) scellée(s) pour {r} personne(s).")).size(12.0).color(MUTED));
                }
            }
            ui.add_space(12.0);
            ui.label(RichText::new("VOIX").size(12.0).strong().color(Color32::WHITE));
            ui.horizontal(|ui| {
                changed |= ui.radio_value(&mut s.p.settings.ptt, false, "Détection de la voix").changed();
                changed |= ui.radio_value(&mut s.p.settings.ptt, true, "Appuyer pour parler (Ctrl)").changed();
            });
            if !s.p.settings.ptt {
                field_label(ui, &format!("SENSIBILITÉ : {:.0} dB", s.p.settings.vad_db));
                changed |= ui
                    .add(egui::Slider::new(&mut s.p.settings.vad_db, -100.0..=0.0).show_value(false))
                    .changed();
                if let Some(v) = &s.voice {
                    level_meter(ui, v.level(), s.p.settings.vad_db);
                } else {
                    ui.label(RichText::new("Rejoignez un salon vocal pour voir le niveau de votre micro.").size(12.0).color(MUTED));
                }
            }
            if changed {
                if let Some(n) = &s.net {
                    n.set_proxy(&s.p.settings.proxy);
                }
                s.dirty = true;
            }
            ui.add_space(14.0);
            let mut close = false;
            ui.horizontal(|ui| {
                if accent_button(ui, "Enregistrer").clicked() {
                    let n: String = s.field.trim().chars().take(32).collect();
                    if !n.is_empty() && n != s.p.name {
                        s.p.name = n;
                        s.hello_all();
                    }
                    s.dirty = true;
                    close = true;
                }
                if s.vault.is_some() && ui.add(egui::Button::new("Verrouiller").min_size(Vec2::new(0.0, 32.0))).clicked() {
                    *action = Action::Lock;
                    close = true;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if danger_button(ui, "Bouton panique").clicked() {
                        keep = Some(Modal::Panic);
                    }
                });
            });
            if !close && keep.is_none() {
                keep = Some(Modal::Settings);
            }
        }),
        Modal::Me => {
            let me = s.me.clone();
            let mut next: Option<Modal> = Some(Modal::Me);
            popup_card(ctx, &mut open, |ui| {
                profile_card(ui, s, &me);
                ui.add_space(8.0);
                ui.separator();
                field_label(ui, "STATUT");
                for (k, label) in STATUSES {
                    let sel = s.p.status == k;
                    let (r, resp) = list_row(ui, sel, 32.0);
                    let c = r.left_center() + Vec2::new(14.0, 0.0);
                    ui.painter().circle_filled(c, 5.0, status_color(k));
                    ui.painter().text(c + Vec2::new(14.0, 0.0), Align2::LEFT_CENTER, label, FontId::proportional(14.0), if sel { Color32::WHITE } else { TEXT });
                    if resp.clicked() {
                        let ctx = ui.ctx().clone();
                        s.set_my_status(k, &ctx);
                    }
                }
                let hint = match s.p.status.as_str() {
                    "dnd" => "Ne pas déranger : aucune alerte d'appel.",
                    "invisible" => "Invisible : vous apparaissez hors ligne, mais recevez tout.",
                    "idle" => "Inactif : les autres voient un croissant jaune.",
                    _ => "",
                };
                if !hint.is_empty() {
                    ui.label(RichText::new(hint).size(12.0).color(MUTED));
                }
                ui.add_space(6.0);
                ui.separator();
                ui.vertical_centered_justified(|ui| {
                    if accent_button(ui, "✏ Modifier le profil").clicked() {
                        s.field = s.p.name.clone();
                        s.bio_edit = s.p.bio.clone();
                        next = Some(Modal::EditProfile);
                    }
                    if ui.add(egui::Button::new("📋 Copier mon code ami").min_size(Vec2::new(0.0, 30.0))).clicked() {
                        ui.ctx().copy_text(s.friend_code());
                        s.toast = Some(("Code ami copié".into(), ui.input(|i| i.time) + 3.0));
                        next = None;
                    }
                });
            });
            keep = next;
        }
        Modal::EditProfile => modal_window(ctx, "Mon profil", &mut open, |ui| {
            let me = s.me.clone();
            ui.horizontal(|ui| {
                // Aperçu : photo avec la couleur de bannière en fond.
                let col = if s.p.banner == 0 { color_for(&me) } else { rgb(s.p.banner) };
                let (r, _) = ui.allocate_exact_size(Vec2::new(96.0, 96.0), Sense::hover());
                ui.painter().rect_filled(r, 8.0, col);
                let mut child = ui.new_child(egui::UiBuilder::new().max_rect(egui::Rect::from_center_size(r.center(), Vec2::splat(72.0))));
                avatar(&mut child, &me, &s.p.name, 72.0, None);
                ui.add_space(8.0);
                ui.vertical(|ui| {
                if accent_button(ui, "🖼 Changer de photo").clicked() {
                    if let Some(path) = rfd::FileDialog::new()
                        .set_title("Choisir une photo de profil")
                        .add_filter("Images", &["png", "jpg", "jpeg", "gif", "webp", "bmp"])
                        .pick_file()
                    {
                        match media::avatar_from_path(&path) {
                            Ok(b64) => {
                                s.p.avatar = b64;
                                set_face(ui.ctx(), &me, &s.p.avatar);
                                s.dirty = true;
                                s.hello_all();
                            }
                            Err(e) => s.toast = Some((e, ui.input(|i| i.time) + 5.0)),
                        }
                    }
                }
                if !s.p.avatar.is_empty() && ui.add(egui::Button::new("Retirer la photo").min_size(Vec2::new(0.0, 32.0))).clicked() {
                    s.p.avatar.clear();
                    set_face(ui.ctx(), &me, "");
                    s.dirty = true;
                    s.hello_all();
                }
                ui.label(RichText::new("Recadrée en carré et réencodée : le lieu et l'appareil sont retirés.").size(12.0).color(MUTED));
                });
            });
            ui.add_space(10.0);
            field_label(ui, "PSEUDONYME");
            text_field(ui, &mut s.field, "Pseudonyme", false);
            ui.add_space(8.0);
            field_label(ui, "À PROPOS DE MOI");
            egui::Frame::new().fill(RAIL).corner_radius(4.0).inner_margin(8.0).show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut s.bio_edit)
                        .text_color(Color32::WHITE)
                        .desired_rows(3)
                        .frame(false)
                        .desired_width(f32::INFINITY)
                        .char_limit(media::BIO_MAX)
                        .hint_text(RichText::new("Quelques mots sur vous (facultatif)").color(HINT)),
                );
            });
            ui.label(RichText::new(format!("{} / {}", s.bio_edit.chars().count(), media::BIO_MAX)).size(11.5).color(MUTED));
            ui.add_space(8.0);
            field_label(ui, "COULEUR DE BANNIÈRE");
            ui.horizontal(|ui| {
                for c in BANNERS {
                    let (r, resp) = ui.allocate_exact_size(Vec2::splat(28.0), Sense::click());
                    let col = if c == 0 { color_for(&me) } else { rgb(c) };
                    ui.painter().rect_filled(r, 4.0, col);
                    if s.p.banner == c {
                        ui.painter().rect_stroke(r.expand(2.0), 5.0, Stroke::new(2.0_f32, Color32::WHITE), egui::StrokeKind::Outside);
                    }
                    if resp.on_hover_text(if c == 0 { "Automatique" } else { "" }).clicked() {
                        s.p.banner = c;
                    }
                }
            });
            ui.add_space(14.0);
            let mut done = false;
            ui.horizontal(|ui| {
                if accent_button(ui, "Enregistrer").clicked() {
                    let n = s.field.trim();
                    if !n.is_empty() {
                        s.p.name = n.chars().take(32).collect();
                    }
                    s.p.bio = s.bio_edit.trim().chars().take(media::BIO_MAX).collect();
                    s.dirty = true;
                    s.hello_all();
                    s.toast = Some(("Profil enregistré et envoyé à vos contacts en ligne".into(), ui.input(|i| i.time) + 3.0));
                    done = true;
                }
                if ui.add(egui::Button::new("Annuler").min_size(Vec2::new(0.0, 32.0))).clicked() {
                    done = true;
                }
            });
            if !done {
                keep = Some(Modal::EditProfile);
            }
        }),
        Modal::User(key) => modal_window(ctx, "Profil", &mut open, |ui| {
            profile_card(ui, s, &key);
            ui.add_space(12.0);
            let is_contact = s.p.contacts.iter().any(|c| c.key == key);
            let verified = s.p.contacts.iter().any(|c| c.key == key && c.verified);
            let mut done = false;
            ui.horizontal(|ui| {
                if accent_button(ui, "💬 Message").clicked() {
                    s.contact_mut(&key);
                    s.view = View::Home(Some(key.clone()));
                    done = true;
                }
                if ui.add(egui::Button::new(RichText::new("📞 Appeler").color(Color32::WHITE)).fill(GREEN).min_size(Vec2::new(0.0, 32.0))).clicked() {
                    s.contact_mut(&key);
                    s.view = View::Home(Some(key.clone()));
                    let ctx = ui.ctx().clone();
                    s.join_voice(dm_room(&s.me, &key), &ctx);
                    done = true;
                }
                if !verified && ui.add(egui::Button::new("🔐 Vérifier").min_size(Vec2::new(0.0, 32.0))).clicked() {
                    keep = Some(Modal::Verify(key.clone()));
                    done = true;
                }
                if !is_contact && ui.add(egui::Button::new("➕ Ajouter").min_size(Vec2::new(0.0, 32.0))).clicked() {
                    s.contact_mut(&key);
                    s.dirty = true;
                }
            });
            ui.add_space(8.0);
            if s.p.blocked.contains(&key) {
                ui.label(RichText::new("🚫 Vous avez bloqué cette personne : elle ne peut ni vous joindre ni vous écrire.").size(12.5).color(RED));
                if ui.button("Débloquer").clicked() {
                    s.set_blocked(&key, false);
                }
            } else if ui
                .add(egui::Button::new(RichText::new("🚫 Bloquer").color(RED)).min_size(Vec2::new(0.0, 28.0)))
                .on_hover_text("Refuse ses connexions et masque ses messages, même dans les espaces")
                .clicked()
            {
                if s.voice.as_ref().map(|v| v.room == dm_room(&s.me, &key)).unwrap_or(false) {
                    s.leave_voice();
                }
                s.set_blocked(&key, true);
            }
            if !done {
                keep = Some(Modal::User(key.clone()));
            }
        }),
        Modal::Image(id, a) => modal_window(ctx, &a.name.clone(), &mut open, |ui| {
            if let Some(t) = s.media_tex.get(&id) {
                let [w, h] = t.size();
                let screen = ui.ctx().screen_rect();
                let scale = (440.0 / w as f32).min((screen.height() - 260.0).max(200.0) / h as f32).min(2.0);
                ui.add(egui::Image::new((t.id(), Vec2::new(w as f32 * scale, h as f32 * scale))).corner_radius(6.0));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(media::human_size(a.size)).size(12.0).color(MUTED));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if accent_button(ui, "⬇ Enregistrer").clicked() {
                        let t = ui.input(|i| i.time);
                        save_att(s, &a, t);
                    }
                });
            });
            keep = Some(Modal::Image(id.clone(), a.clone()));
        }),
        Modal::Panic => modal_window(ctx, "Tout effacer ?", &mut open, |ui| {
            ui.label(RichText::new("Votre identité, vos contacts, vos espaces et vos messages seront écrasés puis supprimés de cet appareil, et l'application se fermera. C'est définitif.").color(TEXT));
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if danger_button(ui, "Tout effacer maintenant").clicked() {
                    *action = Action::Panic;
                }
                if ui.add(egui::Button::new("Annuler").min_size(Vec2::new(0.0, 32.0))).clicked() {
                    keep = None;
                } else {
                    keep = Some(Modal::Panic);
                }
            });
        }),
    }
    if open {
        s.modal = keep;
    }
}

// --- Vocal -------------------------------------------------------------------

fn toggle_icon(ui: &mut egui::Ui, icon: &str, off: bool) -> egui::Response {
    let r = ui.add(egui::Button::new(RichText::new(icon).size(16.0).color(if off { RED } else { TEXT })).frame(false));
    if off {
        let rect = r.rect.shrink(4.0);
        ui.painter().line_segment([rect.left_top(), rect.right_bottom()], Stroke::new(2.0_f32, RED));
    }
    r
}

/// Avatar entouré de vert quand la personne parle.
fn voice_avatar(ui: &mut egui::Ui, key: &str, name: &str, size: f32, speaking: bool) {
    let r = avatar(ui, key, name, size, None);
    if speaking {
        ui.painter().circle_stroke(r.rect.center(), size / 2.0 + 1.5, Stroke::new(2.0_f32, GREEN));
    }
}

fn voice_members(ui: &mut egui::Ui, s: &mut Session, room: &str) {
    let members = s.room_members(room);
    for (k, n, muted, deaf, speaking) in members {
        let (rect, resp) = list_row(ui, false, 28.0);
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect.shrink2(Vec2::new(30.0, 2.0))));
        child.horizontal_centered(|ui| {
            voice_avatar(ui, &k, &n, 22.0, speaking);
            ui.label(RichText::new(&n).size(14.0).color(if speaking { Color32::WHITE } else { MUTED }));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if deaf {
                    ui.label(RichText::new("🎧").size(12.0).color(RED)).on_hover_text("En sourdine");
                } else if muted {
                    ui.label(RichText::new("🎤").size(12.0).color(RED)).on_hover_text("Micro coupé");
                }
            });
        });
        if k != s.me {
            if let Some(v) = &s.voice {
                if v.room == room {
                    resp.context_menu(|ui| {
                        ui.label(RichText::new(format!("Volume de {n}")).strong());
                        let mut pct = v.volume(&k) * 100.0;
                        if ui.add(egui::Slider::new(&mut pct, 0.0..=crate::audio::MAX_VOLUME * 100.0).suffix(" %")).changed() {
                            v.set_volume(&k, pct / 100.0);
                        }
                    });
                }
            }
        }
    }
}

fn level_meter(ui: &mut egui::Ui, level_db: f32, threshold_db: f32) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 8.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(r, 4.0, RAIL);
    let frac = |db: f32| ((db + 100.0) / 100.0).clamp(0.0, 1.0);
    let w = r.width() * frac(level_db);
    let col = if level_db >= threshold_db { GREEN } else { Color32::from_rgb(0xF0, 0xB2, 0x32) };
    p.rect_filled(egui::Rect::from_min_size(r.min, Vec2::new(w, r.height())), 4.0, col);
    let x = r.left() + r.width() * frac(threshold_db);
    p.line_segment([egui::pos2(x, r.top() - 2.0), egui::pos2(x, r.bottom() + 2.0)], Stroke::new(2.0_f32, Color32::WHITE));
}

fn voice_bar(ui: &mut egui::Ui, s: &mut Session) {
    let Some(v) = &s.voice else { return };
    let room = v.room.clone();
    let secs = v.elapsed().as_secs();
    let label = s.room_label(&room);
    let mut leave = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 0.0;
            dot_label(ui, "Vocal connecté", GREEN, 13.5);
            ui.label(RichText::new(format!("{label} · {:02}:{:02}", secs / 60, secs % 60)).size(11.5).color(MUTED));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.add(egui::Button::new(RichText::new("✆").size(16.0).color(Color32::WHITE)).fill(RED).corner_radius(4.0))
                .on_hover_text("Quitter le vocal")
                .clicked()
            {
                leave = true;
            }
        });
    });
    let mut toggle: Option<u8> = None;
    ui.horizontal(|ui| {
        let w = (ui.available_width() - 8.0) / 2.0;
        for (kind, label, on) in [
            (video::KIND_CAMERA, "📷 Caméra", s.camera.is_some()),
            (video::KIND_SCREEN, "🖥 Écran", s.screen.is_some()),
        ] {
            let b = egui::Button::new(RichText::new(label).size(12.5).color(if on { Color32::WHITE } else { TEXT }))
                .fill(if on { ACCENT } else { SELECTED })
                .corner_radius(4.0);
            let tip = if kind == video::KIND_SCREEN { "Partager votre écran (chiffré)" } else { "Activer votre caméra (chiffrée)" };
            if ui.add_sized([w, 26.0], b).on_hover_text(tip).clicked() {
                toggle = Some(kind);
            }
        }
    });
    ui.label(RichText::new("🔒 Voix et vidéo chiffrées de bout en bout").size(11.0).color(MUTED));
    if s.p.settings.ptt {
        let b = ui.add_sized(
            [ui.available_width(), 26.0],
            egui::Button::new(RichText::new("Maintenir pour parler (ou Ctrl)").size(12.5)).fill(if v.speaking() { GREEN } else { SELECTED }),
        );
        let held = b.is_pointer_button_down_on();
        ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new("ptt_btn"), held));
    } else {
        ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new("ptt_btn"), false));
    }
    if let Some(k) = toggle {
        s.toggle_video(k);
    }
    if leave {
        s.leave_voice();
    }
}

/// Vidéos de l'appel en cours : les siennes (aperçu) et celles des autres.
fn video_stage(ui: &mut egui::Ui, s: &Session) {
    let Some(v) = &s.voice else { return };
    let mut tiles: Vec<(egui::TextureHandle, String)> = vec![];
    for (kind, tex) in &s.own_videos {
        let what = if *kind == video::KIND_SCREEN { "Votre écran" } else { "Votre caméra" };
        tiles.push((tex.clone(), what.to_string()));
    }
    let mut others: Vec<_> = s.videos.iter().collect();
    others.sort_by(|a, b| a.0.cmp(b.0));
    for ((k, kind), (tex, _)) in others {
        if !s.voice_rooms.get(&v.room).map(|r| r.contains_key(k)).unwrap_or(false) {
            continue;
        }
        let n = s.display_name(k);
        let what = if *kind == video::KIND_SCREEN { format!("Écran de {n}") } else { format!("Caméra de {n}") };
        tiles.push((tex.clone(), what));
    }
    if tiles.is_empty() {
        return;
    }
    egui::Frame::new().fill(Color32::BLACK).inner_margin(10.0).show(ui, |ui| {
        ui.set_width(ui.available_width());
        let per_row = tiles.len().min(2);
        let w = (ui.available_width() - 10.0 * (per_row as f32 - 1.0)) / per_row as f32;
        for row in tiles.chunks(per_row) {
            ui.horizontal(|ui| {
                for (tex, label) in row {
                    let [tw, th] = tex.size();
                    let mut size = Vec2::new(w, w * th as f32 / tw.max(1) as f32);
                    if size.y > 360.0 {
                        size = size * (360.0 / size.y);
                    }
                    ui.vertical(|ui| {
                        ui.add(egui::Image::new((tex.id(), size)).corner_radius(6.0));
                        ui.label(RichText::new(label).size(12.0).color(MUTED));
                    });
                }
            });
        }
    });
}

/// Bandeau d'appel dans une conversation privée.
fn call_panel(ui: &mut egui::Ui, s: &mut Session, room: &str, other: &str, in_call: bool) {
    egui::Frame::new().fill(RAIL).inner_margin(egui::Margin::symmetric(16, 14)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.vertical_centered(|ui| {
            ui.horizontal(|ui| {
                let members = s.room_members(room);
                let total = 64.0 * members.len().max(1) as f32 + 16.0 * (members.len().saturating_sub(1)) as f32;
                ui.add_space(((ui.available_width() - total) / 2.0).max(0.0));
                for (k, n, muted, _deaf, speaking) in &members {
                    ui.vertical(|ui| {
                        voice_avatar(ui, k, n, 64.0, *speaking);
                        if *muted {
                            ui.label(RichText::new("🎤 coupé").size(11.0).color(RED));
                        }
                    });
                    ui.add_space(16.0);
                }
            });
            ui.add_space(6.0);
            if in_call {
                let alone = !s.voice_rooms.get(room).map(|r| r.contains_key(other)).unwrap_or(false);
                let n = s.display_name(other);
                ui.label(RichText::new(if alone { format!("Appel de {n} en cours… en attente de réponse") } else { format!("En appel avec {n}") }).color(MUTED));
            } else {
                let n = s.display_name(other);
                ui.label(RichText::new(format!("📞 {n} vous appelle")).size(16.0).strong().color(Color32::WHITE));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add_space(((ui.available_width() - 300.0) / 2.0).max(0.0));
                    if ui.add(egui::Button::new(RichText::new("Rejoindre l'appel").color(Color32::WHITE).strong()).fill(GREEN).corner_radius(4.0).min_size(Vec2::new(160.0, 32.0))).clicked() {
                        let ctx = ui.ctx().clone();
                        s.join_voice(room.to_string(), &ctx);
                    }
                    if ui.add(egui::Button::new("Ignorer").min_size(Vec2::new(100.0, 32.0))).clicked() {
                        s.toast = None;
                    }
                });
            }
        });
    });
}
