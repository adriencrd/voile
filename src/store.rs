//! Données de l'utilisateur et coffre chiffré sur disque.

use crate::crypto;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Pièce jointe : image (réencodée en JPEG, sans métadonnées), message vocal ou fichier.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Attachment {
    /// "image", "voice" ou "file"
    pub kind: String,
    pub name: String,
    /// Contenu en base64 (vocal : µ-law 16 kHz).
    pub data: String,
    #[serde(default)]
    pub size: u64,
    #[serde(default)]
    pub dur_ms: u32,
}

/// Ce qu'on sait du profil d'une personne (photo, bio, couleur de bannière).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Card {
    #[serde(default)]
    pub avatar: String,
    #[serde(default)]
    pub bio: String,
    #[serde(default)]
    pub banner: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub author: String,
    pub author_name: String,
    pub text: String,
    pub ts: i64,
    #[serde(default)]
    pub expires: Option<i64>,
    #[serde(default)]
    pub pending: bool,
    /// Déposé, scellé, dans au moins une boîte aux lettres.
    #[serde(default)]
    pub via_mail: bool,
    #[serde(default)]
    pub att: Option<Attachment>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Channel {
    pub name: String,
    #[serde(default)]
    pub messages: Vec<Message>,
    #[serde(skip)]
    pub unread: bool,
}

impl Channel {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            messages: vec![],
            unread: false,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Space {
    pub id: String,
    pub name: String,
    pub owner: String,
    pub channels: Vec<Channel>,
    #[serde(default)]
    pub members: BTreeMap<String, String>,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Contact {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub addr: Option<String>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub dm: Vec<Message>,
    #[serde(skip)]
    pub unread: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Settings {
    /// Garder l'historique des messages dans le coffre (désactivé par défaut).
    pub keep_history: bool,
    /// Accepter les connexions entrantes.
    pub listen: bool,
    pub port: u16,
    /// Proxy SOCKS5 pour les connexions sortantes (ex. Tor : 127.0.0.1:9050).
    pub proxy: String,
    /// Adresse à mettre dans les invitations (vide = adresse locale détectée).
    pub public_addr: String,
    /// Durée de vie par défaut des messages, en secondes (0 = sans limite).
    pub timer_secs: i64,
    /// Garder du courrier scellé pour ses contacts absents.
    #[serde(default = "yes")]
    pub serve_mailbox: bool,
    /// Boîtes aux lettres à joindre au démarrage.
    #[serde(default)]
    pub relays: Vec<String>,
    /// Seuil de détection de la voix, en dBFS.
    #[serde(default = "default_vad")]
    pub vad_db: f32,
    /// Appuyer pour parler au lieu de la détection de la voix.
    #[serde(default)]
    pub ptt: bool,
    /// Tout faire passer par un relais : vos contacts ne voient jamais votre adresse IP.
    #[serde(default = "yes")]
    pub hide_ip: bool,
    /// Verrouiller le coffre après tant de minutes d'inactivité de l'ordinateur (0 = jamais).
    #[serde(default = "default_lock")]
    pub auto_lock_min: u32,
    /// Mode anonyme : tout passe par Tor (activé par défaut).
    #[serde(default = "yes")]
    pub tor: bool,
    /// Empêcher les captures et partages d'écran de voir la fenêtre.
    #[serde(default = "yes")]
    pub screen_protect: bool,
}

fn default_lock() -> u32 {
    15
}

fn yes() -> bool {
    true
}

fn default_vad() -> f32 {
    crate::audio::DEFAULT_VAD_DB
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            keep_history: false,
            listen: true,
            port: 47800,
            proxy: String::new(),
            public_addr: String::new(),
            timer_secs: 0,
            serve_mailbox: true,
            relays: vec![],
            vad_db: crate::audio::DEFAULT_VAD_DB,
            ptt: false,
            hide_ip: true,
            auto_lock_min: default_lock(),
            screen_protect: true,
            tor: true,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    pub secret: String,
    pub name: String,
    #[serde(default)]
    pub contacts: Vec<Contact>,
    #[serde(default)]
    pub spaces: Vec<Space>,
    #[serde(default)]
    pub settings: Settings,
    /// Clés ML-KEM durables des personnes rencontrées (base64), pour le courrier post-quantique.
    #[serde(default)]
    pub kems: BTreeMap<String, String>,
    /// Ma photo de profil (JPEG 256 px, base64).
    #[serde(default)]
    pub avatar: String,
    /// « À propos de moi » (190 caractères au plus).
    #[serde(default)]
    pub bio: String,
    /// "online", "idle", "dnd" ou "invisible".
    #[serde(default = "default_status")]
    pub status: String,
    /// Couleur de bannière (0xRRGGBB, 0 = couleur de l'avatar).
    #[serde(default)]
    pub banner: u32,
    /// Profils des autres.
    #[serde(default)]
    pub cards: BTreeMap<String, Card>,
    /// Clés ML-DSA-65 épinglées (base64) : la signature post-quantique de chaque personne.
    #[serde(default)]
    pub dsas: BTreeMap<String, String>,
    /// Empreintes ML-DSA attendues, lues dans un code ami (avant la première connexion).
    #[serde(default)]
    pub dsa_ids: BTreeMap<String, String>,
    /// Personnes bloquées : connexions refusées, messages ignorés.
    #[serde(default)]
    pub blocked: BTreeSet<String>,
}

fn default_status() -> String {
    "online".into()
}

const MAGIC: &[u8] = b"VOILE1";

pub fn vault_path() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Voile")
        .join("vault.bin")
}

/// Données de Tor : annuaire du réseau et relais d'entrée choisis (jamais les clés).
pub fn tor_dir() -> PathBuf {
    vault_path().with_file_name("tor")
}

pub fn vault_exists() -> bool {
    vault_path().exists()
}

pub fn save(profile: &Profile, key: &[u8; 32], salt: &[u8; 16]) -> Result<(), String> {
    let mut p = profile.clone();
    if !p.settings.keep_history {
        for s in &mut p.spaces {
            for c in &mut s.channels {
                c.messages.clear();
            }
        }
        for c in &mut p.contacts {
            c.dm.clear();
        }
    }
    let json = serde_json::to_vec(&p).map_err(|e| e.to_string())?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(salt);
    out.extend(crypto::vault_seal(key, &json));
    let path = vault_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, &out).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

pub fn load(pass: &str) -> Result<(Profile, [u8; 32], [u8; 16]), String> {
    let data = std::fs::read(vault_path()).map_err(|_| "Coffre introuvable.".to_string())?;
    if data.len() < MAGIC.len() + 16 || &data[..MAGIC.len()] != MAGIC {
        return Err("Coffre illisible.".into());
    }
    let salt: [u8; 16] = data[MAGIC.len()..MAGIC.len() + 16].try_into().unwrap();
    let key = crypto::derive_vault_key(pass, &salt);
    let pt = crypto::vault_open(&key, &data[MAGIC.len() + 16..])
        .ok_or_else(|| "Phrase secrète incorrecte.".to_string())?;
    let p: Profile = serde_json::from_slice(&pt).map_err(|e| e.to_string())?;
    Ok((p, key, salt))
}

/// Écrase le coffre avec du bruit puis le supprime.
pub fn wipe() {
    let path = vault_path();
    if let Ok(meta) = std::fs::metadata(&path) {
        let noise: Vec<u8> = (0..meta.len()).map(|_| rand::random::<u8>()).collect();
        let _ = std::fs::write(&path, noise);
        let _ = std::fs::remove_file(&path);
    }
    let _ = std::fs::remove_dir_all(tor_dir());
}
