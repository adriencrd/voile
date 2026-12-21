//! Boîte aux lettres : messages scellés pour un destinataire hors ligne.
//!
//! L'enveloppe est chiffrée pour le destinataire en hybride post-quantique :
//! X25519 (clé Ed25519 convertie) + ML-KEM-768 (clé durable dérivée de son
//! identité), HKDF-SHA256 puis XChaCha20-Poly1305. La boîte qui la
//! garde ne voit que la clé du destinataire et une taille arrondie : ni le
//! texte, ni l'expéditeur (caché et signé à l'intérieur).

use crate::crypto;
use base64::Engine;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    Key, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};

/// Conservation maximale d'une enveloppe (estimé, règle propre à Voile).
pub const RETENTION_SECS: i64 = 7 * 24 * 3600;
pub const MAX_PER_RECIPIENT: usize = 200;
pub const MAX_TOTAL: usize = 5000;
/// Une enveloppe peut porter une pièce jointe (estimé : 12 Mo).
pub const MAX_BLOB: usize = 12 * 1024 * 1024;
/// Volume total gardé par une boîte (estimé : 256 Mo).
pub const MAX_TOTAL_BYTES: usize = 256 * 1024 * 1024;
/// Enveloppes envoyées par trame lors d'une relève.
pub const CHUNK: usize = 20;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Serialize, Deserialize)]
struct Inner {
    from: String,
    to: String,
    ts: i64,
    wire: String,
    sig: String,
    /// Signature ML-DSA-65 (base64), en plus d'Ed25519.
    #[serde(default)]
    pqsig: String,
}

fn signing_bytes(to: &str, ts: i64, wire: &str) -> Vec<u8> {
    format!("voile-mail|{to}|{ts}|{wire}").into_bytes()
}

const VERSION: u8 = 2;

fn derive(shared: &[u8; 32], kem_ss: &[u8; 32], eph: &[u8; 32], recip: &[u8; 32], kem_ct: &[u8]) -> [u8; 32] {
    let salt = [eph.as_slice(), recip.as_slice(), kem_ct].concat();
    let ikm = [shared.as_slice(), kem_ss.as_slice()].concat();
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut k = [0u8; 32];
    hk.expand(b"voile-mailbox-v2-hybride-pq", &mut k).expect("hkdf");
    k
}

fn recipient_point(to_hex: &str) -> Option<[u8; 32]> {
    let b: [u8; 32] = crypto::unhex(to_hex)?.try_into().ok()?;
    let vk = VerifyingKey::from_bytes(&b).ok()?;
    Some(vk.to_montgomery().to_bytes())
}

/// Scelle `wire_json` pour `to` (dont `to_kem` est la clé ML-KEM), signé par `me`.
/// Renvoie l'enveloppe en base64.
pub fn seal(me: &SigningKey, dsa: &crate::pq::Dsa, to: &str, to_kem: &[u8], wire_json: &str) -> Option<String> {
    let recip = recipient_point(to)?;
    let (kem_ct, mut kem_ss) = crate::pq::encapsulate(to_kem)?;
    let ts = chrono::Utc::now().timestamp();
    let inner = Inner {
        from: crypto::public_hex(me),
        to: to.to_string(),
        ts,
        wire: wire_json.to_string(),
        sig: crypto::sign(me, &signing_bytes(to, ts, wire_json)),
        pqsig: B64.encode(dsa.sign(b"voile-mail", &signing_bytes(to, ts, wire_json))),
    };
    let pt = crypto::pad(&serde_json::to_vec(&inner).ok()?);
    let eph = EphemeralSecret::random_from_rng(OsRng);
    let eph_pub = XPublic::from(&eph);
    let shared = eph.diffie_hellman(&XPublic::from(recip));
    if !shared.was_contributory() {
        return None;
    }
    let mut key = derive(shared.as_bytes(), &kem_ss, eph_pub.as_bytes(), &recip, &kem_ct);
    zeroize::Zeroize::zeroize(&mut kem_ss);
    let nonce = crypto::random_bytes::<24>();
    let c = XChaCha20Poly1305::new(Key::from_slice(&key));
    zeroize::Zeroize::zeroize(&mut key);
    let ct = c.encrypt(XNonce::from_slice(&nonce), pt.as_slice()).ok()?;
    let mut out = vec![VERSION];
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&nonce);
    out.extend(ct);
    if out.len() > MAX_BLOB {
        return None;
    }
    Some(B64.encode(out))
}

/// Ouvre une enveloppe reçue : renvoie (expéditeur vérifié, horodatage, message).
/// `pinned` donne la clé ML-DSA déjà connue d'un expéditeur : si elle existe, sa signature post-quantique est exigée.
pub fn open(
    me: &SigningKey,
    kem: &crate::pq::Dk,
    blob: &str,
    pinned: &dyn Fn(&str) -> Option<Vec<u8>>,
) -> Option<(String, i64, String)> {
    let data = B64.decode(blob).ok()?;
    const CT: usize = crate::pq::CT_LEN;
    if data.len() < 1 + 32 + CT + 24 + 16 || data[0] != VERSION {
        return None;
    }
    let data = &data[1..];
    let eph: [u8; 32] = data[..32].try_into().ok()?;
    let kem_ct = &data[32..32 + CT];
    let nonce = &data[32 + CT..56 + CT];
    let mut kem_ss = crate::pq::decapsulate(kem, kem_ct)?;
    let secret = StaticSecret::from(me.to_scalar_bytes());
    let my_point = me.verifying_key().to_montgomery().to_bytes();
    let shared = secret.diffie_hellman(&XPublic::from(eph));
    if !shared.was_contributory() {
        return None;
    }
    let mut key = derive(shared.as_bytes(), &kem_ss, &eph, &my_point, kem_ct);
    zeroize::Zeroize::zeroize(&mut kem_ss);
    let c = XChaCha20Poly1305::new(Key::from_slice(&key));
    zeroize::Zeroize::zeroize(&mut key);
    let pt = c.decrypt(XNonce::from_slice(nonce), &data[56 + CT..]).ok()?;
    let inner: Inner = serde_json::from_slice(&crypto::unpad(&pt)?).ok()?;
    if inner.to != crypto::public_hex(me) || inner.from == inner.to {
        return None;
    }
    let sb = signing_bytes(&inner.to, inner.ts, &inner.wire);
    if !crypto::verify(&inner.from, &sb, &inner.sig) {
        return None;
    }
    if let Some(vk) = pinned(&inner.from) {
        let sig = B64.decode(&inner.pqsig).ok()?;
        if !crate::pq::dsa_verify(&vk, b"voile-mail", &sb, &sig) {
            return None;
        }
    }
    Some((inner.from, inner.ts, inner.wire))
}

/// Le stockage d'une boîte aux lettres (en mémoire, ou dans un fichier en mode autonome).
#[derive(Default, Serialize, Deserialize)]
pub struct Mailbox {
    boxes: HashMap<String, VecDeque<(i64, String)>>,
    /// À enregistrer.
    #[serde(skip)]
    pub dirty: bool,
}

/// Référence d'une enveloppe, pour confirmer sa réception.
pub fn blob_id(blob: &str) -> String {
    crypto::hex(&<Sha256 as sha2::Digest>::digest(blob.as_bytes())[..16])
}

impl Mailbox {
    pub fn total(&self) -> usize {
        self.boxes.values().map(|b| b.len()).sum()
    }

    pub fn recipients(&self) -> usize {
        self.boxes.values().filter(|b| !b.is_empty()).count()
    }

    fn purge(&mut self, now: i64) {
        for b in self.boxes.values_mut() {
            b.retain(|(t, _)| now - t < RETENTION_SECS);
        }
        self.boxes.retain(|_, b| !b.is_empty());
    }

    /// Garde une enveloppe. Refuse au-delà des limites.
    pub fn deposit(&mut self, to: &str, blob: String) -> bool {
        let now = chrono::Utc::now().timestamp();
        self.purge(now);
        if blob.len() > MAX_BLOB * 4 / 3 + 4 || to.len() != 64 || crypto::unhex(to).is_none() {
            return false;
        }
        let used: usize = self.boxes.values().flat_map(|b| b.iter().map(|(_, x)| x.len())).sum();
        if self.total() >= MAX_TOTAL || used + blob.len() > MAX_TOTAL_BYTES {
            return false;
        }
        let b = self.boxes.entry(to.to_string()).or_default();
        if b.iter().any(|(_, x)| *x == blob) {
            return true;
        }
        if b.len() >= MAX_PER_RECIPIENT {
            b.pop_front();
        }
        b.push_back((now, blob));
        self.dirty = true;
        true
    }

    /// Tout le courrier de `who`. Il reste dans la boîte jusqu'à `confirm`.
    pub fn pending(&mut self, who: &str) -> Vec<String> {
        self.purge(chrono::Utc::now().timestamp());
        self.boxes.get(who).map(|b| b.iter().map(|(_, x)| x.clone()).collect()).unwrap_or_default()
    }

    /// `who` a bien reçu ces enveloppes : elles sont effacées.
    pub fn confirm(&mut self, who: &str, ids: &[String]) {
        if let Some(b) = self.boxes.get_mut(who) {
            let before = b.len();
            b.retain(|(_, x)| !ids.contains(&blob_id(x)));
            self.dirty |= b.len() != before;
            if b.is_empty() {
                self.boxes.remove(who);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let a = crypto::new_identity();
        let b = crypto::new_identity();
        let a_dsa = crate::pq::Dsa::from_identity(&a);
        let blob = seal(&a, &a_dsa, &crypto::public_hex(&b), &crate::pq::identity_ek(&b), "{\"t\":\"Ping\"}").unwrap();
        let none = |_: &str| None;
        let (from, _, w) = open(&b, &crate::pq::identity_dk(&b), &blob, &none).unwrap();
        // Avec la clé ML-DSA épinglée de l'expéditeur, la signature post-quantique est vérifiée.
        let vk = a_dsa.vk().to_vec();
        assert!(open(&b, &crate::pq::identity_dk(&b), &blob, &|_| Some(vk.clone())).is_some());
        assert_eq!(from, crypto::public_hex(&a));
        assert_eq!(w, "{\"t\":\"Ping\"}");
        // Un tiers ne peut pas l'ouvrir.
        let c = crypto::new_identity();
        assert!(open(&c, &crate::pq::identity_dk(&c), &blob, &none).is_none());
        // Même avec la bonne clé X25519, sans la clé ML-KEM on n'ouvre rien.
        assert!(open(&b, &crate::pq::identity_dk(&c), &blob, &none).is_none());
    }

    #[test]
    fn mailbox_limits() {
        let mut m = Mailbox::default();
        let to = "ab".repeat(32);
        for i in 0..(MAX_PER_RECIPIENT + 5) {
            assert!(m.deposit(&to, format!("blob{i}")));
        }
        assert_eq!(m.total(), MAX_PER_RECIPIENT);
        let got = m.pending(&to);
        assert_eq!(got.len(), MAX_PER_RECIPIENT);
        // Rien n'est effacé avant la confirmation.
        assert_eq!(m.total(), MAX_PER_RECIPIENT);
        m.confirm(&to, &got.iter().map(|b| blob_id(b)).collect::<Vec<_>>());
        assert_eq!(m.total(), 0);
    }
}
