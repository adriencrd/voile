//! Cryptographie : identités Ed25519, sessions X25519 + ChaCha20-Poly1305,
//! coffre local chiffré par Argon2id + XChaCha20-Poly1305.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|p| u8::from_str_radix(p, 16).ok()))
        .collect()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn random_id() -> String {
    hex(&random_bytes::<16>())
}

pub fn new_identity() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn identity_from_hex(s: &str) -> Option<SigningKey> {
    let b = unhex(s)?;
    let arr: [u8; 32] = b.try_into().ok()?;
    Some(SigningKey::from_bytes(&arr))
}

pub fn public_hex(k: &SigningKey) -> String {
    hex(k.verifying_key().as_bytes())
}

/// Empreinte courte et lisible d'une clé publique.
pub fn fingerprint(key_hex: &str) -> String {
    let h = Sha256::digest(key_hex.as_bytes());
    let s = hex(&h[..8]).to_uppercase();
    format!("{}-{}-{}-{}", &s[0..4], &s[4..8], &s[8..12], &s[12..16])
}

/// Numéro de sécurité commun à deux personnes, à comparer de vive voix.
/// Chacun est décrit par sa clé Ed25519 et l'empreinte de sa clé ML-DSA-65 (post-quantique).
pub fn safety_number(a: &str, a_pq: &str, b: &str, b_pq: &str) -> String {
    let (lo, hi) = if a < b { ((a, a_pq), (b, b_pq)) } else { ((b, b_pq), (a, a_pq)) };
    let h = Sha256::digest(format!("voile-safety-v2|{}|{}|{}|{}", lo.0, lo.1, hi.0, hi.1).as_bytes());
    h.chunks(5)
        .take(6)
        .map(|c| {
            let mut v: u64 = 0;
            for x in c {
                v = (v << 8) | *x as u64;
            }
            format!("{:05}", v % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn sign(key: &SigningKey, data: &[u8]) -> String {
    hex(&key.sign(data).to_bytes())
}

pub fn verify(key_hex: &str, data: &[u8], sig_hex: &str) -> bool {
    let Some(kb) = unhex(key_hex).and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return false;
    };
    let Some(sb) = unhex(sig_hex).and_then(|b| <[u8; 64]>::try_from(b).ok()) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&kb) else {
        return false;
    };
    vk.verify(data, &Signature::from_bytes(&sb)).is_ok()
}

/// Étiquette d'appartenance à un espace, propre à chaque destinataire :
/// seul un autre membre peut la reconnaître, les autres n'apprennent rien.
pub fn membership_tag(space_id: &str, receiver_key: &str) -> String {
    let h = Sha256::digest(format!("voile-member|{space_id}|{receiver_key}").as_bytes());
    hex(&h[..16])
}

const PAD: usize = 512;

/// Remplit le message jusqu'à un multiple de 512 octets pour masquer sa taille.
pub fn pad(data: &[u8]) -> Vec<u8> {
    let total = (4 + data.len()).div_ceil(PAD) * PAD;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    out.resize(total, 0);
    out
}

pub fn unpad(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes(data[..4].try_into().ok()?) as usize;
    data.get(4..4 + n).map(|s| s.to_vec())
}

/// Nombre de trames chiffrées avec une même clé avant de la faire tourner
/// (à 50 paquets audio par seconde : une nouvelle clé toutes les 5 s environ).
pub const RATCHET_EVERY: u64 = 256;

/// Un sens d'une session chiffrée (compteur de nonce strictement croissant).
/// La clé tourne à sens unique toutes les RATCHET_EVERY trames : voler la clé
/// du moment ne permet pas de relire les trames passées (confidentialité persistante).
pub struct Sealer {
    cipher: ChaCha20Poly1305,
    key: [u8; 32],
    counter: u64,
}

impl Drop for Sealer {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

impl Sealer {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(Key::from_slice(key)),
            key: *key,
            counter: 0,
        }
    }

    /// Fait tourner la clé si besoin (même moment des deux côtés : même compteur).
    fn step(&mut self) {
        self.counter += 1;
        if self.counter % RATCHET_EVERY == 0 {
            let hk = Hkdf::<Sha256>::new(None, &self.key);
            let mut next = [0u8; 32];
            hk.expand(b"voile-cliquet-v1", &mut next).expect("hkdf");
            zeroize::Zeroize::zeroize(&mut self.key);
            self.key = next;
            zeroize::Zeroize::zeroize(&mut next);
            self.cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key));
        }
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_le_bytes());
        n
    }

    pub fn seal(&mut self, data: &[u8]) -> Vec<u8> {
        let n = self.nonce();
        let ct = self.cipher.encrypt(Nonce::from_slice(&n), pad(data).as_slice()).expect("chiffrement");
        self.step();
        ct
    }

    pub fn open(&mut self, ct: &[u8]) -> Option<Vec<u8>> {
        let n = self.nonce();
        let pt = self.cipher.decrypt(Nonce::from_slice(&n), ct).ok()?;
        self.step();
        unpad(&pt)
    }
}

pub fn derive_vault_key(pass: &str, salt: &[u8]) -> [u8; 32] {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("paramètres argon2");
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    a.hash_password_into(pass.as_bytes(), salt, &mut out)
        .expect("argon2");
    out
}

pub fn vault_seal(key: &[u8; 32], pt: &[u8]) -> Vec<u8> {
    let c = XChaCha20Poly1305::new(Key::from_slice(key));
    let n = random_bytes::<24>();
    let mut out = n.to_vec();
    out.extend(c.encrypt(XNonce::from_slice(&n), pt).expect("chiffrement"));
    out
}

pub fn vault_open(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 24 {
        return None;
    }
    let c = XChaCha20Poly1305::new(Key::from_slice(key));
    c.decrypt(XNonce::from_slice(&data[..24]), &data[24..]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealer_ratchet() {
        let k = [7u8; 32];
        let (mut a, mut b) = (Sealer::new(&k), Sealer::new(&k));
        let mut cts = vec![];
        for i in 0..(RATCHET_EVERY * 3 + 5) {
            let ct = a.seal(format!("trame {i}").as_bytes());
            assert_eq!(b.open(&ct).unwrap(), format!("trame {i}").as_bytes());
            cts.push(ct);
        }
        // La clé a tourné : celle du début ne déchiffre plus les trames récentes.
        let mut old = Sealer::new(&k);
        old.counter = RATCHET_EVERY * 3 + 1;
        assert!(old.open(&cts[(RATCHET_EVERY * 3 + 1) as usize]).is_none());
        assert_ne!(a.key, k);
    }

    #[test]
    fn seal_roundtrip() {
        let k = random_bytes::<32>();
        let mut a = Sealer::new(&k);
        let mut b = Sealer::new(&k);
        let ct = a.seal(b"bonjour");
        assert_eq!(ct.len(), 512 + 16);
        assert_eq!(b.open(&ct).unwrap(), b"bonjour");
    }

    #[test]
    fn sign_verify() {
        let k = new_identity();
        let s = sign(&k, b"x");
        assert!(verify(&public_hex(&k), b"x", &s));
        assert!(!verify(&public_hex(&k), b"y", &s));
    }
}
