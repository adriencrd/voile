//! Chiffrement post-quantique : ML-KEM-768 (FIPS 203), toujours combiné à
//! X25519 (hybride). Si l'un des deux tombe un jour, l'autre protège encore.
//! Signatures post-quantiques : ML-DSA-65 (FIPS 204), toujours en plus d'Ed25519.

use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey, EncapsulationKey, MlKem768};
use sha2::Sha256;

pub type Dk = DecapsulationKey<MlKem768>;

/// Taille d'une clé d'encapsulation ML-KEM-768.
pub const EK_LEN: usize = 1184;
/// Taille d'un chiffré ML-KEM-768.
pub const CT_LEN: usize = 1088;

fn from_seed(seed: &[u8; 64]) -> Dk {
    let s = ml_kem::Seed::try_from(&seed[..]).expect("graine de 64 octets");
    Dk::from_seed(s)
}

/// Paire de clés jetable (une par connexion).
pub fn ephemeral() -> (Dk, Vec<u8>) {
    let mut seed = crate::crypto::random_bytes::<64>();
    let dk = from_seed(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    (dk, ek)
}

/// Clé ML-KEM durable, dérivée de l'identité (rien de plus à sauvegarder).
pub fn identity_dk(ident: &SigningKey) -> Dk {
    let hk = Hkdf::<Sha256>::new(Some(b"voile-mlkem-identity-v1"), &ident.to_bytes());
    let mut seed = [0u8; 64];
    hk.expand(b"seed", &mut seed).expect("hkdf");
    let dk = from_seed(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    dk
}

pub fn identity_ek(ident: &SigningKey) -> Vec<u8> {
    identity_dk(ident).encapsulation_key().to_bytes().to_vec()
}

/// Encapsule un secret pour le détenteur de `ek` : (chiffré, secret de 32 octets).
pub fn encapsulate(ek: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    if ek.len() != EK_LEN {
        return None;
    }
    let key = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(ek).ok()?;
    let ek = EncapsulationKey::<MlKem768>::new(&key).ok()?;
    let (ct, ss) = ek.encapsulate();
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    Some((ct.as_slice().to_vec(), out))
}

pub fn decapsulate(dk: &Dk, ct: &[u8]) -> Option<[u8; 32]> {
    if ct.len() != CT_LEN {
        return None;
    }
    let ss = dk.decapsulate_slice(ct).ok()?;
    let mut out = [0u8; 32];
    out.copy_from_slice(ss.as_slice());
    Some(out)
}

// --- Signatures ML-DSA-65 ---------------------------------------------------

/// Taille d'une clé publique ML-DSA-65.
pub const VK_LEN: usize = 1952;
/// Taille d'une signature ML-DSA-65.
pub const SIG_LEN: usize = 3309;

/// Clé de signature post-quantique, dérivée de l'identité (rien de plus à sauvegarder).
pub struct Dsa {
    sk: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>,
    vk: Vec<u8>,
}

impl Dsa {
    pub fn from_identity(ident: &SigningKey) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"voile-mldsa-identity-v1"), &ident.to_bytes());
        let mut seed = ml_dsa::Seed::default();
        hk.expand(b"seed", seed.as_mut_slice()).expect("hkdf");
        let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
        zeroize::Zeroize::zeroize(seed.as_mut_slice());
        let vk = sk.verifying_key().encode().as_slice().to_vec();
        Dsa { sk, vk }
    }

    /// Clé publique (1952 octets).
    pub fn vk(&self) -> &[u8] {
        &self.vk
    }

    /// Signe `msg` dans le contexte `ctx` (séparation des usages).
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        self.sk.sign_deterministic(msg, ctx).map(|s| s.encode().as_slice().to_vec()).unwrap_or_default()
    }
}

pub fn dsa_verify(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if vk.len() != VK_LEN || sig.len() != SIG_LEN {
        return false;
    }
    let Ok(enc) = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(vk) else { return false };
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc);
    let Ok(sig) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig) else { return false };
    vk.verify_with_context(msg, ctx, &sig)
}

/// Empreinte courte d'une clé ML-DSA (32 caractères hexadécimaux), mise dans le code ami.
pub fn dsa_id(vk: &[u8]) -> String {
    let h = <Sha256 as sha2::Digest>::digest(vk);
    crate::crypto::hex(&h[..16])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kem_roundtrip() {
        let (dk, ek) = ephemeral();
        assert_eq!(ek.len(), EK_LEN);
        let (ct, a) = encapsulate(&ek).unwrap();
        assert_eq!(ct.len(), CT_LEN);
        assert_eq!(decapsulate(&dk, &ct).unwrap(), a);
        // L'identité donne toujours la même clé.
        let id = crate::crypto::new_identity();
        assert_eq!(identity_ek(&id), identity_ek(&id));
        let (ct, a) = encapsulate(&identity_ek(&id)).unwrap();
        assert_eq!(decapsulate(&identity_dk(&id), &ct).unwrap(), a);
    }

    #[test]
    fn dsa_roundtrip() {
        let id = crate::crypto::new_identity();
        let d = Dsa::from_identity(&id);
        assert_eq!(d.vk().len(), VK_LEN);
        assert_eq!(Dsa::from_identity(&id).vk(), d.vk());
        let sig = d.sign(b"test", b"bonjour");
        assert_eq!(sig.len(), SIG_LEN);
        assert!(dsa_verify(d.vk(), b"test", b"bonjour", &sig));
        assert!(!dsa_verify(d.vk(), b"test", b"bonjouR", &sig));
        assert!(!dsa_verify(d.vk(), b"autre", b"bonjour", &sig));
        let other = Dsa::from_identity(&crate::crypto::new_identity());
        assert!(!dsa_verify(other.vk(), b"test", b"bonjour", &sig));
    }
}
