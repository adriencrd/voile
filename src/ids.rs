//! Identités locales : une différente par contact et par espace.
//! Deux contacts qui comparent leurs informations ne voient ni la même clé, ni la même adresse Tor.

use crate::{crypto, pq};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;
use std::sync::Arc;

pub struct LocalId {
    pub sk: SigningKey,
    /// Clé publique, qui sert aussi d'adresse.
    pub me: String,
    /// Clé de signature post-quantique, dérivée de `sk`.
    pub dsa: pq::Dsa,
    /// Clé durable pour ouvrir le courrier scellé, dérivée de `sk`.
    pub kem: pq::Dk,
    pub kem_b64: String,
}

impl LocalId {
    pub fn new(sk: SigningKey) -> Arc<Self> {
        use base64::Engine;
        Arc::new(Self {
            me: crypto::public_hex(&sk),
            dsa: pq::Dsa::from_identity(&sk),
            kem: pq::identity_dk(&sk),
            kem_b64: base64::engine::general_purpose::STANDARD.encode(pq::identity_ek(&sk)),
            sk,
        })
    }

    pub fn random() -> Arc<Self> {
        Self::new(crypto::new_identity())
    }

    pub fn from_hex(secret: &str) -> Option<Arc<Self>> {
        crypto::identity_from_hex(secret).map(Self::new)
    }

    pub fn secret(&self) -> String {
        crypto::hex(&self.sk.to_bytes())
    }

    /// Code ami : clé Ed25519 + empreinte de la clé ML-DSA-65.
    pub fn code(&self) -> String {
        format!("{}-{}", self.me, pq::dsa_id(self.dsa.vk()))
    }
}

/// Qui peut se présenter à une identité.
#[derive(Clone, PartialEq, Debug)]
pub enum Allow {
    /// Tout le monde (espace, ancienne identité commune).
    Open,
    /// Code à usage unique : le premier venu devient le seul admis.
    Invite,
    /// Seulement ces personnes. Les autres peuvent au plus déposer du courrier scellé.
    Only(BTreeSet<String>),
    /// Uniquement du courrier scellé (adresse d'une boîte aux lettres autonome).
    Mail,
}

/// Une identité à garder en service.
pub struct IdSpec {
    pub id: Arc<LocalId>,
    pub allow: Allow,
    /// Joignable par Tor (et iroh hors mode anonyme).
    pub publish: bool,
    /// Boîte aux lettres où cette identité relève son courrier.
    pub fetch: Option<String>,
}
