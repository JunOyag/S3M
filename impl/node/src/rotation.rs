//! Enveloppes de rotation d'identité (`securite.incidents-compromissions
//! #autres-appareils`) : gardées 30 jours sans pouvoir être lues, remises au
//! seul appareil destinataire.

use s3m_protocol::rotation::{RotationEnvelope, ENVELOPE_TTL_S};
use serde::{Deserialize, Serialize};

/// Enveloppe sur le disque (hexadécimal).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    pub device: String,
    pub ephemeral: String,
    pub ciphertext: String,
}

impl From<&RotationEnvelope> for Stored {
    fn from(e: &RotationEnvelope) -> Self {
        Stored {
            device: hex::encode(&e.device_peer_id),
            ephemeral: hex::encode(&e.ephemeral_pub),
            ciphertext: hex::encode(&e.ciphertext),
        }
    }
}

impl Stored {
    pub fn open(&self) -> Option<RotationEnvelope> {
        Some(RotationEnvelope {
            device_peer_id: hex::decode(&self.device).ok()?,
            ephemeral_pub: hex::decode(&self.ephemeral).ok()?,
            ciphertext: hex::decode(&self.ciphertext).ok()?,
        })
    }
}

/// Rotation d'une ancienne identité.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotated {
    /// Sels d'attachement de l'ancienne identité (hex) : preuve de
    /// `FetchRotation`.
    pub salts: Vec<String>,
    pub at: u64,
    /// Identité qui l'a remplacée (hex).
    #[serde(default)]
    pub to: String,
    #[serde(default)]
    pub envelopes: Vec<Stored>,
}

impl Rotated {
    /// Enveloppes oubliées après 30 jours.
    pub fn expire(&mut self, now: u64) {
        if now >= self.at.saturating_add(ENVELOPE_TTL_S) {
            self.envelopes.clear();
        }
    }

    /// Enveloppe de l'appareil `peer`, effacée.
    pub fn take(&mut self, peer: &[u8]) -> Option<RotationEnvelope> {
        let p = hex::encode(peer);
        let i = self.envelopes.iter().position(|e| e.device == p)?;
        self.envelopes.remove(i).open()
    }
}
