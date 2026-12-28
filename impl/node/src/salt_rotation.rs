//! Rotation du sel d'attachement — id `securite.rotation-attachement`,
//! partie node. Réf. spec : docs/05-securite/rotation-attachement.md.
//!
//! - `RotateAttachment` : nouveau sel, l'ancien gardé 30 jours (réponse
//!   `SaltRotated` à une preuve calculée sous l'ancien) ;
//! - catalogue de dispersion entièrement réémis sous la nouvelle clé ; ses
//!   anciens blocs d'index purgés seulement après un snapshot du Nœud
//!   portant le nouveau sel (`#deroule`, étape 6) ;
//! - déplacement des fragments exposés vers des partenaires de confiance
//!   plus élevée, 16 au plus par cycle (`#deplacement`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Période pendant laquelle l'ancien sel est encore reconnu (`#transition`).
pub const TRANSITION_S: u64 = 30 * 86_400;

/// Fragments déplacés au plus par cycle de 30 s (`#deplacement`).
pub const MOVES_PER_CYCLE: usize = 16;

/// Message du Nœud à tous les appareils de l'identité (`#deroule`, étape 3).
pub const RENEWED_TEXT: &str = "Clé d'attachement renouvelée : vos appareils se mettent à jour seuls.";

/// Sel remplacé d'un Utilisateur (`node.AttachedUser.previous_salt`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Previous {
    /// Ancien sel (hex).
    pub salt: String,
    /// `salt_rotated_at`.
    pub at: u64,
}

/// Rotations du Nœud, persistées avec son état.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SaltBook {
    /// Utilisateur (hex) → sel remplacé, pendant la transition.
    pub previous: BTreeMap<String, Previous>,
    /// Rotations pas encore appliquées au catalogue de dispersion :
    /// Utilisateur (hex) → heure de la rotation.
    pub pending: BTreeMap<String, u64>,
}

impl SaltBook {
    /// Ancien sel encore reconnu pour `u` (hex), pendant la transition.
    pub fn previous_salt(&self, u: &str, now: u64) -> Option<Vec<u8>> {
        self.previous
            .get(u)
            .filter(|p| now < p.at + TRANSITION_S)
            .and_then(|p| hex::decode(&p.salt).ok())
    }

    /// Enregistre une rotation de `old` vers le sel courant.
    pub fn rotated(&mut self, u: &str, old: &[u8], now: u64) {
        self.previous.insert(u.to_string(), Previous { salt: hex::encode(old), at: now });
        self.pending.insert(u.to_string(), now);
    }

    /// Un sel déjà utilisé pour `u` ne redevient jamais courant (`#transition`).
    pub fn was_used(&self, u: &str, salt: &[u8]) -> bool {
        let n = 2 * s3m_core::k_attach::SALT_LEN;
        self.previous.get(u).is_some_and(|p| salt.len() * 2 >= n && p.salt.get(..n) == hex::encode(salt).get(..n))
    }

    /// Fin de transition : anciens sels oubliés.
    pub fn prune(&mut self, now: u64) {
        self.previous.retain(|_, p| now < p.at + TRANSITION_S);
    }

    pub fn forget(&mut self, u: &str) {
        self.previous.remove(u);
        self.pending.remove(u);
    }
}
