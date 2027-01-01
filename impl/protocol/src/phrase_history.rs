//! Historique des affichages de la phrase de récupération
//! (`deploiement.packaging#sauvegarde-phrase`, `#historique-phrase`).
//!
//! La phrase peut être revue tant qu'elle n'est pas vérifiée. Chaque
//! affichage est une ligne scellée, enchaînée à la précédente : une ligne
//! modifiée ou retirée se voit, et un historique absent ou altéré n'affiche
//! plus la phrase.

#[cfg(feature = "vault")]
mod sealed;
#[cfg(feature = "vault")]
pub use sealed::{path_of, History, Status};

/// Lignes au plus.
pub const MAX_EVENTS: usize = 64;

/// Ce qui est arrivé à la phrase (`PhraseEvent.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Kind {
    Created = 1,
    Shown = 2,
    Verified = 3,
    /// Saisie sur l'appareil : déjà notée.
    Typed = 4,
    /// Affichage que l'utilisateur ne reconnaît pas.
    Doubted = 5,
    /// Historique absent ou altéré.
    Lost = 6,
}

impl Kind {
    pub fn from_code(c: u8) -> Option<Self> {
        [Self::Created, Self::Shown, Self::Verified, Self::Typed, Self::Doubted, Self::Lost]
            .into_iter()
            .find(|k| *k as u8 == c)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Created => "phrase enregistrée",
            Self::Shown => "phrase affichée",
            Self::Verified => "phrase vérifiée",
            Self::Typed => "phrase saisie sur cet appareil",
            Self::Doubted => "affichage non reconnu",
            Self::Lost => "historique absent ou modifié",
        }
    }

    /// Ligne qui fixe l'état de la phrase.
    fn decides(self) -> bool {
        !matches!(self, Self::Created | Self::Shown)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Event {
    /// Date (unix, s).
    pub at: u64,
    pub kind: Kind,
    /// Appareil (`DeviceRecord.device_id`) ; zéros pour un Nœud.
    pub device: [u8; 16],
}

impl Event {
    fn bytes(&self) -> Vec<u8> {
        [&self.at.to_be_bytes()[..], &[self.kind as u8], &self.device].concat()
    }
}

/// Réunion de deux historiques, dans l'ordre des dates ; [`MAX_EVENTS`] au
/// plus, sans les affichages les plus anciens (le premier reste).
pub fn merge(a: &[Event], b: &[Event]) -> Vec<Event> {
    let mut out = [a, b].concat();
    out.sort_unstable();
    out.dedup();
    while out.len() > MAX_EVENTS {
        let second = out.iter().enumerate().filter(|(_, e)| e.kind == Kind::Shown).nth(1).map(|(i, _)| i);
        out.remove(second.unwrap_or(1));
    }
    out
}
