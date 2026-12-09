//! Rotation du sel d'attachement — id `securite.rotation-attachement`,
//! partie connector. Réf. spec : docs/05-securite/rotation-attachement.md.
//!
//! Tâche persistée (`salt_rotation.json`) : nouveau sel tiré d'un CSPRNG,
//! envoyé au Nœud (`RotateAttachment`) jusqu'à son accusé de réception ;
//! ensuite seulement, configuration réécrite et identité redémarrée sous le
//! nouveau sel (l'entrée User est republiée avec lui). La tâche est gardée
//! 30 jours : Nœud restauré avec l'ancien sel, le Connecteur s'y raccroche
//! et relance une rotation avec un sel neuf (`#reprise`).

use serde::{Deserialize, Serialize};

pub const JOB_FILE: &str = "salt_rotation.json";

/// Durée pendant laquelle la dernière rotation reste connue (`#transition`).
pub const KEEP_S: u64 = 30 * 86_400;

/// Origine d'une rotation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reason {
    /// Bouton « Renouveler la clé d'attachement ».
    #[default]
    Manual,
    /// Annulation d'une migration après `HandoffDispersal`.
    MigrationCancelled,
    /// Nœud restauré avec l'ancien sel : nouvelle rotation.
    Resume,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SaltJob {
    /// Nouveau sel (hex, 16 o).
    pub new_salt: String,
    /// Sel remplacé (hex).
    pub old_salt: String,
    /// Sel sous lequel la requête est envoyée (hex) : le courant, sauf
    /// reprise sous le sel précédent.
    pub via_salt: String,
    pub reason: Reason,
    pub requested_at: u64,
    /// Accusé de réception du Nœud ; 0 : pas encore.
    pub acked_at: u64,
    pub error: Option<String>,
}

fn salt16() -> Result<[u8; 16], String> {
    let mut s = [0u8; 16];
    getrandom::getrandom(&mut s).map_err(|e| e.to_string())?;
    Ok(s)
}

impl SaltJob {
    /// Rotation demandée : sel neuf, remplaçant `current`, envoyée sous `via`.
    pub fn new(current: &[u8], via: &[u8], reason: Reason, now: u64) -> Result<Self, String> {
        Ok(SaltJob {
            new_salt: hex::encode(salt16()?),
            old_salt: hex::encode(current),
            via_salt: hex::encode(via),
            reason,
            requested_at: now,
            ..Default::default()
        })
    }

    /// Sel refusé par le Nœud (déjà utilisé) : un autre.
    pub fn reroll(&mut self) -> Result<(), String> {
        self.new_salt = hex::encode(salt16()?);
        Ok(())
    }

    pub fn new_salt(&self) -> Option<[u8; 16]> {
        hex::decode(&self.new_salt).ok()?.try_into().ok()
    }

    pub fn pending(&self) -> bool {
        self.acked_at == 0
    }

    /// Dernière rotation encore utile (reprise d'un Nœud restauré).
    pub fn recent(&self, now: u64) -> bool {
        self.acked_at > 0 && now < self.acked_at + KEEP_S
    }

    pub fn load(dir: &std::path::Path) -> Option<Self> {
        serde_json::from_slice(&std::fs::read(dir.join(JOB_FILE)).ok()?).ok()
    }

    pub fn save(&self, dir: &std::path::Path) -> std::io::Result<()> {
        let tmp = dir.join(format!("{JOB_FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(self).expect("sérialisable"))?;
        std::fs::rename(tmp, dir.join(JOB_FILE))
    }

    pub fn remove(dir: &std::path::Path) {
        let _ = std::fs::remove_file(dir.join(JOB_FILE));
    }

    /// État affiché sur l'écran « Identité et sécurité ».
    pub fn summary(&self) -> String {
        match (self.pending(), &self.error) {
            (true, Some(_)) => "Renouvellement de la clé d'attachement en attente : votre Nœud ne l'a pas encore confirmé. Nouvel essai automatique.".into(),
            (true, None) => "Renouvellement de la clé d'attachement en cours.".into(),
            (false, _) => "Clé d'attachement renouvelée : vos autres appareils suivent seuls.".into(),
        }
    }
}

/// Refus tant que l'espace de secours contient un dépôt (`#deroule`, étape 1).
pub const DEPOSIT_REFUSAL: &str =
    "Indisponible tant que l'espace de secours contient un dépôt : la reprise des écritures d'urgence passe d'abord (automatique au retour du Nœud).";

/// Fenêtre de confirmation (`deploiement.packaging#renouveler-attachement`).
pub const CONFIRM: &str = "Renouveler la clé d'attachement ? Rien ne change pour vos fichiers, vos partages, vos contacts ni vos autres appareils, qui suivent seuls. Une clé confiée à un autre Nœud (migration annulée) devient périmée ; ce qu'il a déjà lu ne s'efface pas.";
