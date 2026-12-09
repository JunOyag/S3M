//! Migration vers un nouveau Nœud — id `protocols.migration-noeud`, partie
//! `connector` (Phase 4). Réf. spec : docs/04-protocols/migration-noeud.md.
//!
//! Le Connecteur **seul** re-dérive l'ancien `K_attach`, s'en sert
//! uniquement pour déchiffrer l'ancienne entrée DHT `DispersalManifest`, et
//! transmet au nouveau Nœud un [`Handoff`] : `dispersal_root_hash`,
//! `dispersal_root_partners` (+ `dispersal_root_salt`, V3) et
//! `K_dispersal_content` — **jamais** l'ancien `K_attach` ni
//! `sig_priv_dispersal`. Aucune coopération de l'ancien Nœud n'est requise.

use s3m_core::k_attach::derive_k_attach_as_user;
use s3m_core::k_dispersal::derive_k_dispersal_content;
use s3m_protocol::dht::{open_blob, DhtError, EntryKind};
use s3m_protocol::fb::dht as fb;

/// Ce que reçoit le nouveau Nœud. Par construction, aucun champ ne permet
/// de signer sur l'ancienne entrée DHT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handoff {
    pub dispersal_root_hash: Vec<u8>,
    /// `DispersalRootPointer.dispersal_root_partners`, sérialisés tels quels
    /// (table `dispersal.Partner`) : `(partner_id, node_id, ip, port)`.
    pub root_partners: Vec<(u16, Vec<u8>, String, u16)>,
    pub dispersal_root_salt: Vec<u8>,
    pub k_dispersal_content: [u8; 32],
}

/// Erreurs de préparation.
#[derive(Debug, thiserror::Error)]
pub enum MigrationError {
    #[error(transparent)]
    Core(#[from] s3m_core::CoreError),
    #[error(transparent)]
    Dht(#[from] DhtError),
    #[error("entrée DispersalManifest mal formée : {0}")]
    Format(&'static str),
}

/// Prépare le transfert à partir de l'ancienne entrée DHT (enveloppe déjà
/// vérifiée par le client DHT) et de l'ancien attachement `(pub_node, salt)`.
pub fn prepare_handoff(
    priv_user: &[u8; 32],
    old_pub_node: &[u8; 32],
    old_salt: &[u8],
    old_dispersal_envelope: &[u8],
) -> Result<Handoff, MigrationError> {
    let k_attach = derive_k_attach_as_user(priv_user, old_pub_node, old_salt)?;
    let env = flatbuffers::root::<fb::DhtEnvelope>(old_dispersal_envelope)
        .map_err(|_| MigrationError::Format("DhtEnvelope"))?;
    let payload = env
        .payload()
        .ok_or(MigrationError::Format("payload"))?
        .bytes();
    let entry = fb::root_as_dispersal_entry(payload)
        .map_err(|_| MigrationError::Format("DispersalEntry"))?;
    let blob = entry
        .ciphertext()
        .ok_or(MigrationError::Format("ciphertext"))?;
    let clear = open_blob(
        &k_attach,
        EntryKind::Dispersal.blob_aad_label(),
        blob.bytes(),
    )?;
    let ptr = flatbuffers::root::<fb::DispersalRootPointer>(&clear)
        .map_err(|_| MigrationError::Format("DispersalRootPointer"))?;
    let root_partners = ptr
        .dispersal_root_partners()
        .map(|v| {
            v.iter()
                .map(|p| {
                    (
                        p.partner_id(),
                        p.node_id().map(|b| b.bytes().to_vec()).unwrap_or_default(),
                        p.ip().unwrap_or_default().to_owned(),
                        p.port(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(Handoff {
        dispersal_root_hash: ptr
            .dispersal_root_hash()
            .map(|v| v.bytes().to_vec())
            .unwrap_or_default(),
        root_partners,
        dispersal_root_salt: ptr
            .dispersal_root_salt()
            .map(|v| v.bytes().to_vec())
            .unwrap_or_default(),
        k_dispersal_content: derive_k_dispersal_content(&k_attach)?,
    })
}

// ------------------------------------------- migration conduite par l'appareil
//
// Page « Changer de Nœud » (`deploiement.packaging#changer-de-noeud`) :
// l'identité reste en service sur le Nœud actuel jusqu'à la bascule
// (`protocols.migration-noeud#deroule`). La tâche est gardée dans
// `migration.json` : elle survit aux redémarrages, et la libération chez
// l'ancien Nœud est envoyée après la bascule, depuis le nouveau.

use serde::{Deserialize, Serialize};

/// Fichier de la tâche, dans le dossier des données de l'identité.
pub const JOB_FILE: &str = "migration.json";
/// Une tâche terminée, annulée ou échouée reste affichée ce délai.
pub const SHOW_DONE_S: u64 = 7 * 86_400;
/// Après le gel, délai laissé au nouveau Nœud pour sa dernière passe avant
/// qu'un bloc encore manquant fasse échouer la bascule.
pub const FINAL_PASS_S: u64 = 180;

/// Étape de la migration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// Transfert en cours ; écritures toujours vers l'ancien Nœud.
    #[default]
    Transferring,
    /// Écritures gelées chez l'ancien Nœud : dernière passe, vérification.
    Switching,
    /// Bascule faite : l'identité est sur le nouveau Nœud.
    Done,
    /// Blocs introuvables partout : l'identité reste sur l'ancien Nœud.
    Failed,
    /// Annulée par l'utilisateur.
    Cancelled,
}

/// Tâche de migration de cet appareil.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Job {
    pub migration_id: String,
    pub new_node_id: String,
    pub new_addr: String,
    pub new_name: Option<String>,
    /// Sel du nouvel attachement (hex, 16 o).
    pub new_salt: String,
    pub old_node_id: String,
    pub old_addr: String,
    pub old_salt: String,
    pub phase: Phase,
    pub started_at: u64,
    /// Dernière autorisation remise au nouveau Nœud (renouvelée toutes les 12 h).
    pub grant_at: u64,
    /// Rattaché au nouveau Nœud.
    pub attached: bool,
    /// Catalogue et délégation confiés au nouveau Nœud (`HandoffDispersal`).
    pub handoff_sent: bool,
    pub frozen_at: u64,
    /// Dernier `MigrationProgress` lu.
    pub state: String,
    pub total: u64,
    pub from_old_node: u64,
    pub rebuilt: u64,
    pub missing: u64,
    pub needs_handoff: bool,
    /// Premier relevé `(instant, blocs reçus)` : débit et durée estimée.
    pub first_sample: Option<(u64, u64)>,
    pub error: Option<String>,
    /// Bascule refusée : blocs introuvables (hex).
    pub missing_blocks: Vec<String>,
    /// Libération à envoyer à l'ancien Nœud (après la bascule).
    pub conclude_pending: bool,
    pub finished_at: u64,
    /// Annulation après la transmission du catalogue : sel d'attachement à
    /// renouveler avec l'ancien Nœud (`securite.rotation-attachement`).
    pub rotation_due: bool,
    /// Annulation demandée depuis la page, envoyée à l'ancien Nœud au tour
    /// suivant (renvoyée jusqu'à son accusé de réception).
    pub cancel_requested: bool,
    /// Annulation pas encore reçue par le nouveau Nœud (renvoyée jusqu'à son
    /// accusé de réception, pour qu'il libère le compte et les blocs).
    pub cancel_new_pending: bool,
}

impl Job {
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

    /// Migration en cours (ni terminée, ni annulée, ni échouée).
    pub fn active(&self) -> bool {
        matches!(self.phase, Phase::Transferring | Phase::Switching)
    }

    /// Blocs déjà chez le nouveau Nœud.
    pub fn received(&self) -> u64 {
        self.from_old_node + self.rebuilt
    }

    /// Relève l'avancement lu chez le nouveau Nœud.
    pub fn note_progress(&mut self, p: &s3m_protocol::migration::Progress, now: u64) {
        self.state = format!("{:?}", p.state);
        self.total = p.total;
        self.from_old_node = p.from_old_node;
        self.rebuilt = p.rebuilt;
        self.missing = p.missing;
        self.needs_handoff = p.needs_handoff;
        if self.first_sample.is_none() && self.received() > 0 {
            self.first_sample = Some((now, self.received()));
        }
    }

    /// Débit (blocs par minute) et durée restante estimée (s), si mesurables.
    pub fn rate(&self, now: u64) -> Option<(f64, u64)> {
        let (t0, n0) = self.first_sample?;
        let dt = now.checked_sub(t0).filter(|d| *d >= 60)?;
        let done = self.received().checked_sub(n0).filter(|n| *n > 0)?;
        let per_s = done as f64 / dt as f64;
        let left = self.total.saturating_sub(self.received()) as f64;
        Some((per_s * 60.0, (left / per_s).ceil() as u64))
    }

    /// Ce que garde le nouveau Nœud si l'on annule
    /// (`protocols.migration-noeud#annulation`).
    pub fn cancel_explanation(&self) -> &'static str {
        if self.handoff_sent {
            "Le nouveau Nœud abandonne le transfert et libère ce qu'il a reçu ; vos fichiers restent sur votre Nœud actuel, sans interruption. Il a reçu des copies chiffrées de vos fichiers, illisibles pour lui, et la clé du catalogue de dispersion : il peut en lire la structure (blocs, partenaires), jamais le contenu de vos fichiers. Pour qu'il ne puisse plus suivre ce catalogue, la clé d'attachement avec votre Nœud actuel sera renouvelée."
        } else {
            "Le nouveau Nœud abandonne le transfert et libère ce qu'il a reçu ; vos fichiers restent sur votre Nœud actuel, sans interruption. Il n'a reçu que des copies chiffrées de vos fichiers, illisibles pour lui ; leur libération lui est demandée, sans moyen de vérifier qu'elle est faite."
        }
    }

    /// Texte de l'étape en cours pour la page.
    pub fn summary(&self) -> String {
        let to = self.new_name.clone().unwrap_or_else(|| format!("{}…", &self.new_node_id[..self.new_node_id.len().min(16)]));
        match self.phase {
            Phase::Transferring if self.state == "WaitingGrant" => format!(
                "Migration vers {to} en pause : l'autorisation de transfert a expiré (appareil éteint plus de 24 h). Elle reprend d'elle-même maintenant que l'appareil est allumé."
            ),
            Phase::Transferring if self.needs_handoff && !self.handoff_sent => format!(
                "Votre Nœud actuel ne fournit pas tous vos fichiers (injoignable ?) : la clé d'accès au catalogue de dispersion va être confiée à {to}, qui reconstruira vos fichiers depuis la parité chez les partenaires. Il n'en lira jamais le contenu."
            ),
            Phase::Transferring if self.state == "Rebuilding" => format!("Migration vers {to} : reconstruction de vos fichiers depuis la parité."),
            Phase::Transferring => format!(
                "Migration vers {to} : transfert de vos fichiers. Ils restent utilisables pendant ce temps ; si cet appareil reste éteint plus de 24 h, la migration se met en pause puis reprend."
            ),
            Phase::Switching => format!("Bascule vers {to} : dernières modifications transférées, vérification de chaque fichier."),
            Phase::Done if self.conclude_pending => format!(
                "Vous êtes maintenant sur {to}. Libération de l'ancienne copie en attente (ancien Nœud injoignable) : elle partira dès son retour."
            ),
            Phase::Done => format!("Vous êtes maintenant sur {to}. L'ancienne copie a été libérée."),
            Phase::Failed => format!(
                "Migration vers {to} impossible : {} bloc(s) introuvable(s) chez l'ancien Nœud comme dans la parité. Votre identité reste sur votre Nœud actuel.",
                self.missing_blocks.len().max(self.missing as usize)
            ),
            Phase::Cancelled if self.rotation_due => "Migration annulée : vos fichiers restent sur votre Nœud actuel. La clé d'attachement sera renouvelée automatiquement dès que possible, pour que le Nœud abandonné ne puisse plus suivre votre catalogue de dispersion.".into(),
            Phase::Cancelled => "Migration annulée : vos fichiers restent sur votre Nœud actuel.".into(),
        }
    }
}
