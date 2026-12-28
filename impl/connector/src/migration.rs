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
    old_node_keys: &[u8],
    old_salt: &[u8],
    old_dispersal_envelope: &[u8],
) -> Result<Handoff, MigrationError> {
    let kem = crate::exchange::kem_of(old_node_keys).map_err(|_| MigrationError::Format("clés du Nœud"))?;
    let k_attach = derive_k_attach_as_user(priv_user, old_pub_node, kem, old_salt)?.0;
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
/// Migrations retirées de la page dont des avis restent dus
/// (`protocols.migration-noeud#annulation`).
pub const DEFERRED_FILE: &str = "migration-suites.json";
/// Fichiers entiers de l'appareil mis de côté pour une bascule vide
/// (`protocols.migration-noeud#rien-de-recuperable`).
pub const SALVAGE_DIR: &str = "reprise";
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
    /// Raison du dernier échec annoncé par le nouveau Nœud
    /// (`protocols.migration-noeud#rien-de-recuperable`).
    pub failure: s3m_protocol::migration::Failure,
    /// Début de cet échec continu, selon le nouveau Nœud (0 : aucun).
    pub failing_since: u64,
    /// Aucun catalogue à confier au nouveau Nœud (ni dans l'annuaire, ni sur
    /// l'appareil) depuis cet instant (0 : aucun) : l'appareil compte.
    pub no_catalog_since: u64,
    /// Choix « Attendre » / « Repartir avec un espace vide » proposé.
    pub choice_offered: bool,
    /// Inventaire de l'appareil quand le choix est proposé : fichiers
    /// entiers, et fichiers perdus (un répertoire illisible finit par « / »).
    pub salvage_kept: u64,
    pub salvage_lost: Vec<String>,
    /// « Repartir avec un espace vide » confirmé : bascule vide au tour suivant.
    pub fresh_requested: bool,
    /// Bascule vide faite : l'ancien Nœud est déclaré perdu, plus rien ne
    /// lui est demandé (ni gel, ni libération, ni rotation).
    pub lost: bool,
    /// Fichiers repris de l'appareil à la bascule vide.
    pub salvaged: u64,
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

    /// Avis encore dus à un Nœud (annulation, libération) ou rotation du
    /// sel d'attachement à faire.
    pub fn obligations(&self) -> bool {
        self.cancel_requested || self.cancel_new_pending || self.rotation_due || self.conclude_pending
    }

    /// Plus rien n'est dû (ancien Nœud déclaré perdu, avis expiré).
    pub fn drop_obligations(&mut self) {
        self.cancel_requested = false;
        self.cancel_new_pending = false;
        self.rotation_due = false;
        self.conclude_pending = false;
    }

    /// Migrations retirées de la page dont des avis restent dus.
    pub fn deferred(dir: &std::path::Path) -> Vec<Job> {
        std::fs::read(dir.join(DEFERRED_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save_deferred(dir: &std::path::Path, jobs: &[Job]) -> std::io::Result<()> {
        if jobs.is_empty() {
            return match std::fs::remove_file(dir.join(DEFERRED_FILE)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let tmp = dir.join(format!("{DEFERRED_FILE}.tmp"));
        std::fs::write(&tmp, serde_json::to_vec_pretty(jobs).expect("sérialisable"))?;
        std::fs::rename(tmp, dir.join(DEFERRED_FILE))
    }

    /// Retire `job` de la page ; ses avis encore dus continuent en tâche de
    /// fond (`protocols.migration-noeud#annulation`).
    pub fn defer(dir: &std::path::Path, job: Job) -> std::io::Result<()> {
        if !job.obligations() {
            return Ok(());
        }
        let mut all = Self::deferred(dir);
        all.retain(|j| j.migration_id != job.migration_id);
        all.push(job);
        Self::save_deferred(dir, &all)
    }

    /// Migration en cours (ni terminée, ni annulée, ni échouée).
    pub fn active(&self) -> bool {
        matches!(self.phase, Phase::Transferring | Phase::Switching)
    }

    /// Début de l'échec continu : annoncé par le nouveau Nœud, ou aucun
    /// catalogue à lui confier (`protocols.migration-noeud#rien-de-recuperable`).
    pub fn failing(&self) -> Option<u64> {
        use s3m_protocol::migration::Failure;
        let node = (self.failure != Failure::None && self.failing_since > 0).then_some(self.failing_since);
        let device = (self.no_catalog_since > 0).then_some(self.no_catalog_since);
        node.into_iter().chain(device).min()
    }

    /// Le choix « Attendre » / « Repartir avec un espace vide » est dû :
    /// transfert en échec continu depuis 30 minutes.
    pub fn choice_due(&self, now: u64) -> bool {
        self.phase == Phase::Transferring
            && self.failing().is_some_and(|t| now >= t + s3m_protocol::migration::GIVE_UP_AFTER_S)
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
        self.failure = p.failure;
        self.failing_since = p.failing_since;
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
            Phase::Transferring if self.choice_offered => format!(
                "Migration vers {to} bloquée depuis plus de 30 minutes : {} fichier(s) encore entier(s) sur cet appareil, {} perdu(s). Attendez le retour de l'ancien Nœud ou de ses partenaires (les tentatives continuent), ou repartez avec un espace vide sur {to} : seuls les fichiers entiers sur cet appareil y seront repris, et l'historique des versions sera perdu.",
                self.salvage_kept,
                self.salvage_lost.len()
            ),
            Phase::Transferring if self.failing().is_some() && self.failure == s3m_protocol::migration::Failure::BlocksMissing => format!(
                "Migration vers {to} : {} bloc(s) introuvable(s) pour l'instant chez l'ancien Nœud comme dans la parité. Les tentatives continuent ; un choix vous sera proposé après 30 minutes.",
                self.missing
            ),
            Phase::Transferring if self.failing().is_some() => format!(
                "Migration vers {to} : rien n'a pu être récupéré pour l'instant (ancien Nœud et ses partenaires injoignables). Les tentatives continuent ; un choix vous sera proposé après 30 minutes."
            ),
            Phase::Transferring if self.needs_handoff && !self.handoff_sent => format!(
                "Votre Nœud actuel ne fournit pas tous vos fichiers (injoignable ?) : la clé d'accès au catalogue de dispersion va être confiée à {to}, qui reconstruira vos fichiers depuis la parité chez les partenaires. Il n'en lira jamais le contenu."
            ),
            Phase::Transferring if self.state == "Rebuilding" => format!("Migration vers {to} : reconstruction de vos fichiers depuis la parité."),
            Phase::Transferring => format!(
                "Migration vers {to} : transfert de vos fichiers. Ils restent utilisables pendant ce temps ; si cet appareil reste éteint plus de 24 h, la migration se met en pause puis reprend."
            ),
            Phase::Switching => format!("Bascule vers {to} : dernières modifications transférées, vérification de chaque fichier."),
            Phase::Done if self.lost => format!(
                "Vous êtes maintenant sur {to}, avec {} fichier(s) repris de cet appareil. L'ancien Nœud est déclaré perdu : rien ne lui sera plus demandé.",
                self.salvaged
            ),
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
