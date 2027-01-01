//! Protocole d'échange de blocs — id `protocols.echange-blocs`, partie
//! commune Nœud/Connecteur, sans I/O. Réf. spec :
//! docs/04-protocols/echange-blocs.md.
//!
//! - Modèle Rust des requêtes/réponses et leur codage FlatBuffers
//!   (`BlockRequest` « BREQ », `BlockResponse` « BRSP »).
//! - Preuve Connecteur → Nœud : `KDF(K_attach, "connector-auth", —,
//!   peer_connecteur, peer_noeud)`.
//! - Autorisation de secours (`RescueGrant`) : émission, vérification,
//!   preuve de session, délégation, règle de couverture (révocation par
//!   pointeur de migration).
//! - Reçu de fragment, limiteur de débit de secours.

use std::collections::HashMap;

use flatbuffers::{FlatBufferBuilder, UnionWIPOffset, WIPOffset};
use s3m_core::labels::CONNECTOR_AUTH;
use s3m_core::symmetric_suite::{canonical_encode, kdf};

use crate::dht::{sign, signer_id, verify_identity, verify_signature};
use crate::fb::exchange as fb;
use crate::mfa::{Assertion, KeyInfo, MfaOperation};
use crate::rotation::RotationEnvelope;

// Nom du protocole libp2p requête/réponse : `crate::network::blocks_protocol`.
/// Taille maximale d'un message (requête ou réponse), préfixe exclu.
pub const MAX_MESSAGE_BYTES: usize = 1 << 20;
/// Descripteur scellé d'une racine : 47 octets aujourd'hui, marge comprise.
pub const MAX_ROOT_SEAL: usize = 128;
/// Version courante des messages.
pub const VERSION: u16 = 1;
/// Durée de validité d'une autorisation de secours (6 mois).
pub const GRANT_TTL_SECONDS: u64 = 15_552_000;
/// Conservation minimale des fragments d'un Nœud silencieux (6 mois).
pub const SILENT_NODE_RETENTION_SECONDS: u64 = 15_552_000;
/// Débit de secours : jetons par seconde et par `grant_pub`.
pub const RESCUE_RATE_PER_SECOND: u64 = 64;
/// Débit de secours : rafale maximale.
pub const RESCUE_BURST: u64 = 256;

pub const SIG_LABEL_RESCUE_GRANT: &str = "s3m/sig/rescue-grant/v1";
pub const SIG_LABEL_RESCUE_SESSION: &str = "s3m/sig/rescue-session/v1";
pub const SIG_LABEL_RESCUE_DELEGATION: &str = "s3m/sig/rescue-delegation/v1";
pub const SIG_LABEL_FRAGMENT_RECEIPT: &str = "s3m/sig/fragment-receipt/v1";
pub const SIG_LABEL_ATTACH: &str = "s3m/sig/attach/v1";
pub const SIG_LABEL_NODE_KEYS: &str = "s3m/sig/node-keys/v1";
pub const SIG_LABEL_EMERGENCY_DEPOSIT: &str = "s3m/sig/emergency-deposit/v1";
pub const SIG_LABEL_EMERGENCY_RELEASE: &str = "s3m/sig/emergency-release/v1";
/// Nombre maximal de hashes d'un `EmergencyRelease`.
pub const MAX_RELEASE_HASHES: usize = 1024;

/// Identifiant de 32 o (`pub_node`, `pub_user`, `grant_pub`, hash).
pub type Id = [u8; 32];

/// Refus (`ErrorCode` du schéma).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("introuvable")]
    NotFound,
    #[error("non autorisé")]
    Unauthorized,
    #[error("quota dépassé")]
    QuotaExceeded,
    #[error("message trop volumineux")]
    TooLarge,
    #[error("message mal formé")]
    Malformed,
    #[error("débit de secours dépassé")]
    RateLimited,
    #[error("avis rejoué")]
    Replayed,
    #[error("Nœud en maintenance")]
    Maintenance,
    /// Ce logiciel est trop ancien pour l'interlocuteur
    /// (`agilite.migration-vehicule#information`).
    #[error("mise à jour de S3m nécessaire")]
    UpgradeRequired,
}

impl Refusal {
    fn to_fb(self) -> fb::ErrorCode {
        match self {
            Self::NotFound => fb::ErrorCode::NotFound,
            Self::Unauthorized => fb::ErrorCode::Unauthorized,
            Self::QuotaExceeded => fb::ErrorCode::QuotaExceeded,
            Self::TooLarge => fb::ErrorCode::TooLarge,
            Self::Malformed => fb::ErrorCode::Malformed,
            Self::RateLimited => fb::ErrorCode::RateLimited,
            Self::Replayed => fb::ErrorCode::Replayed,
            Self::Maintenance => fb::ErrorCode::Maintenance,
            Self::UpgradeRequired => fb::ErrorCode::UpgradeRequired,
        }
    }

    fn from_fb(c: fb::ErrorCode) -> Result<Self, Refusal> {
        Ok(match c {
            fb::ErrorCode::NotFound => Self::NotFound,
            fb::ErrorCode::Unauthorized => Self::Unauthorized,
            fb::ErrorCode::QuotaExceeded => Self::QuotaExceeded,
            fb::ErrorCode::TooLarge => Self::TooLarge,
            fb::ErrorCode::Malformed => Self::Malformed,
            fb::ErrorCode::RateLimited => Self::RateLimited,
            fb::ErrorCode::Replayed => Self::Replayed,
            fb::ErrorCode::Maintenance => Self::Maintenance,
            fb::ErrorCode::UpgradeRequired => Self::UpgradeRequired,
            _ => return Err(Refusal::Malformed),
        })
    }
}

/// `SignedRescueGrant`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedGrant {
    pub grant: Vec<u8>,
    pub signature: Vec<u8>,
}

/// `DelegatedCredential` (aussi corps de `Delegate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    pub grant: SignedGrant,
    pub delegate_node_id: Vec<u8>,
    pub expires_at: u64,
    pub signature: Vec<u8>,
}

/// Union `Credential`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    User {
        user_id: Vec<u8>,
        proof: Vec<u8>,
    },
    Rescue {
        grant: SignedGrant,
        proof: Vec<u8>,
    },
    Delegated(Delegation),
    /// Dépôt d'urgence (`protocols.espace-secours`).
    Emergency {
        sig_pub_user: Vec<u8>,
        vdf_y: Vec<u8>,
        vdf_pi: Vec<u8>,
        emergency_pub: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Lecture d'un partage (`protocols.partage`) : `SignedShareGrant`.
    Share {
        grant: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Nouveau Nœud → ancien Nœud (`protocols.echange-blocs#migration`) :
    /// `SignedMigrationGrant`.
    Migration(crate::migration::SignedGrant),
}

/// Union `RequestBody`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    GetBlock {
        hash: Vec<u8>,
    },
    PutBlock {
        data: Vec<u8>,
    },
    CommitRoot {
        base_root: Vec<u8>,
        new_root: Vec<u8>,
        /// Descripteur scellé de `new_root` (`crypto.k-self#k-root`) ; vide :
        /// aucun.
        root_seal: Vec<u8>,
    },
    ReportIncident {
        hash: Vec<u8>,
    },
    RenewGrant {
        grant_pub: Vec<u8>,
    },
    Delegate(Delegation),
    StoreFragment {
        data: Vec<u8>,
    },
    Challenge {
        hash: Vec<u8>,
        nonce: Vec<u8>,
    },
    FetchFragment {
        hash: Vec<u8>,
    },
    Tombstone {
        timestamp: u64,
        hashes: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Import d'un volume (`protocols.gestion-volumes`) : SHA-256 concaténés.
    OwnershipQuery {
        hashes: Vec<u8>,
    },
    /// Mesure de disponibilité/vitesse (`protocols.partenariat-automatique`).
    Probe {
        nonce: Vec<u8>,
    },
    /// Proposition de partenariat, avec l'entrée DHT Node du demandeur.
    ProposePartnership {
        allowance_blocks: u64,
        node_entry: Vec<u8>,
    },
    /// Rattachement automatique d'un Utilisateur.
    Attach {
        salt: Vec<u8>,
        sig_pub_user: Vec<u8>,
        vdf_y: Vec<u8>,
        vdf_pi: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Dépôt d'un bloc chez un partenaire de secours.
    EmergencyPut {
        data: Vec<u8>,
    },
    /// Relecture d'un bloc déposé sous `emergency_pub`.
    EmergencyGet {
        emergency_pub: Vec<u8>,
        hash: Vec<u8>,
    },
    /// Libération signée par `sig_priv_emergency`.
    EmergencyRelease {
        emergency_pub: Vec<u8>,
        timestamp: u64,
        hashes: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Messages du Nœud de `seq` supérieur (`protocols.canal-noeud`).
    ReadMessages {
        since_info: u64,
        since_alert: u64,
    },
    /// Message de l'Utilisateur à son Nœud.
    PostMessage {
        text: String,
    },
    /// Retrait d'un partage (`protocols.partage`).
    RevokeShare {
        share_id: Vec<u8>,
    },
    /// Libération de blocs de l'Utilisateur (`protocols.echange-blocs`
    /// § Libération) : n × 32 o.
    ReleaseBlocks {
        hashes: Vec<u8>,
    },
    /// Blocs de l'Utilisateur encore comptés, par pages.
    ListBlocks {
        after: Vec<u8>,
        limit: u32,
    },
    /// Fragments gardés par ce partenaire pour le Nœud demandeur, par pages
    /// (`node.PartnerAccount#reconciliation`). Réponse : `BlockList`.
    ListFragments {
        after: Vec<u8>,
        limit: u32,
    },
    /// Versions passées de la racine (`protocols.historique-versions`).
    ListRoots,
    /// Oublie les versions remplacées avant `before` (0 : toutes).
    PurgeRoots {
        before: u64,
        /// Code 2FA ou de secours ; vide : purge différée sans 2FA.
        code: String,
        /// Clé de sécurité, à la place du code (`securite.mfa`).
        assertion: Option<Assertion>,
    },
    /// État de blocs de l'Utilisateur
    /// (`protocols.dispersion-transactionnelle#copie-locale`).
    BlockStatus {
        hashes: Vec<u8>,
    },
    /// Compte transféré à une nouvelle identité, l'ancienne révoquée
    /// (`securite.incidents-compromissions#rotation-user`).
    RotateUser {
        new_user_id: Vec<u8>,
        new_salt: Vec<u8>,
        /// Code 2FA ou de secours ; vide : rotation différée sans 2FA.
        code: String,
        /// Clé de sécurité, à la place du code (`securite.mfa`).
        assertion: Option<Assertion>,
        /// Nouvelle identité pour chacun des autres appareils retenus
        /// (`securite.incidents-compromissions#autres-appareils`).
        envelopes: Vec<RotationEnvelope>,
    },
    /// Appareil d'une identité révoquée par rotation : son enveloppe.
    FetchRotation,
    /// Active ou remplace le 2FA (`securite.incidents-compromissions#2fa`).
    Set2fa {
        secret: Vec<u8>,
        code: String,
        recovery: Vec<u8>,
        current: String,
        /// Clé de sécurité, à la place du code (`securite.mfa`).
        assertion: Option<Assertion>,
    },
    /// Retire le 2FA (différé sans code).
    Remove2fa {
        code: String,
        /// Clé de sécurité, à la place du code (`securite.mfa`).
        assertion: Option<Assertion>,
        /// Retire le TOTP seul (il doit rester une clé).
        totp_only: bool,
    },
    /// Clé ML-KEM du Nœud, sans identifiant (`agilite.k-attach-kem#cle-noeud`).
    NodeKeys,
    /// Défi WebAuthn pour une opération (`securite.mfa#verification`).
    GetMfaChallenge {
        operation: MfaOperation,
        binding: [u8; 32],
    },
    /// Enregistre une clé de sécurité.
    AddSecurityKey {
        nonce: Vec<u8>,
        attestation_object: Vec<u8>,
        client_data_json: Vec<u8>,
        name: String,
        recovery: Vec<u8>,
        code: String,
        assertion: Option<Assertion>,
    },
    /// Retire une clé de sécurité.
    RemoveSecurityKey {
        credential_id: Vec<u8>,
        code: String,
        assertion: Option<Assertion>,
    },
    /// Opérations différées en cours.
    ListPending,
    /// Annule une opération différée.
    CancelPending {
        id: u64,
    },
    /// Dernière connexion de chaque appareil de l'Utilisateur.
    ListDevices,
    /// Connecteur → nouveau Nœud : démarre la migration ou renouvelle son
    /// autorisation (`protocols.migration-noeud`).
    StartMigration {
        grant: crate::migration::SignedGrant,
        old_node_addrs: Vec<String>,
    },
    /// Avancement de la migration.
    MigrationStatus,
    /// Ancien Nœud injoignable : de quoi reconstruire depuis la parité.
    HandoffDispersal {
        dispersal_root_pointer: Vec<u8>,
        k_dispersal_content: Vec<u8>,
    },
    /// Abandon de la migration (nouveau Nœud) ou levée du gel (ancien Nœud).
    CancelMigration {
        migration_id: Vec<u8>,
    },
    /// Gel des écritures chez l'ancien Nœud : `SignedMigrationNotice`
    /// sérialisé.
    FreezeForMigration {
        notice: Vec<u8>,
    },
    /// Libération des blocs chez l'ancien Nœud, l'avis seul gardé.
    ConcludeMigration {
        migration_id: Vec<u8>,
    },
    /// Nouveau sel d'attachement, sans changer d'identité
    /// (`securite.rotation-attachement`) : 16 o d'un CSPRNG.
    RotateAttachment {
        new_salt: Vec<u8>,
    },
    /// Mesures de flux et d'espace de l'Utilisateur
    /// (`protocols.mesures-flux#getusage`).
    GetUsage {
        subject: UsageSubject,
        /// Latence vers ce Nœud mesurée par le Connecteur (0 : inconnue).
        latency_ms: u32,
    },
    /// Bloque l'espace après une modification massive
    /// (`protocols.historique-versions#blocage`) ; `suspect_root` vide :
    /// modification retenue sur le demandeur.
    FreezeSpace {
        suspect_root: Vec<u8>,
        changed: u32,
    },
    /// Lève le blocage ; `approve` : la racine suspecte est acceptée.
    UnfreezeSpace {
        approve: bool,
    },
}

/// Historique demandé par `GetUsage` : un seul acteur par requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UsageSubject {
    /// Valeurs actuelles, sans historique.
    #[default]
    Current,
    Host,
    Partner(Id),
    Rescue(Id),
}

impl UsageSubject {
    pub fn wants_history(&self) -> bool {
        !matches!(self, UsageSubject::Current)
    }
}

/// `UsageSeries` : 288 tranches, la plus ancienne d'abord.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsageSeries {
    pub end_at: u64,
    pub values: Vec<u64>,
}

impl From<&crate::usage::Series> for UsageSeries {
    fn from(s: &crate::usage::Series) -> Self {
        UsageSeries { end_at: s.end_at, values: s.values.clone() }
    }
}

/// Rôle du Nœud dans une migration de l'Utilisateur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MigrationRole {
    #[default]
    None,
    MovingOut,
    MovingIn,
}

/// `PartnerUsage` : part de l'Utilisateur chez un partenaire.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PartnerUsage {
    pub node_id: Id,
    pub name: String,
    pub country: String,
    pub reachable: bool,
    pub latency_ms: u32,
    pub rate_up: u64,
    pub rate_down: u64,
    pub up_24h: u64,
    pub down_24h: u64,
    pub fragments: u64,
    pub fragments_history: Option<UsageSeries>,
    pub up_history: Option<UsageSeries>,
    pub down_history: Option<UsageSeries>,
}

/// `RescueUsage` : dépôts de l'Utilisateur chez un Nœud de secours.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RescueUsage {
    pub node_id: Id,
    /// `false` : en attente ; `true` : récupération en cours.
    pub fetching: bool,
    pub pending_blocks: u64,
    pub down_24h: u64,
    pub pending_history: Option<UsageSeries>,
    pub down_history: Option<UsageSeries>,
}

/// `UsageReport` : réponse à `GetUsage`, part de l'Utilisateur seulement.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsageReport {
    pub maintenance: bool,
    pub migration: MigrationRole,
    pub device_ip: String,
    pub device_country: String,
    pub used_blocks: u64,
    pub quota_blocks: u64,
    pub dispersed_blocks: u64,
    pub undispersed_blocks: u64,
    pub used_history: Option<UsageSeries>,
    pub dispersed_history: Option<UsageSeries>,
    pub partners: Vec<PartnerUsage>,
    pub rescue: Vec<RescueUsage>,
}

/// Dernière connexion d'un appareil vue par le Nœud
/// (`securite.incidents-compromissions#nouvel-appareil`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeviceSeen {
    pub peer_id: Vec<u8>,
    pub last_at: u64,
    /// Vide si le Nœud n'enregistre pas les adresses IP.
    pub ip: String,
    /// Pays (carte de géolocalisation du Nœud), sinon vide.
    pub country: String,
}

/// Opération différée (`securite.incidents-compromissions#2fa`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingOp {
    pub id: u64,
    pub kind: String,
    pub created_at: u64,
    pub due_at: u64,
}

/// Version passée de la racine (`protocols.historique-versions`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RootVersion {
    pub root: Vec<u8>,
    pub root_seal: Vec<u8>,
    pub valid_from: u64,
    pub replaced_at: u64,
    /// `PeerId` de l'appareil qui l'a validée ; vide : inconnu.
    pub committed_by: Vec<u8>,
}

/// Blocage de l'espace après une modification massive
/// (`protocols.historique-versions#blocage`).
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct MassChangeAlert {
    /// Racine jugée massive ; vide : modification retenue sur le poste d'origine.
    pub suspect_root: Vec<u8>,
    /// `PeerId` de l'appareil à l'origine.
    pub origin_peer_id: Vec<u8>,
    /// `PeerId` de l'appareil qui a demandé le blocage.
    pub reported_by: Vec<u8>,
    pub frozen_at: u64,
    /// Éléments existants modifiés ou supprimés, selon le demandeur.
    pub changed: u32,
}

fn alert_fb<'a>(b: &mut FlatBufferBuilder<'a>, a: &MassChangeAlert) -> flatbuffers::WIPOffset<fb::MassChangeAlert<'a>> {
    let s = b.create_vector(&a.suspect_root);
    let o = b.create_vector(&a.origin_peer_id);
    let r = b.create_vector(&a.reported_by);
    fb::MassChangeAlert::create(
        b,
        &fb::MassChangeAlertArgs {
            suspect_root: Some(s),
            origin_peer_id: Some(o),
            reported_by: Some(r),
            frozen_at: a.frozen_at,
            changed: a.changed,
        },
    )
}

fn alert_of(a: fb::MassChangeAlert<'_>) -> MassChangeAlert {
    let v = |x: Option<flatbuffers::Vector<'_, u8>>| x.map(|x| x.bytes().to_vec()).unwrap_or_default();
    MassChangeAlert {
        suspect_root: v(a.suspect_root()),
        origin_peer_id: v(a.origin_peer_id()),
        reported_by: v(a.reported_by()),
        frozen_at: a.frozen_at(),
        changed: a.changed(),
    }
}

/// Hashes par `ReleaseBlocks` ou par page de `ListBlocks`, au plus.
pub const MAX_RELEASE_BLOCKS: usize = 2048;

/// `BlockRequest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub credential: Option<Credential>,
    pub body: Body,
}

/// Union `ResponseBody`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    Failure(Refusal),
    BlockData(Vec<u8>),
    Stored(Vec<u8>),
    RootState {
        committed: bool,
        current_root: Vec<u8>,
        /// Quota et occupation de l'Utilisateur (0 : non communiqué).
        quota_bytes: u64,
        used_bytes: u64,
        /// Descripteur scellé de `current_root` ; vide : aucun.
        current_root_seal: Vec<u8>,
        /// Blocage en cours (`protocols.historique-versions#blocage`).
        alert: Option<MassChangeAlert>,
        /// Dernière racine massive acceptée par l'Utilisateur ; vide : aucune.
        approved_root: Vec<u8>,
        /// La modification retenue par l'appareil qui demande est validée.
        held_approved: bool,
    },
    FragmentReceipt {
        hash: Vec<u8>,
        signature: Vec<u8>,
    },
    ChallengeResponse(Vec<u8>),
    Ack {
        freed: u64,
    },
    GrantIssued(SignedGrant),
    ProbeReply {
        nonce: Vec<u8>,
        accepting_partners: bool,
        /// Nom actuel du Nœud (`deploiement.pseudos`).
        node_name: Option<String>,
        /// Rattachement automatique ouvert, avec de la place pour un
        /// utilisateur de plus (`protocols.partenariat-automatique#rattachement`).
        accepting_users: bool,
    },
    /// 0 : refusé.
    PartnershipAnswer {
        granted_blocks: u64,
    },
    Attached {
        quota_bytes: u64,
        /// Sel enregistré d'un Utilisateur déjà rattaché sous un autre sel
        /// (`protocols.partenariat-automatique#sel-retrouve`) ; vide sinon.
        salt: Vec<u8>,
    },
    /// Un bit par hash demandé (bit `i % 8` de l'octet `i / 8`).
    OwnershipAnswer {
        owned: Vec<u8>,
    },
    /// Réponse à `ReadMessages`, avec le nom actuel du Nœud
    /// (`deploiement.pseudos`).
    Messages {
        messages: Vec<crate::message::Signed>,
        node_name: Option<String>,
    },
    /// Réponse à `ListBlocks` : n × 32 o, et s'il reste des pages.
    BlockList {
        hashes: Vec<u8>,
        more: bool,
    },
    /// Réponse à `ListRoots` : la plus récente d'abord.
    RootList {
        versions: Vec<RootVersion>,
        retention_s: u64,
    },
    /// Réponse à `BlockStatus` : un bit par hash (détenu, pas encore
    /// dispersé).
    BlockStatusAnswer {
        present: Vec<u8>,
        pending: Vec<u8>,
    },
    /// Opération différée, exécutée à `due_at` sauf annulation.
    Deferred {
        id: u64,
        due_at: u64,
    },
    /// Réponse à `ListPending`.
    PendingList {
        /// MFA actif : au moins un facteur.
        twofa: bool,
        ops: Vec<PendingOp>,
        keys: Vec<KeyInfo>,
        /// TOTP actif.
        totp: bool,
    },
    /// Réponse à `NodeKeys` (`agilite.k-attach-kem#cle-noeud`).
    NodeKeys {
        keys: Vec<u8>,
        signature: Vec<u8>,
    },
    /// Réponse à `GetMfaChallenge`.
    MfaChallenge {
        nonce: Vec<u8>,
        expires_at: u64,
    },
    /// Réponse à `FetchRotation`.
    RotationEnvelope(RotationEnvelope),
    /// `Ack` d'une identité remplacée, avec la succession signée par le Nœud
    /// (`SignedUserSuccession`) : réponse à `RotateUser` exécuté, et à
    /// `FetchRotation` sans enveloppe (`protocols.partage#apres-rotation`).
    UserSuccession(Vec<u8>),
    /// Réponse à `ListDevices`.
    DeviceList {
        devices: Vec<DeviceSeen>,
    },
    /// Réponse aux requêtes de migration (`MigrationProgress`).
    MigrationProgress(crate::migration::Progress),
    /// Refus `Migrated` : l'Utilisateur est parti, avec l'avis signé
    /// (`SignedMigrationNotice` sérialisé).
    Migrated {
        notice: Vec<u8>,
    },
    /// Refus `SaltRotated` : preuve calculée sous l'ancien sel, pendant la
    /// transition ; porte le sel courant (`securite.rotation-attachement`).
    SaltRotated {
        new_salt: Vec<u8>,
    },
    /// Réponse à `GetUsage`.
    Usage(UsageReport),
    /// Refus `SpaceFrozen` : espace bloqué après une modification massive.
    SpaceFrozen(MassChangeAlert),
}

// ------------------------------------------------------------------ codage

fn usage_series_fb<'a>(
    b: &mut FlatBufferBuilder<'a>,
    s: &Option<UsageSeries>,
) -> Option<flatbuffers::WIPOffset<fb::UsageSeries<'a>>> {
    s.as_ref().map(|s| {
        let v = b.create_vector(&s.values);
        fb::UsageSeries::create(b, &fb::UsageSeriesArgs { end_at: s.end_at, values: Some(v) })
    })
}

fn usage_series_of(s: Option<fb::UsageSeries<'_>>) -> Option<UsageSeries> {
    s.map(|s| UsageSeries {
        end_at: s.end_at(),
        values: s.values().map(|v| v.iter().collect()).unwrap_or_default(),
    })
}

fn signed_grant_fb<'a>(
    b: &mut FlatBufferBuilder<'a>,
    g: &SignedGrant,
) -> WIPOffset<fb::SignedRescueGrant<'a>> {
    let grant = b.create_vector(&g.grant);
    let signature = b.create_vector(&g.signature);
    fb::SignedRescueGrant::create(
        b,
        &fb::SignedRescueGrantArgs {
            grant: Some(grant),
            signature: Some(signature),
        },
    )
}

fn delegation_fb<'a>(
    b: &mut FlatBufferBuilder<'a>,
    d: &Delegation,
) -> WIPOffset<fb::DelegatedCredential<'a>> {
    let grant = signed_grant_fb(b, &d.grant);
    let delegate = b.create_vector(&d.delegate_node_id);
    let signature = b.create_vector(&d.signature);
    fb::DelegatedCredential::create(
        b,
        &fb::DelegatedCredentialArgs {
            grant: Some(grant),
            delegate_node_id: Some(delegate),
            expires_at: d.expires_at,
            signature: Some(signature),
        },
    )
}

/// Encode une requête.
pub fn encode_request(r: &Request) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let (ct, cred): (fb::Credential, Option<WIPOffset<UnionWIPOffset>>) = match &r.credential {
        None => (fb::Credential::NONE, None),
        Some(Credential::User { user_id, proof }) => {
            let u = b.create_vector(user_id);
            let p = b.create_vector(proof);
            let o = fb::UserCredential::create(
                &mut b,
                &fb::UserCredentialArgs {
                    user_id: Some(u),
                    proof: Some(p),
                },
            );
            (fb::Credential::UserCredential, Some(o.as_union_value()))
        }
        Some(Credential::Rescue { grant, proof }) => {
            let g = signed_grant_fb(&mut b, grant);
            let p = b.create_vector(proof);
            let o = fb::RescueCredential::create(
                &mut b,
                &fb::RescueCredentialArgs {
                    grant: Some(g),
                    proof: Some(p),
                },
            );
            (fb::Credential::RescueCredential, Some(o.as_union_value()))
        }
        Some(Credential::Delegated(d)) => {
            let o = delegation_fb(&mut b, d);
            (
                fb::Credential::DelegatedCredential,
                Some(o.as_union_value()),
            )
        }
        Some(Credential::Emergency {
            sig_pub_user,
            vdf_y,
            vdf_pi,
            emergency_pub,
            signature,
        }) => {
            let k = b.create_vector(sig_pub_user);
            let y = b.create_vector(vdf_y);
            let pi = b.create_vector(vdf_pi);
            let e = b.create_vector(emergency_pub);
            let sg = b.create_vector(signature);
            let o = fb::EmergencyCredential::create(
                &mut b,
                &fb::EmergencyCredentialArgs {
                    sig_pub_user: Some(k),
                    vdf_y: Some(y),
                    vdf_pi: Some(pi),
                    emergency_pub: Some(e),
                    signature: Some(sg),
                },
            );
            (
                fb::Credential::EmergencyCredential,
                Some(o.as_union_value()),
            )
        }
        Some(Credential::Share { grant, signature }) => {
            let g = b.create_vector(grant);
            let sg = b.create_vector(signature);
            let sgr = fb::SignedShareGrant::create(
                &mut b,
                &fb::SignedShareGrantArgs {
                    grant: Some(g),
                    signature: Some(sg),
                },
            );
            let o =
                fb::ShareCredential::create(&mut b, &fb::ShareCredentialArgs { grant: Some(sgr) });
            (fb::Credential::ShareCredential, Some(o.as_union_value()))
        }
        Some(Credential::Migration(g)) => {
            let sgr = signed_migration_grant_fb(&mut b, g);
            let o = fb::MigrationCredential::create(
                &mut b,
                &fb::MigrationCredentialArgs { grant: Some(sgr) },
            );
            (fb::Credential::MigrationCredential, Some(o.as_union_value()))
        }
    };
    let (bt, body) = match &r.body {
        Body::GetBlock { hash } => {
            let h = b.create_vector(hash);
            let o = fb::GetBlock::create(&mut b, &fb::GetBlockArgs { hash: Some(h) });
            (fb::RequestBody::GetBlock, o.as_union_value())
        }
        Body::PutBlock { data } => {
            let d = b.create_vector(data);
            let o = fb::PutBlock::create(&mut b, &fb::PutBlockArgs { data: Some(d) });
            (fb::RequestBody::PutBlock, o.as_union_value())
        }
        Body::CommitRoot {
            base_root,
            new_root,
            root_seal,
        } => {
            let x = b.create_vector(base_root);
            let y = b.create_vector(new_root);
            let z = (!root_seal.is_empty()).then(|| b.create_vector(root_seal));
            let o = fb::CommitRoot::create(
                &mut b,
                &fb::CommitRootArgs {
                    base_root: Some(x),
                    new_root: Some(y),
                    root_seal: z,
                },
            );
            (fb::RequestBody::CommitRoot, o.as_union_value())
        }
        Body::ReportIncident { hash } => {
            let h = b.create_vector(hash);
            let o = fb::ReportIncident::create(&mut b, &fb::ReportIncidentArgs { hash: Some(h) });
            (fb::RequestBody::ReportIncident, o.as_union_value())
        }
        Body::RenewGrant { grant_pub } => {
            let g = b.create_vector(grant_pub);
            let o = fb::RenewGrant::create(&mut b, &fb::RenewGrantArgs { grant_pub: Some(g) });
            (fb::RequestBody::RenewGrant, o.as_union_value())
        }
        Body::Delegate(d) => {
            let c = delegation_fb(&mut b, d);
            let o = fb::Delegate::create(
                &mut b,
                &fb::DelegateArgs {
                    credential: Some(c),
                },
            );
            (fb::RequestBody::Delegate, o.as_union_value())
        }
        Body::StoreFragment { data } => {
            let d = b.create_vector(data);
            let o = fb::StoreFragment::create(&mut b, &fb::StoreFragmentArgs { data: Some(d) });
            (fb::RequestBody::StoreFragment, o.as_union_value())
        }
        Body::Challenge { hash, nonce } => {
            let h = b.create_vector(hash);
            let n = b.create_vector(nonce);
            let o = fb::Challenge::create(
                &mut b,
                &fb::ChallengeArgs {
                    hash: Some(h),
                    nonce: Some(n),
                },
            );
            (fb::RequestBody::Challenge, o.as_union_value())
        }
        Body::FetchFragment { hash } => {
            let h = b.create_vector(hash);
            let o = fb::FetchFragment::create(&mut b, &fb::FetchFragmentArgs { hash: Some(h) });
            (fb::RequestBody::FetchFragment, o.as_union_value())
        }
        Body::Tombstone {
            timestamp,
            hashes,
            signature,
        } => {
            let h = b.create_vector(hashes);
            let s = b.create_vector(signature);
            let o = fb::Tombstone::create(
                &mut b,
                &fb::TombstoneArgs {
                    timestamp: *timestamp,
                    hashes: Some(h),
                    signature: Some(s),
                },
            );
            (fb::RequestBody::Tombstone, o.as_union_value())
        }
        Body::OwnershipQuery { hashes } => {
            let h = b.create_vector(hashes);
            let o = fb::OwnershipQuery::create(&mut b, &fb::OwnershipQueryArgs { hashes: Some(h) });
            (fb::RequestBody::OwnershipQuery, o.as_union_value())
        }
        Body::Probe { nonce } => {
            let n = b.create_vector(nonce);
            let o = fb::Probe::create(&mut b, &fb::ProbeArgs { nonce: Some(n) });
            (fb::RequestBody::Probe, o.as_union_value())
        }
        Body::ProposePartnership {
            allowance_blocks,
            node_entry,
        } => {
            let e = b.create_vector(node_entry);
            let o = fb::ProposePartnership::create(
                &mut b,
                &fb::ProposePartnershipArgs {
                    allowance_blocks: *allowance_blocks,
                    node_entry: Some(e),
                },
            );
            (fb::RequestBody::ProposePartnership, o.as_union_value())
        }
        Body::Attach {
            salt,
            sig_pub_user,
            vdf_y,
            vdf_pi,
            signature,
        } => {
            let s = b.create_vector(salt);
            let k = b.create_vector(sig_pub_user);
            let y = b.create_vector(vdf_y);
            let pi = b.create_vector(vdf_pi);
            let sg = b.create_vector(signature);
            let o = fb::Attach::create(
                &mut b,
                &fb::AttachArgs {
                    salt: Some(s),
                    sig_pub_user: Some(k),
                    vdf_y: Some(y),
                    vdf_pi: Some(pi),
                    signature: Some(sg),
                },
            );
            (fb::RequestBody::Attach, o.as_union_value())
        }
        Body::EmergencyPut { data } => {
            let d = b.create_vector(data);
            let o = fb::EmergencyPut::create(&mut b, &fb::EmergencyPutArgs { data: Some(d) });
            (fb::RequestBody::EmergencyPut, o.as_union_value())
        }
        Body::EmergencyGet {
            emergency_pub,
            hash,
        } => {
            let e = b.create_vector(emergency_pub);
            let h = b.create_vector(hash);
            let o = fb::EmergencyGet::create(
                &mut b,
                &fb::EmergencyGetArgs {
                    emergency_pub: Some(e),
                    hash: Some(h),
                },
            );
            (fb::RequestBody::EmergencyGet, o.as_union_value())
        }
        Body::EmergencyRelease {
            emergency_pub,
            timestamp,
            hashes,
            signature,
        } => {
            let e = b.create_vector(emergency_pub);
            let h = b.create_vector(hashes);
            let sg = b.create_vector(signature);
            let o = fb::EmergencyRelease::create(
                &mut b,
                &fb::EmergencyReleaseArgs {
                    emergency_pub: Some(e),
                    timestamp: *timestamp,
                    hashes: Some(h),
                    signature: Some(sg),
                },
            );
            (fb::RequestBody::EmergencyRelease, o.as_union_value())
        }
        Body::ReadMessages {
            since_info,
            since_alert,
        } => {
            let o = fb::ReadMessages::create(
                &mut b,
                &fb::ReadMessagesArgs {
                    since_info: *since_info,
                    since_alert: *since_alert,
                },
            );
            (fb::RequestBody::ReadMessages, o.as_union_value())
        }
        Body::PostMessage { text } => {
            let t = b.create_string(text);
            let o = fb::PostMessage::create(&mut b, &fb::PostMessageArgs { text: Some(t) });
            (fb::RequestBody::PostMessage, o.as_union_value())
        }
        Body::RevokeShare { share_id } => {
            let v = b.create_vector(share_id);
            let o = fb::RevokeShare::create(&mut b, &fb::RevokeShareArgs { share_id: Some(v) });
            (fb::RequestBody::RevokeShare, o.as_union_value())
        }
        Body::ReleaseBlocks { hashes } => {
            let v = b.create_vector(hashes);
            let o = fb::ReleaseBlocks::create(&mut b, &fb::ReleaseBlocksArgs { hashes: Some(v) });
            (fb::RequestBody::ReleaseBlocks, o.as_union_value())
        }
        Body::ListBlocks { after, limit } => {
            let v = b.create_vector(after);
            let o = fb::ListBlocks::create(
                &mut b,
                &fb::ListBlocksArgs {
                    after: Some(v),
                    limit: *limit,
                },
            );
            (fb::RequestBody::ListBlocks, o.as_union_value())
        }
        Body::ListFragments { after, limit } => {
            let v = b.create_vector(after);
            let o = fb::ListFragments::create(&mut b, &fb::ListFragmentsArgs { after: Some(v), limit: *limit });
            (fb::RequestBody::ListFragments, o.as_union_value())
        }
        Body::ListRoots => {
            let o = fb::ListRoots::create(&mut b, &fb::ListRootsArgs {});
            (fb::RequestBody::ListRoots, o.as_union_value())
        }
        Body::PurgeRoots { before, code, assertion } => {
            let c = (!code.is_empty()).then(|| b.create_string(code));
            let a = assertion.as_ref().map(|a| a.to_fb(&mut b));
            let o = fb::PurgeRoots::create(&mut b, &fb::PurgeRootsArgs { before: *before, code: c, assertion: a });
            (fb::RequestBody::PurgeRoots, o.as_union_value())
        }
        Body::Set2fa { secret, code, recovery, current, assertion } => {
            let s = b.create_vector(secret);
            let c = b.create_string(code);
            let r = b.create_vector(recovery);
            let cur = (!current.is_empty()).then(|| b.create_string(current));
            let a = assertion.as_ref().map(|a| a.to_fb(&mut b));
            let o = fb::Set2fa::create(
                &mut b,
                &fb::Set2faArgs { secret: Some(s), code: Some(c), recovery: Some(r), current: cur, assertion: a },
            );
            (fb::RequestBody::Set2fa, o.as_union_value())
        }
        Body::Remove2fa { code, assertion, totp_only } => {
            let c = (!code.is_empty()).then(|| b.create_string(code));
            let a = assertion.as_ref().map(|a| a.to_fb(&mut b));
            let o = fb::Remove2fa::create(&mut b, &fb::Remove2faArgs { code: c, assertion: a, totp_only: *totp_only });
            (fb::RequestBody::Remove2fa, o.as_union_value())
        }
        Body::NodeKeys => {
            let o = fb::NodeKeys::create(&mut b, &fb::NodeKeysArgs {});
            (fb::RequestBody::NodeKeys, o.as_union_value())
        }
        Body::GetMfaChallenge { operation, binding } => {
            let v = b.create_vector(binding);
            let o = fb::GetMfaChallenge::create(
                &mut b,
                &fb::GetMfaChallengeArgs { operation: operation.to_fb(), binding: Some(v) },
            );
            (fb::RequestBody::GetMfaChallenge, o.as_union_value())
        }
        Body::AddSecurityKey { nonce, attestation_object, client_data_json, name, recovery, code, assertion } => {
            let n = b.create_vector(nonce);
            let at = b.create_vector(attestation_object);
            let cd = b.create_vector(client_data_json);
            let name = b.create_string(name);
            let r = b.create_vector(recovery);
            let c = (!code.is_empty()).then(|| b.create_string(code));
            let a = assertion.as_ref().map(|a| a.to_fb(&mut b));
            let o = fb::AddSecurityKey::create(
                &mut b,
                &fb::AddSecurityKeyArgs {
                    nonce: Some(n),
                    attestation_object: Some(at),
                    client_data_json: Some(cd),
                    name: Some(name),
                    recovery: Some(r),
                    code: c,
                    assertion: a,
                },
            );
            (fb::RequestBody::AddSecurityKey, o.as_union_value())
        }
        Body::RemoveSecurityKey { credential_id, code, assertion } => {
            let id = b.create_vector(credential_id);
            let c = (!code.is_empty()).then(|| b.create_string(code));
            let a = assertion.as_ref().map(|a| a.to_fb(&mut b));
            let o = fb::RemoveSecurityKey::create(
                &mut b,
                &fb::RemoveSecurityKeyArgs { credential_id: Some(id), code: c, assertion: a },
            );
            (fb::RequestBody::RemoveSecurityKey, o.as_union_value())
        }
        Body::ListPending => {
            let o = fb::ListPending::create(&mut b, &fb::ListPendingArgs {});
            (fb::RequestBody::ListPending, o.as_union_value())
        }
        Body::ListDevices => {
            let o = fb::ListDevices::create(&mut b, &fb::ListDevicesArgs {});
            (fb::RequestBody::ListDevices, o.as_union_value())
        }
        Body::CancelPending { id } => {
            let o = fb::CancelPending::create(&mut b, &fb::CancelPendingArgs { id: *id });
            (fb::RequestBody::CancelPending, o.as_union_value())
        }
        Body::BlockStatus { hashes } => {
            let v = b.create_vector(hashes);
            let o = fb::BlockStatus::create(&mut b, &fb::BlockStatusArgs { hashes: Some(v) });
            (fb::RequestBody::BlockStatus, o.as_union_value())
        }
        Body::RotateUser {
            new_user_id,
            new_salt,
            code,
            assertion,
            envelopes,
        } => {
            let list: Vec<_> = envelopes.iter().map(|e| envelope_fb(&mut b, e)).collect();
            let list = (!list.is_empty()).then(|| b.create_vector(&list));
            let u = b.create_vector(new_user_id);
            let s = b.create_vector(new_salt);
            let c = (!code.is_empty()).then(|| b.create_string(code));
            let a = assertion.as_ref().map(|a| a.to_fb(&mut b));
            let o = fb::RotateUser::create(
                &mut b,
                &fb::RotateUserArgs {
                    new_user_id: Some(u),
                    new_salt: Some(s),
                    code: c,
                    assertion: a,
                    envelopes: list,
                },
            );
            (fb::RequestBody::RotateUser, o.as_union_value())
        }
        Body::FetchRotation => {
            let o = fb::FetchRotation::create(&mut b, &fb::FetchRotationArgs {});
            (fb::RequestBody::FetchRotation, o.as_union_value())
        }
        Body::StartMigration {
            grant,
            old_node_addrs,
        } => {
            let g = signed_migration_grant_fb(&mut b, grant);
            let a: Vec<_> = old_node_addrs.iter().map(|x| b.create_string(x)).collect();
            let a = b.create_vector(&a);
            let o = fb::StartMigration::create(
                &mut b,
                &fb::StartMigrationArgs {
                    grant: Some(g),
                    old_node_addrs: Some(a),
                },
            );
            (fb::RequestBody::StartMigration, o.as_union_value())
        }
        Body::MigrationStatus => {
            let o = fb::MigrationStatus::create(&mut b, &fb::MigrationStatusArgs {});
            (fb::RequestBody::MigrationStatus, o.as_union_value())
        }
        Body::HandoffDispersal {
            dispersal_root_pointer,
            k_dispersal_content,
        } => {
            let p = b.create_vector(dispersal_root_pointer);
            let k = b.create_vector(k_dispersal_content);
            let o = fb::HandoffDispersal::create(
                &mut b,
                &fb::HandoffDispersalArgs {
                    dispersal_root_pointer: Some(p),
                    k_dispersal_content: Some(k),
                },
            );
            (fb::RequestBody::HandoffDispersal, o.as_union_value())
        }
        Body::CancelMigration { migration_id } => {
            let v = b.create_vector(migration_id);
            let o = fb::CancelMigration::create(
                &mut b,
                &fb::CancelMigrationArgs { migration_id: Some(v) },
            );
            (fb::RequestBody::CancelMigration, o.as_union_value())
        }
        Body::FreezeForMigration { notice } => {
            let s = flatbuffers::root::<fb::SignedMigrationNotice>(notice).ok();
            let n = b.create_vector(s.and_then(|s| s.notice()).map(|v| v.bytes()).unwrap_or_default());
            let g = b.create_vector(s.and_then(|s| s.signature()).map(|v| v.bytes()).unwrap_or_default());
            let sn = fb::SignedMigrationNotice::create(
                &mut b,
                &fb::SignedMigrationNoticeArgs {
                    notice: Some(n),
                    signature: Some(g),
                },
            );
            let o = fb::FreezeForMigration::create(
                &mut b,
                &fb::FreezeForMigrationArgs { notice: Some(sn) },
            );
            (fb::RequestBody::FreezeForMigration, o.as_union_value())
        }
        Body::ConcludeMigration { migration_id } => {
            let v = b.create_vector(migration_id);
            let o = fb::ConcludeMigration::create(
                &mut b,
                &fb::ConcludeMigrationArgs { migration_id: Some(v) },
            );
            (fb::RequestBody::ConcludeMigration, o.as_union_value())
        }
        Body::RotateAttachment { new_salt } => {
            let v = b.create_vector(new_salt);
            let o = fb::RotateAttachment::create(
                &mut b,
                &fb::RotateAttachmentArgs { new_salt: Some(v) },
            );
            (fb::RequestBody::RotateAttachment, o.as_union_value())
        }
        Body::GetUsage { subject, latency_ms } => {
            let (history, sid) = match subject {
                UsageSubject::Current => (fb::UsageSubject::Current, None),
                UsageSubject::Host => (fb::UsageSubject::Host, None),
                UsageSubject::Partner(id) => (fb::UsageSubject::Partner, Some(id)),
                UsageSubject::Rescue(id) => (fb::UsageSubject::Rescue, Some(id)),
            };
            let sid = sid.map(|id| b.create_vector(&id[..]));
            let o = fb::GetUsage::create(
                &mut b,
                &fb::GetUsageArgs { history, subject_id: sid, latency_ms: *latency_ms },
            );
            (fb::RequestBody::GetUsage, o.as_union_value())
        }
        Body::FreezeSpace { suspect_root, changed } => {
            let r = (!suspect_root.is_empty()).then(|| b.create_vector(suspect_root));
            let o = fb::FreezeSpace::create(&mut b, &fb::FreezeSpaceArgs { suspect_root: r, changed: *changed });
            (fb::RequestBody::FreezeSpace, o.as_union_value())
        }
        Body::UnfreezeSpace { approve } => {
            let o = fb::UnfreezeSpace::create(&mut b, &fb::UnfreezeSpaceArgs { approve: *approve });
            (fb::RequestBody::UnfreezeSpace, o.as_union_value())
        }
    };
    let root = fb::BlockRequest::create(
        &mut b,
        &fb::BlockRequestArgs {
            version: VERSION,
            credential_type: ct,
            credential: cred,
            body_type: bt,
            body: Some(body),
            // Hors transition, rien à annoncer (`agilite.migration-vehicule`).
            ..Default::default()
        },
    );
    fb::finish_block_request_buffer(&mut b, root);
    b.finished_data().to_vec()
}

fn text(v: Option<&str>) -> String {
    v.unwrap_or("").to_string()
}

fn assertion(a: Option<fb::SecurityKeyAssertion<'_>>) -> Option<Assertion> {
    a.map(|a| Assertion {
        nonce: bytes(a.nonce()),
        credential_id: bytes(a.credential_id()),
        authenticator_data: bytes(a.authenticator_data()),
        client_data_json: bytes(a.client_data_json()),
        signature: bytes(a.signature()),
    })
}

fn bytes(v: Option<flatbuffers::Vector<'_, u8>>) -> Vec<u8> {
    v.map(|x| x.bytes().to_vec()).unwrap_or_default()
}

fn signed_migration_grant_fb<'a>(
    b: &mut FlatBufferBuilder<'a>,
    g: &crate::migration::SignedGrant,
) -> WIPOffset<fb::SignedMigrationGrant<'a>> {
    let grant = b.create_vector(&g.grant);
    let signature = b.create_vector(&g.signature);
    fb::SignedMigrationGrant::create(
        b,
        &fb::SignedMigrationGrantArgs {
            grant: Some(grant),
            signature: Some(signature),
        },
    )
}

fn signed_migration_grant_of(
    g: Option<fb::SignedMigrationGrant<'_>>,
) -> Result<crate::migration::SignedGrant, Refusal> {
    let g = g.ok_or(Refusal::Malformed)?;
    Ok(crate::migration::SignedGrant {
        grant: bytes(g.grant()),
        signature: bytes(g.signature()),
    })
}

/// Réécrit une `SignedMigrationNotice` lue dans un message en tampon
/// autonome (vérifiable par `migration::open_notice`).
fn signed_notice_bytes(s: Option<fb::SignedMigrationNotice<'_>>) -> Result<Vec<u8>, Refusal> {
    let s = s.ok_or(Refusal::Malformed)?;
    let mut b = FlatBufferBuilder::new();
    let n = b.create_vector(s.notice().map(|v| v.bytes()).unwrap_or_default());
    let g = b.create_vector(s.signature().map(|v| v.bytes()).unwrap_or_default());
    let o = fb::SignedMigrationNotice::create(
        &mut b,
        &fb::SignedMigrationNoticeArgs {
            notice: Some(n),
            signature: Some(g),
        },
    );
    b.finish_minimal(o);
    Ok(b.finished_data().to_vec())
}

fn signed_grant_of(g: Option<fb::SignedRescueGrant<'_>>) -> Result<SignedGrant, Refusal> {
    let g = g.ok_or(Refusal::Malformed)?;
    Ok(SignedGrant {
        grant: bytes(g.grant()),
        signature: bytes(g.signature()),
    })
}

fn delegation_of(d: Option<fb::DelegatedCredential<'_>>) -> Result<Delegation, Refusal> {
    let d = d.ok_or(Refusal::Malformed)?;
    Ok(Delegation {
        grant: signed_grant_of(d.grant())?,
        delegate_node_id: bytes(d.delegate_node_id()),
        expires_at: d.expires_at(),
        signature: bytes(d.signature()),
    })
}

/// Avis de changement de clé joints à une requête, **non vérifiés**.
pub fn request_key_upgrades(buf: &[u8]) -> Vec<crate::key_upgrade::SignedKeyUpgrade> {
    if buf.len() < 8 || buf.len() > MAX_MESSAGE_BYTES || !fb::block_request_buffer_has_identifier(buf) {
        return Vec::new();
    }
    fb::root_as_block_request(buf)
        .map(|r| crate::key_upgrade::SignedKeyUpgrade::read(r.key_upgrades()))
        .unwrap_or_default()
}

/// Décode une requête (taille, identifiant de fichier, version).
pub fn decode_request(buf: &[u8]) -> Result<Request, Refusal> {
    if buf.len() > MAX_MESSAGE_BYTES {
        return Err(Refusal::TooLarge);
    }
    // Moins de 8 octets : la crate `flatbuffers` paniquerait.
    if buf.len() < 8 || !fb::block_request_buffer_has_identifier(buf) {
        return Err(Refusal::Malformed);
    }
    let r = fb::root_as_block_request(buf).map_err(|_| Refusal::Malformed)?;
    if r.version() != VERSION {
        return Err(Refusal::Malformed);
    }
    let credential = match r.credential_type() {
        fb::Credential::NONE => None,
        fb::Credential::UserCredential => {
            let c = r
                .credential_as_user_credential()
                .ok_or(Refusal::Malformed)?;
            Some(Credential::User {
                user_id: bytes(c.user_id()),
                proof: bytes(c.proof()),
            })
        }
        fb::Credential::RescueCredential => {
            let c = r
                .credential_as_rescue_credential()
                .ok_or(Refusal::Malformed)?;
            Some(Credential::Rescue {
                grant: signed_grant_of(c.grant())?,
                proof: bytes(c.proof()),
            })
        }
        fb::Credential::DelegatedCredential => Some(Credential::Delegated(delegation_of(
            r.credential_as_delegated_credential(),
        )?)),
        fb::Credential::EmergencyCredential => {
            let c = r
                .credential_as_emergency_credential()
                .ok_or(Refusal::Malformed)?;
            Some(Credential::Emergency {
                sig_pub_user: bytes(c.sig_pub_user()),
                vdf_y: bytes(c.vdf_y()),
                vdf_pi: bytes(c.vdf_pi()),
                emergency_pub: bytes(c.emergency_pub()),
                signature: bytes(c.signature()),
            })
        }
        fb::Credential::ShareCredential => {
            let c = r
                .credential_as_share_credential()
                .ok_or(Refusal::Malformed)?;
            let g = c.grant().ok_or(Refusal::Malformed)?;
            Some(Credential::Share {
                grant: bytes(g.grant()),
                signature: bytes(g.signature()),
            })
        }
        fb::Credential::MigrationCredential => {
            let c = r
                .credential_as_migration_credential()
                .ok_or(Refusal::Malformed)?;
            Some(Credential::Migration(signed_migration_grant_of(c.grant())?))
        }
        _ => return Err(Refusal::Malformed),
    };
    let m = Refusal::Malformed;
    let body = match r.body_type() {
        fb::RequestBody::GetBlock => Body::GetBlock {
            hash: bytes(r.body_as_get_block().ok_or(m)?.hash()),
        },
        fb::RequestBody::PutBlock => Body::PutBlock {
            data: bytes(r.body_as_put_block().ok_or(m)?.data()),
        },
        fb::RequestBody::CommitRoot => {
            let c = r.body_as_commit_root().ok_or(m)?;
            Body::CommitRoot {
                base_root: bytes(c.base_root()),
                new_root: bytes(c.new_root()),
                root_seal: bytes(c.root_seal()),
            }
        }
        fb::RequestBody::ReportIncident => Body::ReportIncident {
            hash: bytes(r.body_as_report_incident().ok_or(m)?.hash()),
        },
        fb::RequestBody::RenewGrant => Body::RenewGrant {
            grant_pub: bytes(r.body_as_renew_grant().ok_or(m)?.grant_pub()),
        },
        fb::RequestBody::Delegate => {
            Body::Delegate(delegation_of(r.body_as_delegate().ok_or(m)?.credential())?)
        }
        fb::RequestBody::StoreFragment => Body::StoreFragment {
            data: bytes(r.body_as_store_fragment().ok_or(m)?.data()),
        },
        fb::RequestBody::Challenge => {
            let c = r.body_as_challenge().ok_or(m)?;
            Body::Challenge {
                hash: bytes(c.hash()),
                nonce: bytes(c.nonce()),
            }
        }
        fb::RequestBody::FetchFragment => Body::FetchFragment {
            hash: bytes(r.body_as_fetch_fragment().ok_or(m)?.hash()),
        },
        fb::RequestBody::Tombstone => {
            let t = r.body_as_tombstone().ok_or(m)?;
            Body::Tombstone {
                timestamp: t.timestamp(),
                hashes: bytes(t.hashes()),
                signature: bytes(t.signature()),
            }
        }
        fb::RequestBody::OwnershipQuery => Body::OwnershipQuery {
            hashes: bytes(r.body_as_ownership_query().ok_or(m)?.hashes()),
        },
        fb::RequestBody::Probe => Body::Probe {
            nonce: bytes(r.body_as_probe().ok_or(m)?.nonce()),
        },
        fb::RequestBody::ProposePartnership => {
            let x = r.body_as_propose_partnership().ok_or(m)?;
            Body::ProposePartnership {
                allowance_blocks: x.allowance_blocks(),
                node_entry: bytes(x.node_entry()),
            }
        }
        fb::RequestBody::Attach => {
            let x = r.body_as_attach().ok_or(m)?;
            Body::Attach {
                salt: bytes(x.salt()),
                sig_pub_user: bytes(x.sig_pub_user()),
                vdf_y: bytes(x.vdf_y()),
                vdf_pi: bytes(x.vdf_pi()),
                signature: bytes(x.signature()),
            }
        }
        fb::RequestBody::EmergencyPut => Body::EmergencyPut {
            data: bytes(r.body_as_emergency_put().ok_or(m)?.data()),
        },
        fb::RequestBody::EmergencyGet => {
            let x = r.body_as_emergency_get().ok_or(m)?;
            Body::EmergencyGet {
                emergency_pub: bytes(x.emergency_pub()),
                hash: bytes(x.hash()),
            }
        }
        fb::RequestBody::EmergencyRelease => {
            let x = r.body_as_emergency_release().ok_or(m)?;
            Body::EmergencyRelease {
                emergency_pub: bytes(x.emergency_pub()),
                timestamp: x.timestamp(),
                hashes: bytes(x.hashes()),
                signature: bytes(x.signature()),
            }
        }
        fb::RequestBody::ReadMessages => {
            let x = r.body_as_read_messages().ok_or(m)?;
            Body::ReadMessages {
                since_info: x.since_info(),
                since_alert: x.since_alert(),
            }
        }
        fb::RequestBody::PostMessage => Body::PostMessage {
            text: r
                .body_as_post_message()
                .ok_or(m)?
                .text()
                .unwrap_or_default()
                .to_string(),
        },
        fb::RequestBody::RevokeShare => Body::RevokeShare {
            share_id: bytes(r.body_as_revoke_share().ok_or(m)?.share_id()),
        },
        fb::RequestBody::ReleaseBlocks => {
            let hashes = bytes(r.body_as_release_blocks().ok_or(m)?.hashes());
            if !hashes.len().is_multiple_of(32) || hashes.len() > 32 * MAX_RELEASE_BLOCKS {
                return Err(m);
            }
            Body::ReleaseBlocks { hashes }
        }
        fb::RequestBody::ListBlocks => {
            let x = r.body_as_list_blocks().ok_or(m)?;
            Body::ListBlocks {
                after: bytes(x.after()),
                limit: x.limit().min(MAX_RELEASE_BLOCKS as u32),
            }
        }
        fb::RequestBody::ListFragments => {
            let x = r.body_as_list_fragments().ok_or(m)?;
            Body::ListFragments {
                after: bytes(x.after()),
                limit: x.limit().min(MAX_RELEASE_BLOCKS as u32),
            }
        }
        fb::RequestBody::ListRoots => Body::ListRoots,
        fb::RequestBody::PurgeRoots => {
            let x = r.body_as_purge_roots().ok_or(m)?;
            Body::PurgeRoots { before: x.before(), code: text(x.code()), assertion: assertion(x.assertion()) }
        }
        fb::RequestBody::Set2fa => {
            let x = r.body_as_set_2fa().ok_or(m)?;
            Body::Set2fa {
                secret: bytes(x.secret()),
                code: x.code().unwrap_or("").to_string(),
                recovery: bytes(x.recovery()),
                current: text(x.current()),
                assertion: assertion(x.assertion()),
            }
        }
        fb::RequestBody::Remove2fa => {
            let x = r.body_as_remove_2fa().ok_or(m)?;
            Body::Remove2fa { code: text(x.code()), assertion: assertion(x.assertion()), totp_only: x.totp_only() }
        }
        fb::RequestBody::NodeKeys => Body::NodeKeys,
        fb::RequestBody::GetMfaChallenge => {
            let x = r.body_as_get_mfa_challenge().ok_or(m)?;
            Body::GetMfaChallenge {
                operation: MfaOperation::from_fb(x.operation()).ok_or(m)?,
                binding: x.binding().and_then(|v| v.bytes().try_into().ok()).ok_or(m)?,
            }
        }
        fb::RequestBody::AddSecurityKey => {
            let x = r.body_as_add_security_key().ok_or(m)?;
            Body::AddSecurityKey {
                nonce: bytes(x.nonce()),
                attestation_object: bytes(x.attestation_object()),
                client_data_json: bytes(x.client_data_json()),
                name: text(x.name()),
                recovery: bytes(x.recovery()),
                code: text(x.code()),
                assertion: assertion(x.assertion()),
            }
        }
        fb::RequestBody::RemoveSecurityKey => {
            let x = r.body_as_remove_security_key().ok_or(m)?;
            Body::RemoveSecurityKey {
                credential_id: bytes(x.credential_id()),
                code: text(x.code()),
                assertion: assertion(x.assertion()),
            }
        }
        fb::RequestBody::ListPending => Body::ListPending,
        fb::RequestBody::ListDevices => Body::ListDevices,
        fb::RequestBody::CancelPending => Body::CancelPending {
            id: r.body_as_cancel_pending().ok_or(m)?.id(),
        },
        fb::RequestBody::BlockStatus => {
            let hashes = bytes(r.body_as_block_status().ok_or(m)?.hashes());
            if !hashes.len().is_multiple_of(32) || hashes.len() > 32 * MAX_RELEASE_BLOCKS {
                return Err(m);
            }
            Body::BlockStatus { hashes }
        }
        fb::RequestBody::RotateUser => {
            let x = r.body_as_rotate_user().ok_or(m)?;
            let envelopes: Vec<_> = x.envelopes().into_iter().flatten().map(envelope_of).collect();
            if envelopes.len() > crate::rotation::MAX_ENVELOPES {
                return Err(m);
            }
            Body::RotateUser {
                new_user_id: bytes(x.new_user_id()),
                new_salt: bytes(x.new_salt()),
                code: text(x.code()),
                assertion: assertion(x.assertion()),
                envelopes,
            }
        }
        fb::RequestBody::FetchRotation => Body::FetchRotation,
        fb::RequestBody::StartMigration => {
            let x = r.body_as_start_migration().ok_or(m)?;
            Body::StartMigration {
                grant: signed_migration_grant_of(x.grant())?,
                old_node_addrs: x
                    .old_node_addrs()
                    .map(|v| v.iter().map(str::to_string).collect())
                    .unwrap_or_default(),
            }
        }
        fb::RequestBody::MigrationStatus => Body::MigrationStatus,
        fb::RequestBody::HandoffDispersal => {
            let x = r.body_as_handoff_dispersal().ok_or(m)?;
            Body::HandoffDispersal {
                dispersal_root_pointer: bytes(x.dispersal_root_pointer()),
                k_dispersal_content: bytes(x.k_dispersal_content()),
            }
        }
        fb::RequestBody::CancelMigration => Body::CancelMigration {
            migration_id: bytes(r.body_as_cancel_migration().ok_or(m)?.migration_id()),
        },
        fb::RequestBody::FreezeForMigration => Body::FreezeForMigration {
            notice: signed_notice_bytes(r.body_as_freeze_for_migration().ok_or(m)?.notice())?,
        },
        fb::RequestBody::ConcludeMigration => Body::ConcludeMigration {
            migration_id: bytes(r.body_as_conclude_migration().ok_or(m)?.migration_id()),
        },
        fb::RequestBody::RotateAttachment => Body::RotateAttachment {
            new_salt: bytes(r.body_as_rotate_attachment().ok_or(m)?.new_salt()),
        },
        fb::RequestBody::GetUsage => {
            let x = r.body_as_get_usage().ok_or(m)?;
            let sid = || id(&bytes(x.subject_id()));
            let subject = match x.history() {
                fb::UsageSubject::Current => UsageSubject::Current,
                fb::UsageSubject::Host => UsageSubject::Host,
                fb::UsageSubject::Partner => UsageSubject::Partner(sid()?),
                fb::UsageSubject::Rescue => UsageSubject::Rescue(sid()?),
                _ => return Err(m),
            };
            Body::GetUsage { subject, latency_ms: x.latency_ms() }
        }
        fb::RequestBody::FreezeSpace => {
            let x = r.body_as_freeze_space().ok_or(m)?;
            let suspect_root = bytes(x.suspect_root());
            if !suspect_root.is_empty() && suspect_root.len() != 32 {
                return Err(m);
            }
            Body::FreezeSpace { suspect_root, changed: x.changed() }
        }
        fb::RequestBody::UnfreezeSpace => Body::UnfreezeSpace {
            approve: r.body_as_unfreeze_space().ok_or(m)?.approve(),
        },
        _ => return Err(m),
    };
    Ok(Request { credential, body })
}

/// Encode une réponse.
pub fn encode_response(r: &Response) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let (t, o) = match r {
        Response::Failure(code) => {
            let o = fb::Failure::create(&mut b, &fb::FailureArgs { code: code.to_fb(), ..Default::default() });
            (fb::ResponseBody::Failure, o.as_union_value())
        }
        Response::BlockData(data) => {
            let d = b.create_vector(data);
            let o = fb::BlockData::create(&mut b, &fb::BlockDataArgs { data: Some(d) });
            (fb::ResponseBody::BlockData, o.as_union_value())
        }
        Response::Stored(hash) => {
            let h = b.create_vector(hash);
            let o = fb::Stored::create(&mut b, &fb::StoredArgs { hash: Some(h) });
            (fb::ResponseBody::Stored, o.as_union_value())
        }
        Response::RootState {
            committed,
            current_root,
            quota_bytes,
            used_bytes,
            current_root_seal,
            alert,
            approved_root,
            held_approved,
        } => {
            let c = b.create_vector(current_root);
            let z = (!current_root_seal.is_empty()).then(|| b.create_vector(current_root_seal));
            let al = alert.as_ref().map(|a| alert_fb(&mut b, a));
            let ap = (!approved_root.is_empty()).then(|| b.create_vector(approved_root));
            let o = fb::RootState::create(
                &mut b,
                &fb::RootStateArgs {
                    committed: *committed,
                    current_root: Some(c),
                    quota_bytes: *quota_bytes,
                    used_bytes: *used_bytes,
                    current_root_seal: z,
                    alert: al,
                    approved_root: ap,
                    held_approved: *held_approved,
                },
            );
            (fb::ResponseBody::RootState, o.as_union_value())
        }
        Response::FragmentReceipt { hash, signature } => {
            let h = b.create_vector(hash);
            let s = b.create_vector(signature);
            let o = fb::FragmentReceipt::create(
                &mut b,
                &fb::FragmentReceiptArgs {
                    hash: Some(h),
                    signature: Some(s),
                },
            );
            (fb::ResponseBody::FragmentReceipt, o.as_union_value())
        }
        Response::ChallengeResponse(digest) => {
            let d = b.create_vector(digest);
            let o = fb::ChallengeResponse::create(
                &mut b,
                &fb::ChallengeResponseArgs { digest: Some(d) },
            );
            (fb::ResponseBody::ChallengeResponse, o.as_union_value())
        }
        Response::Ack { freed } => {
            let o = fb::Ack::create(&mut b, &fb::AckArgs { freed: *freed, ..Default::default() });
            (fb::ResponseBody::Ack, o.as_union_value())
        }
        Response::UserSuccession(s) => {
            let s = b.create_vector(s);
            let o = fb::Ack::create(&mut b, &fb::AckArgs { user_succession: Some(s), ..Default::default() });
            (fb::ResponseBody::Ack, o.as_union_value())
        }
        Response::GrantIssued(g) => {
            let g = signed_grant_fb(&mut b, g);
            let o = fb::GrantIssued::create(&mut b, &fb::GrantIssuedArgs { grant: Some(g) });
            (fb::ResponseBody::GrantIssued, o.as_union_value())
        }
        Response::ProbeReply {
            nonce,
            accepting_partners,
            node_name,
            accepting_users,
        } => {
            let n = b.create_vector(nonce);
            let name = node_name
                .as_deref()
                .map(crate::pseudo::sanitize)
                .filter(|n| !n.is_empty())
                .map(|n| b.create_string(&n));
            let o = fb::ProbeReply::create(
                &mut b,
                &fb::ProbeReplyArgs {
                    nonce: Some(n),
                    accepting_partners: *accepting_partners,
                    node_name: name,
                    accepting_users: *accepting_users,
                },
            );
            (fb::ResponseBody::ProbeReply, o.as_union_value())
        }
        Response::OwnershipAnswer { owned } => {
            let v = b.create_vector(owned);
            let o =
                fb::OwnershipAnswer::create(&mut b, &fb::OwnershipAnswerArgs { owned: Some(v) });
            (fb::ResponseBody::OwnershipAnswer, o.as_union_value())
        }
        Response::PartnershipAnswer { granted_blocks } => {
            let o = fb::PartnershipAnswer::create(
                &mut b,
                &fb::PartnershipAnswerArgs {
                    granted_blocks: *granted_blocks,
                },
            );
            (fb::ResponseBody::PartnershipAnswer, o.as_union_value())
        }
        Response::Attached { quota_bytes, salt } => {
            let s = (!salt.is_empty()).then(|| b.create_vector(salt));
            let o = fb::Attached::create(
                &mut b,
                &fb::AttachedArgs {
                    quota_bytes: *quota_bytes,
                    salt: s,
                },
            );
            (fb::ResponseBody::Attached, o.as_union_value())
        }
        Response::Messages {
            messages: list,
            node_name,
        } => {
            let name = node_name
                .as_deref()
                .map(crate::pseudo::sanitize)
                .filter(|n| !n.is_empty())
                .map(|n| b.create_string(&n));
            let items: Vec<_> = list
                .iter()
                .map(|s| {
                    let message = b.create_vector(&s.message);
                    let signature = b.create_vector(&s.signature);
                    fb::SignedNodeMessage::create(
                        &mut b,
                        &fb::SignedNodeMessageArgs {
                            message: Some(message),
                            signature: Some(signature),
                        },
                    )
                })
                .collect();
            let v = b.create_vector(&items);
            let o = fb::Messages::create(
                &mut b,
                &fb::MessagesArgs {
                    messages: Some(v),
                    node_name: name,
                },
            );
            (fb::ResponseBody::Messages, o.as_union_value())
        }
        Response::BlockList { hashes, more } => {
            let v = b.create_vector(hashes);
            let o = fb::BlockList::create(
                &mut b,
                &fb::BlockListArgs {
                    hashes: Some(v),
                    more: *more,
                },
            );
            (fb::ResponseBody::BlockList, o.as_union_value())
        }
        Response::RootList {
            versions,
            retention_s,
        } => {
            let list: Vec<_> = versions
                .iter()
                .map(|v| {
                    let root = b.create_vector(&v.root);
                    let seal = (!v.root_seal.is_empty()).then(|| b.create_vector(&v.root_seal));
                    let by = (!v.committed_by.is_empty()).then(|| b.create_vector(&v.committed_by));
                    fb::RootVersion::create(
                        &mut b,
                        &fb::RootVersionArgs {
                            root: Some(root),
                            root_seal: seal,
                            valid_from: v.valid_from,
                            replaced_at: v.replaced_at,
                            committed_by: by,
                        },
                    )
                })
                .collect();
            let list = b.create_vector(&list);
            let o = fb::RootList::create(
                &mut b,
                &fb::RootListArgs {
                    versions: Some(list),
                    retention_s: *retention_s,
                },
            );
            (fb::ResponseBody::RootList, o.as_union_value())
        }
        Response::BlockStatusAnswer { present, pending } => {
            let p = b.create_vector(present);
            let q = b.create_vector(pending);
            let o = fb::BlockStatusAnswer::create(
                &mut b,
                &fb::BlockStatusAnswerArgs {
                    present: Some(p),
                    pending: Some(q),
                },
            );
            (fb::ResponseBody::BlockStatusAnswer, o.as_union_value())
        }
        Response::Deferred { id, due_at } => {
            let o = fb::Deferred::create(&mut b, &fb::DeferredArgs { id: *id, due_at: *due_at });
            (fb::ResponseBody::Deferred, o.as_union_value())
        }
        Response::NodeKeys { keys, signature } => {
            let (k, s) = (b.create_vector(keys), b.create_vector(signature));
            let o = fb::NodeKeysReply::create(&mut b, &fb::NodeKeysReplyArgs { keys: Some(k), signature: Some(s) });
            (fb::ResponseBody::NodeKeysReply, o.as_union_value())
        }
        Response::MfaChallenge { nonce, expires_at } => {
            let n = b.create_vector(nonce);
            let o = fb::MfaChallenge::create(&mut b, &fb::MfaChallengeArgs { nonce: Some(n), expires_at: *expires_at });
            (fb::ResponseBody::MfaChallenge, o.as_union_value())
        }
        Response::PendingList { twofa, ops, keys, totp } => {
            let list: Vec<_> = ops
                .iter()
                .map(|o| {
                    let k = b.create_string(&o.kind);
                    fb::PendingOp::create(&mut b, &fb::PendingOpArgs { id: o.id, kind: Some(k), created_at: o.created_at, due_at: o.due_at })
                })
                .collect();
            let list = b.create_vector(&list);
            let keys: Vec<_> = keys
                .iter()
                .map(|k| {
                    let id = b.create_vector(&k.credential_id);
                    let n = b.create_string(&k.name);
                    fb::SecurityKeyInfo::create(
                        &mut b,
                        &fb::SecurityKeyInfoArgs { credential_id: Some(id), name: Some(n), added_at: k.added_at },
                    )
                })
                .collect();
            let keys = b.create_vector(&keys);
            let o = fb::PendingList::create(&mut b, &fb::PendingListArgs { twofa: *twofa, ops: Some(list), security_keys: Some(keys), totp: *totp });
            (fb::ResponseBody::PendingList, o.as_union_value())
        }
        Response::RotationEnvelope(e) => {
            let o = envelope_fb(&mut b, e);
            (fb::ResponseBody::RotationEnvelope, o.as_union_value())
        }
        Response::DeviceList { devices } => {
            let list: Vec<_> = devices
                .iter()
                .map(|d| {
                    let p = b.create_vector(&d.peer_id);
                    let ip = b.create_string(&d.ip);
                    let c = b.create_string(&d.country);
                    fb::DeviceSeen::create(&mut b, &fb::DeviceSeenArgs { peer_id: Some(p), last_at: d.last_at, ip: Some(ip), country: Some(c) })
                })
                .collect();
            let list = b.create_vector(&list);
            let o = fb::DeviceList::create(&mut b, &fb::DeviceListArgs { devices: Some(list) });
            (fb::ResponseBody::DeviceList, o.as_union_value())
        }
        Response::MigrationProgress(p) => {
            use crate::migration::State;
            let state = match p.state {
                State::Transferring => fb::MigrationState::Transferring,
                State::Rebuilding => fb::MigrationState::Rebuilding,
                State::WaitingGrant => fb::MigrationState::WaitingGrant,
                State::Complete => fb::MigrationState::Complete,
                State::Failed => fb::MigrationState::Failed,
            };
            let o = fb::MigrationProgress::create(
                &mut b,
                &fb::MigrationProgressArgs {
                    state,
                    total: p.total,
                    from_old_node: p.from_old_node,
                    rebuilt: p.rebuilt,
                    missing: p.missing,
                    needs_handoff: p.needs_handoff,
                    failure: match p.failure {
                        crate::migration::Failure::None => fb::MigrationFailure::NoFailure,
                        crate::migration::Failure::NothingRecoverable => fb::MigrationFailure::NothingRecoverable,
                        crate::migration::Failure::BlocksMissing => fb::MigrationFailure::BlocksMissing,
                    },
                    failing_since: p.failing_since,
                },
            );
            (fb::ResponseBody::MigrationProgress, o.as_union_value())
        }
        Response::Migrated { notice } => {
            let n = b.create_vector(notice);
            let o = fb::Failure::create(
                &mut b,
                &fb::FailureArgs {
                    code: fb::ErrorCode::Migrated,
                    migration_notice: Some(n),
                    ..Default::default()
                },
            );
            (fb::ResponseBody::Failure, o.as_union_value())
        }
        Response::SpaceFrozen(a) => {
            let al = alert_fb(&mut b, a);
            let o = fb::Failure::create(
                &mut b,
                &fb::FailureArgs {
                    code: fb::ErrorCode::SpaceFrozen,
                    mass_change: Some(al),
                    ..Default::default()
                },
            );
            (fb::ResponseBody::Failure, o.as_union_value())
        }
        Response::SaltRotated { new_salt } => {
            let n = b.create_vector(new_salt);
            let o = fb::Failure::create(
                &mut b,
                &fb::FailureArgs {
                    code: fb::ErrorCode::SaltRotated,
                    new_salt: Some(n),
                    ..Default::default()
                },
            );
            (fb::ResponseBody::Failure, o.as_union_value())
        }
        Response::Usage(u) => {
            let partners: Vec<_> = u
                .partners
                .iter()
                .map(|p| {
                    let nid = b.create_vector(&p.node_id[..]);
                    let name = b.create_string(&p.name);
                    let country = b.create_string(&p.country);
                    let fh = usage_series_fb(&mut b, &p.fragments_history);
                    let uh = usage_series_fb(&mut b, &p.up_history);
                    let dh = usage_series_fb(&mut b, &p.down_history);
                    fb::PartnerUsage::create(
                        &mut b,
                        &fb::PartnerUsageArgs {
                            node_id: Some(nid),
                            name: Some(name),
                            country: Some(country),
                            reachable: p.reachable,
                            latency_ms: p.latency_ms,
                            rate_up: p.rate_up,
                            rate_down: p.rate_down,
                            up_24h: p.up_24h,
                            down_24h: p.down_24h,
                            fragments: p.fragments,
                            fragments_history: fh,
                            up_history: uh,
                            down_history: dh,
                        },
                    )
                })
                .collect();
            let partners = b.create_vector(&partners);
            let rescue: Vec<_> = u
                .rescue
                .iter()
                .map(|r| {
                    let nid = b.create_vector(&r.node_id[..]);
                    let ph = usage_series_fb(&mut b, &r.pending_history);
                    let dh = usage_series_fb(&mut b, &r.down_history);
                    fb::RescueUsage::create(
                        &mut b,
                        &fb::RescueUsageArgs {
                            node_id: Some(nid),
                            state: if r.fetching { fb::RescueFetchState::Fetching } else { fb::RescueFetchState::Waiting },
                            pending_blocks: r.pending_blocks,
                            down_24h: r.down_24h,
                            pending_history: ph,
                            down_history: dh,
                        },
                    )
                })
                .collect();
            let rescue = b.create_vector(&rescue);
            let ip = b.create_string(&u.device_ip);
            let country = b.create_string(&u.device_country);
            let uh = usage_series_fb(&mut b, &u.used_history);
            let dh = usage_series_fb(&mut b, &u.dispersed_history);
            let o = fb::UsageReport::create(
                &mut b,
                &fb::UsageReportArgs {
                    state: if u.maintenance { fb::HostRunState::Maintenance } else { fb::HostRunState::Online },
                    migration: match u.migration {
                        MigrationRole::None => fb::UserMigrationRole::NoMigration,
                        MigrationRole::MovingOut => fb::UserMigrationRole::MovingOut,
                        MigrationRole::MovingIn => fb::UserMigrationRole::MovingIn,
                    },
                    device_ip: Some(ip),
                    device_country: Some(country),
                    used_blocks: u.used_blocks,
                    quota_blocks: u.quota_blocks,
                    dispersed_blocks: u.dispersed_blocks,
                    undispersed_blocks: u.undispersed_blocks,
                    used_history: uh,
                    dispersed_history: dh,
                    partners: Some(partners),
                    rescue: Some(rescue),
                },
            );
            (fb::ResponseBody::UsageReport, o.as_union_value())
        }
    };
    let root = fb::BlockResponse::create(
        &mut b,
        &fb::BlockResponseArgs {
            version: VERSION,
            body_type: t,
            body: Some(o),
            ..Default::default()
        },
    );
    fb::finish_block_response_buffer(&mut b, root);
    b.finished_data().to_vec()
}

/// Décode une réponse.
pub fn decode_response(buf: &[u8]) -> Result<Response, Refusal> {
    if buf.len() > MAX_MESSAGE_BYTES {
        return Err(Refusal::TooLarge);
    }
    if buf.len() < 8 || !fb::block_response_buffer_has_identifier(buf) {
        return Err(Refusal::Malformed);
    }
    let r = fb::root_as_block_response(buf).map_err(|_| Refusal::Malformed)?;
    if r.version() != VERSION {
        return Err(Refusal::Malformed);
    }
    let m = Refusal::Malformed;
    Ok(match r.body_type() {
        fb::ResponseBody::Failure => {
            let f = r.body_as_failure().ok_or(m)?;
            if f.code() == fb::ErrorCode::Migrated {
                Response::Migrated {
                    notice: bytes(f.migration_notice()),
                }
            } else if f.code() == fb::ErrorCode::SpaceFrozen {
                Response::SpaceFrozen(f.mass_change().map(alert_of).unwrap_or_default())
            } else if f.code() == fb::ErrorCode::SaltRotated {
                Response::SaltRotated {
                    new_salt: bytes(f.new_salt()),
                }
            } else {
                Response::Failure(Refusal::from_fb(f.code())?)
            }
        }
        fb::ResponseBody::BlockData => {
            Response::BlockData(bytes(r.body_as_block_data().ok_or(m)?.data()))
        }
        fb::ResponseBody::Stored => Response::Stored(bytes(r.body_as_stored().ok_or(m)?.hash())),
        fb::ResponseBody::RootState => {
            let s = r.body_as_root_state().ok_or(m)?;
            Response::RootState {
                committed: s.committed(),
                current_root: bytes(s.current_root()),
                quota_bytes: s.quota_bytes(),
                used_bytes: s.used_bytes(),
                current_root_seal: bytes(s.current_root_seal()),
                alert: s.alert().map(alert_of),
                approved_root: bytes(s.approved_root()),
                held_approved: s.held_approved(),
            }
        }
        fb::ResponseBody::FragmentReceipt => {
            let s = r.body_as_fragment_receipt().ok_or(m)?;
            Response::FragmentReceipt {
                hash: bytes(s.hash()),
                signature: bytes(s.signature()),
            }
        }
        fb::ResponseBody::ChallengeResponse => {
            Response::ChallengeResponse(bytes(r.body_as_challenge_response().ok_or(m)?.digest()))
        }
        fb::ResponseBody::Ack => {
            let a = r.body_as_ack().ok_or(m)?;
            match a.user_succession() {
                Some(s) if !s.is_empty() => Response::UserSuccession(s.bytes().to_vec()),
                _ => Response::Ack { freed: a.freed() },
            }
        }
        fb::ResponseBody::ProbeReply => {
            let x = r.body_as_probe_reply().ok_or(m)?;
            Response::ProbeReply {
                nonce: bytes(x.nonce()),
                accepting_partners: x.accepting_partners(),
                node_name: x
                    .node_name()
                    .map(crate::pseudo::sanitize)
                    .filter(|n| !n.is_empty()),
                accepting_users: x.accepting_users(),
            }
        }
        fb::ResponseBody::PartnershipAnswer => Response::PartnershipAnswer {
            granted_blocks: r.body_as_partnership_answer().ok_or(m)?.granted_blocks(),
        },
        fb::ResponseBody::OwnershipAnswer => Response::OwnershipAnswer {
            owned: bytes(r.body_as_ownership_answer().ok_or(m)?.owned()),
        },
        fb::ResponseBody::Attached => {
            let a = r.body_as_attached().ok_or(m)?;
            Response::Attached {
                quota_bytes: a.quota_bytes(),
                salt: bytes(a.salt()),
            }
        }
        fb::ResponseBody::Messages => {
            let body = r.body_as_messages().ok_or(m)?;
            Response::Messages {
                messages: body
                    .messages()
                    .map(|v| {
                        v.iter()
                            .map(|s| crate::message::Signed {
                                message: bytes(s.message()),
                                signature: bytes(s.signature()),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                node_name: body
                    .node_name()
                    .map(crate::pseudo::sanitize)
                    .filter(|n| !n.is_empty()),
            }
        }
        fb::ResponseBody::GrantIssued => {
            Response::GrantIssued(signed_grant_of(r.body_as_grant_issued().ok_or(m)?.grant())?)
        }
        fb::ResponseBody::BlockList => {
            let x = r.body_as_block_list().ok_or(m)?;
            Response::BlockList {
                hashes: bytes(x.hashes()),
                more: x.more(),
            }
        }
        fb::ResponseBody::RootList => {
            let x = r.body_as_root_list().ok_or(m)?;
            Response::RootList {
                versions: x
                    .versions()
                    .map(|v| {
                        v.iter()
                            .map(|e| RootVersion {
                                root: bytes(e.root()),
                                root_seal: bytes(e.root_seal()),
                                valid_from: e.valid_from(),
                                replaced_at: e.replaced_at(),
                                committed_by: bytes(e.committed_by()),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                retention_s: x.retention_s(),
            }
        }
        fb::ResponseBody::BlockStatusAnswer => {
            let x = r.body_as_block_status_answer().ok_or(m)?;
            Response::BlockStatusAnswer {
                present: bytes(x.present()),
                pending: bytes(x.pending()),
            }
        }
        fb::ResponseBody::Deferred => {
            let x = r.body_as_deferred().ok_or(m)?;
            Response::Deferred { id: x.id(), due_at: x.due_at() }
        }
        fb::ResponseBody::NodeKeysReply => {
            let x = r.body_as_node_keys_reply().ok_or(m)?;
            Response::NodeKeys { keys: bytes(x.keys()), signature: bytes(x.signature()) }
        }
        fb::ResponseBody::MfaChallenge => {
            let x = r.body_as_mfa_challenge().ok_or(m)?;
            Response::MfaChallenge { nonce: bytes(x.nonce()), expires_at: x.expires_at() }
        }
        fb::ResponseBody::PendingList => {
            let x = r.body_as_pending_list().ok_or(m)?;
            let keys: Vec<KeyInfo> = x
                .security_keys()
                .into_iter()
                .flatten()
                .map(|k| KeyInfo { credential_id: bytes(k.credential_id()), name: text(k.name()), added_at: k.added_at() })
                .collect();
            Response::PendingList {
                twofa: x.twofa(),
                // Nœud antérieur aux clés de sécurité : son 2FA est un TOTP.
                totp: x.totp() || (x.twofa() && keys.is_empty()),
                keys,
                ops: x
                    .ops()
                    .map(|v| {
                        v.iter()
                            .map(|o| PendingOp {
                                id: o.id(),
                                kind: o.kind().unwrap_or("").to_string(),
                                created_at: o.created_at(),
                                due_at: o.due_at(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            }
        }
        fb::ResponseBody::RotationEnvelope => Response::RotationEnvelope(envelope_of(r.body_as_rotation_envelope().ok_or(m)?)),
        fb::ResponseBody::DeviceList => {
            let x = r.body_as_device_list().ok_or(m)?;
            Response::DeviceList {
                devices: x
                    .devices()
                    .map(|v| {
                        v.iter()
                            .map(|d| DeviceSeen {
                                peer_id: d.peer_id().map(|p| p.bytes().to_vec()).unwrap_or_default(),
                                last_at: d.last_at(),
                                ip: d.ip().unwrap_or("").to_string(),
                                country: d.country().unwrap_or("").to_string(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            }
        }
        fb::ResponseBody::MigrationProgress => {
            use crate::migration::State;
            let x = r.body_as_migration_progress().ok_or(m)?;
            let state = match x.state() {
                fb::MigrationState::Transferring => State::Transferring,
                fb::MigrationState::Rebuilding => State::Rebuilding,
                fb::MigrationState::WaitingGrant => State::WaitingGrant,
                fb::MigrationState::Complete => State::Complete,
                fb::MigrationState::Failed => State::Failed,
                _ => return Err(m),
            };
            Response::MigrationProgress(crate::migration::Progress {
                state,
                total: x.total(),
                from_old_node: x.from_old_node(),
                rebuilt: x.rebuilt(),
                missing: x.missing(),
                needs_handoff: x.needs_handoff(),
                failure: match x.failure() {
                    fb::MigrationFailure::NothingRecoverable => crate::migration::Failure::NothingRecoverable,
                    fb::MigrationFailure::BlocksMissing => crate::migration::Failure::BlocksMissing,
                    // Valeur inconnue (version plus récente) : pas de raison.
                    _ => crate::migration::Failure::None,
                },
                failing_since: x.failing_since(),
            })
        }
        fb::ResponseBody::UsageReport => {
            let x = r.body_as_usage_report().ok_or(m)?;
            let migration = match x.migration() {
                fb::UserMigrationRole::NoMigration => MigrationRole::None,
                fb::UserMigrationRole::MovingOut => MigrationRole::MovingOut,
                fb::UserMigrationRole::MovingIn => MigrationRole::MovingIn,
                _ => return Err(m),
            };
            let mut partners = Vec::new();
            for p in x.partners().into_iter().flatten() {
                partners.push(PartnerUsage {
                    node_id: id(&bytes(p.node_id()))?,
                    name: p.name().unwrap_or("").to_string(),
                    country: p.country().unwrap_or("").to_string(),
                    reachable: p.reachable(),
                    latency_ms: p.latency_ms(),
                    rate_up: p.rate_up(),
                    rate_down: p.rate_down(),
                    up_24h: p.up_24h(),
                    down_24h: p.down_24h(),
                    fragments: p.fragments(),
                    fragments_history: usage_series_of(p.fragments_history()),
                    up_history: usage_series_of(p.up_history()),
                    down_history: usage_series_of(p.down_history()),
                });
            }
            let mut rescue = Vec::new();
            for q in x.rescue().into_iter().flatten() {
                rescue.push(RescueUsage {
                    node_id: id(&bytes(q.node_id()))?,
                    fetching: q.state() == fb::RescueFetchState::Fetching,
                    pending_blocks: q.pending_blocks(),
                    down_24h: q.down_24h(),
                    pending_history: usage_series_of(q.pending_history()),
                    down_history: usage_series_of(q.down_history()),
                });
            }
            Response::Usage(UsageReport {
                maintenance: x.state() == fb::HostRunState::Maintenance,
                migration,
                device_ip: x.device_ip().unwrap_or("").to_string(),
                device_country: x.device_country().unwrap_or("").to_string(),
                used_blocks: x.used_blocks(),
                quota_blocks: x.quota_blocks(),
                dispersed_blocks: x.dispersed_blocks(),
                undispersed_blocks: x.undispersed_blocks(),
                used_history: usage_series_of(x.used_history()),
                dispersed_history: usage_series_of(x.dispersed_history()),
                partners,
                rescue,
            })
        }
        _ => return Err(m),
    })
}

// --------------------------------------------------------- authentification

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn id(v: &[u8]) -> Result<Id, Refusal> {
    v.try_into().map_err(|_| Refusal::Malformed)
}

fn pub_of(seed: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Preuve Connecteur → Nœud, liée aux deux `PeerId` de la connexion.
pub fn connector_proof(k_attach: &[u8; 32], connector_peer: &[u8], node_peer: &[u8]) -> Id {
    kdf(k_attach, CONNECTOR_AUTH, &[], &[connector_peer, node_peer])
        .expect("HKDF-SHA256 : 32 o toujours dérivables")
}

/// Vérifie la preuve à temps constant.
pub fn verify_connector_proof(
    k_attach: &[u8; 32],
    connector_peer: &[u8],
    node_peer: &[u8],
    proof: &[u8],
) -> bool {
    ct_eq(&connector_proof(k_attach, connector_peer, node_peer), proof)
}

/// Contenu d'une `RescueGrant`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub issuer_node_id: Id,
    /// Clé hybride de l'émetteur, constatée à la vérification.
    pub issuer_signer: Id,
    pub grant_pub: Id,
    pub expires_at: u64,
    pub covered_node_ids: Vec<Id>,
}

/// Le Nœud (`priv_node`) délivre une autorisation à `grant_pub`, valable
/// `GRANT_TTL_SECONDS`, couvrant ses anciens `node_id` (`covered`).
pub fn issue_grant(priv_node: &[u8; 32], grant_pub: &Id, now: u64, covered: &[Id]) -> SignedGrant {
    let mut b = FlatBufferBuilder::new();
    let issuer = b.create_vector(&pub_of(priv_node));
    let gp = b.create_vector(grant_pub);
    let cov = b.create_vector(&covered.concat());
    let g = fb::RescueGrant::create(
        &mut b,
        &fb::RescueGrantArgs {
            issuer_node_id: Some(issuer),
            grant_pub: Some(gp),
            expires_at: now + GRANT_TTL_SECONDS,
            covered_node_ids: Some(cov),
        },
    );
    b.finish_minimal(g);
    let grant = b.finished_data().to_vec();
    let signature = sign(priv_node, SIG_LABEL_RESCUE_GRANT, &grant);
    SignedGrant { grant, signature }
}

/// Vérifie la signature de l'émetteur et l'expiration.
pub fn open_grant(sg: &SignedGrant, now: u64) -> Result<Grant, Refusal> {
    let g = flatbuffers::root::<fb::RescueGrant>(&sg.grant).map_err(|_| Refusal::Malformed)?;
    let issuer = id(&bytes(g.issuer_node_id()))?;
    let issuer_signer = verify_identity(&issuer, SIG_LABEL_RESCUE_GRANT, &sg.grant, &sg.signature)
        .map_err(|_| Refusal::Unauthorized)?;
    if now >= g.expires_at() {
        return Err(Refusal::Unauthorized);
    }
    let cov = bytes(g.covered_node_ids());
    if !cov.len().is_multiple_of(32) {
        return Err(Refusal::Malformed);
    }
    Ok(Grant {
        issuer_node_id: issuer,
        issuer_signer,
        grant_pub: id(&bytes(g.grant_pub()))?,
        expires_at: g.expires_at(),
        covered_node_ids: cov.chunks(32).map(|c| c.try_into().unwrap()).collect(),
    })
}

/// Preuve de session de secours : signature de `grant_priv` liée aux deux
/// `PeerId` de la connexion.
pub fn rescue_session_proof(
    grant_priv: &[u8; 32],
    requester_peer: &[u8],
    partner_peer: &[u8],
) -> Vec<u8> {
    sign(
        grant_priv,
        SIG_LABEL_RESCUE_SESSION,
        &canonical_encode(&[requester_peer, partner_peer]),
    )
}

fn delegation_payload(delegate: &[u8], expires_at: u64) -> Vec<u8> {
    let mut p = delegate.to_vec();
    p.extend_from_slice(&expires_at.to_be_bytes());
    p
}

/// Le Connecteur délègue son autorisation au nouveau Nœud `delegate_node_id`.
pub fn delegate(
    grant_priv: &[u8; 32],
    grant: SignedGrant,
    delegate_node_id: &Id,
    expires_at: u64,
) -> Delegation {
    let signature = sign(
        grant_priv,
        SIG_LABEL_RESCUE_DELEGATION,
        &delegation_payload(delegate_node_id, expires_at),
    );
    Delegation {
        grant,
        delegate_node_id: delegate_node_id.to_vec(),
        expires_at,
        signature,
    }
}

/// Vérifie une délégation (sans contrôle du demandeur) ; rend l'autorisation.
pub fn open_delegation(d: &Delegation, now: u64) -> Result<Grant, Refusal> {
    let g = open_grant(&d.grant, now)?;
    if d.expires_at > g.expires_at || now >= d.expires_at {
        return Err(Refusal::Unauthorized);
    }
    verify_signature(
        &g.grant_pub,
        SIG_LABEL_RESCUE_DELEGATION,
        &delegation_payload(&d.delegate_node_id, d.expires_at),
        &d.signature,
    )
    .map_err(|_| Refusal::Unauthorized)?;
    Ok(g)
}

/// Contrôle d'un identifiant de secours présenté à un partenaire, **avant
/// tout accès disque** : rend l'autorisation (la couverture du propriétaire
/// du fragment se contrôle ensuite avec [`covers`]).
///
/// `requester_node_id` : `pub_node` du demandeur s'il est un Nœud.
pub fn authorize_rescue(
    credential: Option<&Credential>,
    requester_peer: &[u8],
    requester_node_id: Option<&Id>,
    partner_peer: &[u8],
    now: u64,
) -> Result<Grant, Refusal> {
    match credential {
        Some(Credential::Rescue { grant, proof }) => {
            let g = open_grant(grant, now)?;
            verify_signature(
                &g.grant_pub,
                SIG_LABEL_RESCUE_SESSION,
                &canonical_encode(&[requester_peer, partner_peer]),
                proof,
            )
            .map_err(|_| Refusal::Unauthorized)?;
            Ok(g)
        }
        Some(Credential::Delegated(d)) => {
            let g = open_delegation(d, now)?;
            if requester_node_id.map(|n| &n[..]) != Some(&d.delegate_node_id[..]) {
                return Err(Refusal::Unauthorized);
            }
            Ok(g)
        }
        _ => Err(Refusal::Unauthorized),
    }
}

/// Règle de couverture. `successor(o)` : nouveau `node_id` du pointeur de
/// migration **valide lu dans la DHT** sur `o`, s'il y en a un.
pub fn covers(grant: &Grant, owner: &Id, successor: &dyn Fn(&Id) -> Option<Id>) -> bool {
    if grant.issuer_node_id == *owner {
        // Pointeur présent sur l'émetteur : clé possiblement fuitée, révoquée.
        return successor(owner).is_none();
    }
    grant.covered_node_ids.contains(owner) && successor(owner) == Some(grant.issuer_node_id)
}

// ------------------------------------------------------- reçus de fragment

/// Reçu de dépôt signé par le partenaire (`priv_node`).
pub fn sign_receipt(priv_node: &[u8; 32], hash: &Id, depositor: &Id) -> Vec<u8> {
    sign(
        priv_node,
        SIG_LABEL_FRAGMENT_RECEIPT,
        &[&hash[..], &depositor[..]].concat(),
    )
}

/// Vérifie un reçu : seul un reçu valide compte parmi les k+2 confirmations.
/// Rend la clé hybride du partenaire, à comparer à celle retenue.
pub fn verify_receipt(partner: &Id, hash: &Id, depositor: &Id, signature: &[u8]) -> Option<Id> {
    verify_identity(
        partner,
        SIG_LABEL_FRAGMENT_RECEIPT,
        &[&hash[..], &depositor[..]].concat(),
        signature,
    )
    .ok()
}

// ------------------------------------------------------------------ débit

/// Seau à jetons par clé (64/s, rafale 256) : `grant_pub`, `migration_id`, ou
/// demandeur ([`requester_key`]) quand la requête ne prouve aucune clé.
#[derive(Debug, Default)]
pub struct RescueLimiter {
    buckets: HashMap<Id, (u64, u64)>,
    pruned_at: u64,
}

/// Clé de débit d'un demandeur : le `PeerId` authentifié de sa connexion.
pub fn requester_key(from: &[u8]) -> Id {
    s3m_core::symmetric_suite::hash_sha256(from)
}

impl RescueLimiter {
    /// Seaux gardés en mémoire.
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }

    /// Oublie, au plus une fois par seconde, les seaux de nouveau pleins :
    /// ils équivalent à un seau absent.
    fn prune(&mut self, now_s: u64) {
        if now_s == self.pruned_at {
            return;
        }
        self.pruned_at = now_s;
        self.buckets.retain(|_, (tokens, last)| {
            let refill = now_s.saturating_sub(*last).saturating_mul(RESCUE_RATE_PER_SECOND);
            tokens.saturating_add(refill) < RESCUE_BURST
        });
    }

    /// Consomme un jeton pour `key` à l'instant `now_s` (secondes).
    pub fn allow(&mut self, key: &Id, now_s: u64) -> bool {
        self.prune(now_s);
        let (tokens, last) = self.buckets.entry(*key).or_insert((RESCUE_BURST, now_s));
        let refill = now_s
            .saturating_sub(*last)
            .saturating_mul(RESCUE_RATE_PER_SECOND);
        *tokens = tokens.saturating_add(refill).min(RESCUE_BURST);
        *last = now_s.max(*last);
        if *tokens == 0 {
            return false;
        }
        *tokens -= 1;
        true
    }
}

// --------------------------------------------- rattachement automatique

fn attach_payload(pub_user: &Id, node_id: &Id) -> Vec<u8> {
    [&pub_user[..], &node_id[..]].concat()
}

/// Clé ML-KEM du Nœud, signée par lui : réponse à `NodeKeys`.
pub fn signed_node_keys(priv_node: &[u8; 32]) -> Result<Response, s3m_core::CoreError> {
    let keys = s3m_core::hybrid::node_kem_public(priv_node)?;
    let signature = sign(priv_node, SIG_LABEL_NODE_KEYS, &keys);
    Ok(Response::NodeKeys { keys, signature })
}

/// La clé reçue est-elle bien celle du Nœud `node_id` ? Rend alors ses clés à
/// retenir : `ML-KEM ‖ identifiant de sa clé de signature`.
pub fn verify_node_keys(node_id: &Id, keys: &[u8], signature: &[u8]) -> Option<Vec<u8>> {
    if keys.len() != s3m_core::hybrid::KEM_PUBLIC_LEN {
        return None;
    }
    let signer = verify_identity(node_id, SIG_LABEL_NODE_KEYS, keys, signature).ok()?;
    Some([keys, &signer].concat())
}

/// Taille des clés retenues d'un Nœud ([`verify_node_keys`]).
pub const NODE_KEYS_LEN: usize = s3m_core::hybrid::KEM_PUBLIC_LEN + 32;

/// `(clé ML-KEM, identifiant de la clé de signature)` des clés retenues.
pub fn split_node_keys(keys: &[u8]) -> Option<(&[u8], Id)> {
    if keys.len() != NODE_KEYS_LEN {
        return None;
    }
    let (kem, signer) = keys.split_at(s3m_core::hybrid::KEM_PUBLIC_LEN);
    Some((kem, signer.try_into().ok()?))
}

/// Signature de `sig_priv_user` liant l'identité VDF à `pub_user` et au Nœud.
pub fn attach_signature(sig_priv_user: &[u8; 32], pub_user: &Id, node_id: &Id) -> Vec<u8> {
    sign(
        sig_priv_user,
        SIG_LABEL_ATTACH,
        &attach_payload(pub_user, node_id),
    )
}

pub fn verify_attach_signature(
    sig_pub_user: &[u8],
    pub_user: &Id,
    node_id: &Id,
    signature: &[u8],
) -> bool {
    verify_signature(
        sig_pub_user,
        SIG_LABEL_ATTACH,
        &attach_payload(pub_user, node_id),
        signature,
    )
    .is_ok()
}

// ------------------------------------------------------ espace de secours

fn deposit_payload(emergency_pub: &[u8], requester_peer: &[u8], partner_peer: &[u8]) -> Vec<u8> {
    let mut p = emergency_pub.to_vec();
    p.extend_from_slice(&canonical_encode(&[requester_peer, partner_peer]));
    p
}

/// Signature de `sig_priv_user` liant la clé de secours aux deux `PeerId`
/// de la connexion (`EmergencyCredential`).
pub fn emergency_deposit_signature(
    sig_priv_user: &[u8; 32],
    emergency_pub: &Id,
    requester_peer: &[u8],
    partner_peer: &[u8],
) -> Vec<u8> {
    sign(
        sig_priv_user,
        SIG_LABEL_EMERGENCY_DEPOSIT,
        &deposit_payload(emergency_pub, requester_peer, partner_peer),
    )
}

pub fn verify_emergency_deposit(
    sig_pub_user: &[u8],
    emergency_pub: &[u8],
    requester_peer: &[u8],
    partner_peer: &[u8],
    signature: &[u8],
) -> bool {
    verify_signature(
        sig_pub_user,
        SIG_LABEL_EMERGENCY_DEPOSIT,
        &deposit_payload(emergency_pub, requester_peer, partner_peer),
        signature,
    )
    .is_ok()
}

fn release_payload(emergency_pub: &[u8], timestamp: u64, hashes: &[u8]) -> Vec<u8> {
    let mut p = emergency_pub.to_vec();
    p.extend_from_slice(&timestamp.to_be_bytes());
    p.extend_from_slice(hashes);
    p
}

/// Corps d'un `EmergencyRelease` signé par `sig_priv_emergency`.
pub fn emergency_release(sig_priv_emergency: &[u8; 32], timestamp: u64, hashes: &[Id]) -> Body {
    let emergency_pub = signer_id(sig_priv_emergency);
    let hashes: Vec<u8> = hashes.concat();
    let signature = sign(
        sig_priv_emergency,
        SIG_LABEL_EMERGENCY_RELEASE,
        &release_payload(&emergency_pub, timestamp, &hashes),
    );
    Body::EmergencyRelease {
        emergency_pub: emergency_pub.to_vec(),
        timestamp,
        hashes,
        signature,
    }
}

pub fn verify_emergency_release(
    emergency_pub: &[u8],
    timestamp: u64,
    hashes: &[u8],
    signature: &[u8],
) -> bool {
    verify_signature(
        emergency_pub,
        SIG_LABEL_EMERGENCY_RELEASE,
        &release_payload(emergency_pub, timestamp, hashes),
        signature,
    )
    .is_ok()
}

fn envelope_fb<'a>(b: &mut FlatBufferBuilder<'a>, e: &RotationEnvelope) -> flatbuffers::WIPOffset<fb::RotationEnvelope<'a>> {
    let p = b.create_vector(&e.device_peer_id);
    let k = b.create_vector(&e.ephemeral_pub);
    let c = b.create_vector(&e.ciphertext);
    fb::RotationEnvelope::create(b, &fb::RotationEnvelopeArgs { device_peer_id: Some(p), ephemeral_pub: Some(k), ciphertext: Some(c) })
}

fn envelope_of(e: fb::RotationEnvelope<'_>) -> RotationEnvelope {
    RotationEnvelope {
        device_peer_id: bytes(e.device_peer_id()),
        ephemeral_pub: bytes(e.ephemeral_pub()),
        ciphertext: bytes(e.ciphertext()),
    }
}
