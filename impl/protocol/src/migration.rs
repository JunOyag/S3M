//! Migration vers un nouveau Nœud — id `protocols.migration-noeud`, partie
//! commune, sans I/O. Réf. spec : docs/04-protocols/migration-noeud.md,
//! docs/04-protocols/echange-blocs.md#migration, schéma
//! `network.MigrationGrant`.
//!
//! - `MigrationGrant` : autorisation, signée par l'Utilisateur, de lire ses
//!   blocs chez l'ancien Nœud au profit du seul nouveau Nœud (24 h au plus,
//!   renouvelée toutes les 12 h sous le même `migration_id`).
//! - `MigrationNotice` : avis de migration signé par l'Utilisateur, remis à
//!   l'ancien Nœud au gel des écritures et présenté à ses autres appareils.

use flatbuffers::FlatBufferBuilder;

use crate::dht::{sign, verify_identity};
use crate::exchange::{Id, Refusal};
use crate::fb::exchange as fb;

pub const SIG_LABEL_MIGRATION_GRANT: &str = "s3m/sig/migration-grant/v1";
pub const SIG_LABEL_MIGRATION_NOTICE: &str = "s3m/sig/migration-notice/v1";
/// Validité maximale d'une autorisation de migration.
pub const GRANT_MAX_S: u64 = 86_400;
/// Renouvellement par le Connecteur tant que la migration dure.
pub const GRANT_RENEW_S: u64 = 43_200;
/// Conservation de l'avis par l'ancien Nœud après `ConcludeMigration`.
pub const NOTICE_KEEP_S: u64 = 15_552_000;
/// Débit servi au nouveau Nœud, par `migration_id` (comme le secours).
pub const RATE_PER_SECOND: u64 = crate::exchange::RESCUE_RATE_PER_SECOND;
pub const BURST: u64 = crate::exchange::RESCUE_BURST;

/// Contenu d'une autorisation de migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub user_id: Id,
    pub old_node_id: Id,
    pub new_node_id: Id,
    pub migration_id: [u8; 16],
    pub issued_at: u64,
    pub expires_at: u64,
}

/// `SignedMigrationGrant` sérialisé tel quel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedGrant {
    pub grant: Vec<u8>,
    pub signature: Vec<u8>,
}

fn id32(v: Option<flatbuffers::Vector<'_, u8>>) -> Result<Id, Refusal> {
    v.map(|x| x.bytes()).unwrap_or_default().try_into().map_err(|_| Refusal::Malformed)
}

fn id16(v: Option<flatbuffers::Vector<'_, u8>>) -> Result<[u8; 16], Refusal> {
    v.map(|x| x.bytes()).unwrap_or_default().try_into().map_err(|_| Refusal::Malformed)
}

/// L'Utilisateur (`priv_user`) signe une autorisation valable `ttl_s`
/// (borné à [`GRANT_MAX_S`]).
pub fn issue_grant(
    priv_user: &[u8; 32],
    old_node_id: &Id,
    new_node_id: &Id,
    migration_id: &[u8; 16],
    now: u64,
    ttl_s: u64,
) -> SignedGrant {
    let user = ed25519_dalek::SigningKey::from_bytes(priv_user).verifying_key().to_bytes();
    let mut b = FlatBufferBuilder::new();
    let u = b.create_vector(&user);
    let o = b.create_vector(old_node_id);
    let n = b.create_vector(new_node_id);
    let m = b.create_vector(migration_id);
    let g = fb::MigrationGrant::create(
        &mut b,
        &fb::MigrationGrantArgs {
            user_id: Some(u),
            old_node_id: Some(o),
            new_node_id: Some(n),
            migration_id: Some(m),
            issued_at: now,
            expires_at: now + ttl_s.min(GRANT_MAX_S),
        },
    );
    b.finish_minimal(g);
    let grant = b.finished_data().to_vec();
    let signature = sign(priv_user, SIG_LABEL_MIGRATION_GRANT, &grant);
    SignedGrant { grant, signature }
}

/// Lit une autorisation sans la vérifier (le nouveau Nœud y trouve l'ancien
/// Nœud et l'Utilisateur).
pub fn read_grant(sg: &SignedGrant) -> Result<Grant, Refusal> {
    let g = flatbuffers::root::<fb::MigrationGrant>(&sg.grant).map_err(|_| Refusal::Malformed)?;
    Ok(Grant {
        user_id: id32(g.user_id())?,
        old_node_id: id32(g.old_node_id())?,
        new_node_id: id32(g.new_node_id())?,
        migration_id: id16(g.migration_id())?,
        issued_at: g.issued_at(),
        expires_at: g.expires_at(),
    })
}

/// Vérifications de l'ancien Nœud (`protocols.echange-blocs#migration`) :
/// signature par `user_id` avec la clé hybride de son attachement
/// (`signer_of`), ancien Nœud = `me`, demandeur = `new_node_id`,
/// durée au plus 24 h, non expirée.
pub fn verify_grant(sg: &SignedGrant, signer_of: impl Fn(&Id) -> Option<Id>, me: &Id, requester: &Id, now: u64) -> Result<Grant, Refusal> {
    let g = read_grant(sg)?;
    let signed_by = verify_identity(&g.user_id, SIG_LABEL_MIGRATION_GRANT, &sg.grant, &sg.signature)
        .map_err(|_| Refusal::Unauthorized)?;
    if signer_of(&g.user_id) != Some(signed_by)
        || g.old_node_id != *me
        || g.new_node_id != *requester
        || g.expires_at > g.issued_at.saturating_add(GRANT_MAX_S)
        || now >= g.expires_at
    {
        return Err(Refusal::Unauthorized);
    }
    Ok(g)
}

/// Vérifications du nouveau Nœud à `StartMigration` : signature par
/// `user`, nouveau Nœud = `me`, ancien Nœud ≠ `me`, durée au plus 24 h,
/// non expirée.
pub fn verify_grant_as_new_node(sg: &SignedGrant, user: &Id, signer: Option<Id>, me: &Id, now: u64) -> Result<Grant, Refusal> {
    let g = read_grant(sg)?;
    let signed_by = verify_identity(&g.user_id, SIG_LABEL_MIGRATION_GRANT, &sg.grant, &sg.signature)
        .map_err(|_| Refusal::Unauthorized)?;
    if signer != Some(signed_by)
        || g.user_id != *user
        || g.new_node_id != *me
        || g.old_node_id == *me
        || g.expires_at > g.issued_at.saturating_add(GRANT_MAX_S)
        || now >= g.expires_at
    {
        return Err(Refusal::Unauthorized);
    }
    Ok(g)
}

/// Contenu d'un avis de migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub user_id: Id,
    pub old_node_id: Id,
    pub new_node_id: Id,
    pub new_node_addrs: Vec<String>,
    pub new_salt: [u8; 16],
    pub migration_id: [u8; 16],
    pub frozen_at: u64,
}

/// L'Utilisateur signe l'avis ; rend `SignedMigrationNotice` sérialisé.
pub fn sign_notice(priv_user: &[u8; 32], n: &Notice) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let u = b.create_vector(&n.user_id);
    let o = b.create_vector(&n.old_node_id);
    let nn = b.create_vector(&n.new_node_id);
    let addrs: Vec<_> = n.new_node_addrs.iter().map(|a| b.create_string(a)).collect();
    let addrs = b.create_vector(&addrs);
    let s = b.create_vector(&n.new_salt);
    let m = b.create_vector(&n.migration_id);
    let t = fb::MigrationNotice::create(
        &mut b,
        &fb::MigrationNoticeArgs {
            user_id: Some(u),
            old_node_id: Some(o),
            new_node_id: Some(nn),
            new_node_addrs: Some(addrs),
            new_salt: Some(s),
            migration_id: Some(m),
            frozen_at: n.frozen_at,
        },
    );
    b.finish_minimal(t);
    let notice = b.finished_data().to_vec();
    let signature = sign(priv_user, SIG_LABEL_MIGRATION_NOTICE, &notice);
    let mut b = FlatBufferBuilder::new();
    let nv = b.create_vector(&notice);
    let sv = b.create_vector(&signature);
    let t = fb::SignedMigrationNotice::create(
        &mut b,
        &fb::SignedMigrationNoticeArgs { notice: Some(nv), signature: Some(sv) },
    );
    b.finish_minimal(t);
    b.finished_data().to_vec()
}

/// Vérifie un avis signé par `user_id` attendu, avec sa clé hybride `signer` si
/// elle est connue ; rend son contenu.
pub fn open_notice(signed: &[u8], user_id: &Id, signer: Option<&Id>) -> Result<Notice, Refusal> {
    let s = flatbuffers::root::<fb::SignedMigrationNotice>(signed).map_err(|_| Refusal::Malformed)?;
    let notice = s.notice().map(|v| v.bytes()).ok_or(Refusal::Malformed)?;
    let signature = s.signature().map(|v| v.bytes()).ok_or(Refusal::Malformed)?;
    let signed_by = verify_identity(user_id, SIG_LABEL_MIGRATION_NOTICE, notice, signature)
        .map_err(|_| Refusal::Unauthorized)?;
    if signer.is_some_and(|s| *s != signed_by) {
        return Err(Refusal::Unauthorized);
    }
    let n = flatbuffers::root::<fb::MigrationNotice>(notice).map_err(|_| Refusal::Malformed)?;
    let out = Notice {
        user_id: id32(n.user_id())?,
        old_node_id: id32(n.old_node_id())?,
        new_node_id: id32(n.new_node_id())?,
        new_node_addrs: n
            .new_node_addrs()
            .map(|v| v.iter().map(str::to_string).collect())
            .unwrap_or_default(),
        new_salt: id16(n.new_salt())?,
        migration_id: id16(n.migration_id())?,
        frozen_at: n.frozen_at(),
    };
    if out.user_id != *user_id {
        return Err(Refusal::Unauthorized);
    }
    Ok(out)
}

/// État d'une migration vu par le nouveau Nœud (`MigrationProgress`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum State {
    #[default]
    Transferring,
    Rebuilding,
    WaitingGrant,
    Complete,
    Failed,
}

/// Raison d'un échec (`MigrationFailure`,
/// `protocols.migration-noeud#rien-de-recuperable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Failure {
    #[default]
    None,
    /// Ancien Nœud injoignable et reconstruction sans résultat.
    NothingRecoverable,
    /// Une partie des blocs introuvable partout.
    BlocksMissing,
}

/// Échec continu au-delà duquel le Connecteur propose « Attendre » ou
/// « Repartir avec un espace vide » (30 min).
pub const GIVE_UP_AFTER_S: u64 = 1_800;

/// `MigrationProgress`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Progress {
    pub state: State,
    pub total: u64,
    pub from_old_node: u64,
    pub rebuilt: u64,
    pub missing: u64,
    pub needs_handoff: bool,
    /// Raison quand `state` = `Failed`.
    pub failure: Failure,
    /// Instant Unix du premier échec consécutif ; 0 : aucun.
    pub failing_since: u64,
}
