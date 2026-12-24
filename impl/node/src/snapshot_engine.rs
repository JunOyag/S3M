//! Sauvegarde du snapshot du NodeManifest — id
//! `deploiement.disaster-recovery` (partie node). Réf. spec :
//! docs/07-deploiement/disaster-recovery.md § Snapshot.
//!
//! À chaque cycle, si le contenu (Utilisateurs rattachés, comptes
//! partenaires, liste noire) a changé depuis le dernier snapshot et n'a plus
//! bougé depuis `IDLE_S` (au plus tard `MAX_DELAY_S` après la première
//! modification non sauvegardée) : chiffrement sur k blocs, dispersion comme
//! un stripe complet, nouveau `NodeSnapshotPointer` (publié par l'entrée
//! DHT Node), purge de l'ancien stripe après le délai de grâce.


use s3m_core::symmetric_suite::hash_sha256;
use s3m_protocol::dispersal::Id;
use s3m_protocol::snapshot::*;

use crate::schedule::{Job, Wait, Why};
use crate::dispersal_engine::{
    disperse, retire, DispersalState, EngineConfig, Fabric, PartnerTable,
};
use crate::exchange::NodeService;

/// Inactivité (contenu inchangé) avant d'émettre un nouveau snapshot.
pub const IDLE_S: u64 = 60;
/// Délai maximal entre la première modification non sauvegardée et le
/// snapshot, si le contenu ne cesse de changer.
pub const MAX_DELAY_S: u64 = 600;

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("CSPRNG du système");
    b
}

/// Contenu courant du snapshot.
pub fn current_desc(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &DispersalState,
    now: u64,
) -> SnapshotDesc {
    let s = service.lock().unwrap();
    let mut users: Vec<SnapUser> = s
        .users
        .iter()
        .map(|(id, u)| SnapUser {
            user_id: *id,
            salt: u.salt.clone(),
            quota_bytes: u.quota_bytes,
            attached_at: 0,
            root: if u.root == [0; 32] { Vec::new() } else { u.root.to_vec() },
            root_seal: s.root_seals.get(id).cloned().unwrap_or_default(),
            twofa_secret: s.twofa.get(id).and_then(|t| hex::decode(&t.secret).ok()).unwrap_or_default(),
            twofa_recovery: s
                .twofa
                .get(id)
                .map(|t| t.recovery.iter().flat_map(|r| hex::decode(r).unwrap_or_default()).collect())
                .unwrap_or_default(),
            security_keys: s.twofa.get(id).map(|t| t.keys.clone()).unwrap_or_default(),
            twofa_last_step: s.twofa.get(id).map_or(0, |t| t.last_step),
            previous_salt: s.salts.previous.get(&hex::encode(id)).and_then(|p| hex::decode(&p.salt).ok()).unwrap_or_default(),
            salt_rotated_at: s.salts.previous.get(&hex::encode(id)).map_or(0, |p| p.at),
            pending: s
                .pending_ops
                .get(id)
                .map(|v| v.iter().map(crate::user2fa::to_snap).collect())
                .unwrap_or_default(),
        })
        .collect();
    users.sort_by_key(|u| u.user_id);
    let mut partners: Vec<SnapPartner> = s
        .partners
        .iter()
        .map(|(id, p)| SnapPartner {
            node_id: *id,
            hosted_for_partner: p.ledger.hosted_for_partner,
            hosted_by_partner: p.ledger.hosted_by_partner,
            allowance: p.quota,
        })
        .collect();
    partners.sort_by_key(|p| p.node_id);
    let blacklist = state
        .upkeep
        .blacklist
        .iter()
        .filter_map(|(n, (at, why))| {
            let id: Id = hex::decode(n).ok()?.try_into().ok()?;
            Some((id, *at, why.clone()))
        })
        .collect();
    SnapshotDesc {
        node_id: s.node_id(),
        users,
        partners,
        blacklist,
        timestamp: now,
    }
}

/// Empreinte du contenu, horodatage exclu. Les soldes de troc varient à
/// chaque dépôt : seuls les solde accordés, la composition et la liste
/// noire déclenchent un nouveau snapshot.
fn digest(d: &SnapshotDesc) -> String {
    let mut d = d.clone();
    d.timestamp = 0;
    for p in &mut d.partners {
        p.hosted_for_partner = 0;
        p.hosted_by_partner = 0;
    }
    hex::encode(hash_sha256(&encode_manifest(&d)))
}

/// Disperse un nouveau snapshot si nécessaire ; rend vrai si le pointeur a
/// changé.
pub async fn run_snapshot(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &mut DispersalState,
    fabric: &dyn Fabric,
    cfg: &EngineConfig,
    now: u64,
) -> bool {
    crate::schedule::wait(Job::NodeSnapshot, Wait::Nothing);
    let desc = current_desc(service, state, now);
    if desc.users.is_empty() && desc.partners.is_empty() {
        return false; // jamais un snapshot vide (installation neuve ou restauration ratée)
    }
    let dg = digest(&desc);
    let snap = &mut state.snapshot;
    if snap.pointer.is_some() {
        if snap.digest == dg {
            snap.pending_digest.clear();
            return false;
        }
        if snap.pending_digest.is_empty() {
            snap.first_unsaved = now;
        }
        if snap.pending_digest != dg {
            snap.pending_digest = dg.clone();
            snap.pending_since = now;
        }
        if now < snap.pending_since + IDLE_S && now < snap.first_unsaved + MAX_DELAY_S {
            crate::schedule::wait(Job::NodeSnapshot, Wait::Grouping);
            return false;
        }
    }
    let span = crate::schedule::enter(Job::NodeSnapshot, now, Why::Work);
    let priv_node = service.lock().unwrap().priv_node();
    let salt = random::<16>();
    let frames = match seal_snapshot(
        &priv_node,
        &salt,
        cfg.k,
        &encode_manifest(&desc),
        &mut random::<12>,
    ) {
        Ok(f) => f,
        Err(e) => {
            span.error(&e.to_string());
            state.snapshot.last_error = Some(e.to_string());
            return false;
        }
    };
    let root_hash = hash_sha256(&frames[0]);
    let padding = vec![false; cfg.k];
    let mut retired = Vec::new();
    let rec = match disperse(
        service,
        fabric,
        cfg,
        &frames,
        &padding,
        Some(salt),
        &mut retired,
        now,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            state.snapshot.retired.extend(retired);
            span.result::<()>(0, &Err(e.clone()));
            state.snapshot.last_error = Some(e);
            return false;
        }
    };
    let reach = fabric.partners();
    let mut table = PartnerTable::default();
    let stripe = table.desc(&rec, cfg.k, &reach);
    let pointer = SnapshotPointer {
        root_hash,
        partners: table.list,
        salt,
        stripe,
    };
    let snap = &mut state.snapshot;
    if let Some(old) = snap.stripe.replace(rec) {
        retire(&old, &mut snap.retired, now);
    }
    snap.pointer = Some(hex::encode(encode_pointer(&pointer)));
    snap.digest = dg;
    snap.last_at = now;
    snap.last_error = None;
    span.ok(1);
    snap.pending_digest.clear();
    // Nouveau sel désormais restaurable : purge et déplacements permis
    // (`securite.rotation-attachement#deroule`, étape 6).
    for su in &desc.users {
        if let Some(u) = state.users.get_mut(&hex::encode(su.user_id)) {
            if !u.rekey_salt.is_empty() && u.rekey_salt == hex::encode(&su.salt) {
                u.rekey_salt.clear();
            }
        }
    }
    true
}
