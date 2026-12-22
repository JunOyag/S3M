//! Migration vers un nouveau Nœud — id `protocols.migration-noeud`, partie
//! `node` (Phase 4). Réf. spec : docs/04-protocols/migration-noeud.md.
//!
//! Le nouveau Nœud reçoit du Connecteur `dispersal_root_hash`, les
//! partenaires de la racine, son sel et `K_dispersal_content` ; il
//! déchiffre l'arbre d'index nœud par nœud, reconstruit chaque stripe à
//! partir de k fragments de parité, puis recalcule et disperse une nouvelle
//! parité vers **ses** partenaires (`protocols.dispersion-transactionnelle`)
//! et publie une nouvelle entrée `DispersalManifest` sous sa propre
//! `sig_pub_dispersal` (dérivée du **nouveau** `K_attach`). L'ancienne
//! entrée devient orpheline et expire (6 mois).

use s3m_core::erasure::{encode_parity, reconstruct_data};
use s3m_core::k_attach::{derive_k_attach_as_node, derive_sig_priv_dispersal};
use s3m_core::CoreError;

/// `(k blocs de données, nouvelle parité)`.
pub type RebuiltStripe = (Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Reconstruit les k blocs de données d'une stripe depuis les fragments de
/// parité récupérés chez les anciens partenaires (`parity[i]` = fragment
/// d'indice k+i, `None` si indisponible), puis calcule la nouvelle parité à
/// disperser.
pub fn rebuild_stripe(
    parity: Vec<Option<Vec<u8>>>,
    k: usize,
    coef: usize,
) -> Result<RebuiltStripe, CoreError> {
    let mut shards: Vec<Option<Vec<u8>>> = vec![None; k];
    shards.extend(parity);
    let data = reconstruct_data(shards, k, coef)?;
    let refs: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();
    let new_parity = encode_parity(&refs, coef)?;
    Ok((data, new_parity))
}

/// Graine de la nouvelle `sig_priv_dispersal` : dérivée du **nouveau**
/// `K_attach` (nouvel attachement, nouveau sel) — sans lien avec l'ancienne.
pub fn new_sig_priv_dispersal(
    priv_node: &[u8; 32],
    pub_user: &[u8; 32],
    new_salt: &[u8],
) -> Result<[u8; 32], CoreError> {
    derive_sig_priv_dispersal(&derive_k_attach_as_node(priv_node, pub_user, new_salt)?)
}

// ------------------------------------------------- migration en service
//
// Arbitrage du 2026-12-09 : transfert direct sous autorisation de
// l'Utilisateur, reconstruction depuis la parité pour le reste, gel puis
// libération chez l'ancien Nœud (`protocols.migration-noeud`,
// `protocols.echange-blocs#migration`).

use std::collections::BTreeMap;

use libp2p::multiaddr::Protocol;
use libp2p::{identity, Multiaddr, PeerId};
use s3m_core::symmetric_suite::hash_sha256;
use s3m_protocol::exchange::{Body, Credential, Id, Refusal, Request, Response};
use s3m_protocol::migration::{self as pm, Failure, Progress, State};

use crate::chunk_store::Space;
use crate::exchange::NodeService;

/// Ancien Nœud : Utilisateur parti, avis gardé [`pm::NOTICE_KEEP_S`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Departed {
    /// Sel de l'ancien attachement (preuve du Connecteur encore vérifiée).
    pub salt: String,
    /// `SignedMigrationNotice` (hex).
    pub notice: String,
    pub at: u64,
}

/// Nouveau Nœud : migration entrante d'un Utilisateur.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Incoming {
    pub migration_id: String,
    pub old_node_id: String,
    /// `SignedMigrationGrant` en cours (hex).
    pub grant: String,
    pub signature: String,
    pub expires_at: u64,
    pub old_addrs: Vec<String>,
    pub started_at: u64,
    pub total: u64,
    pub from_old_node: u64,
    pub rebuilt: u64,
    pub missing: u64,
    /// Passes terminées.
    pub passes: u64,
    pub old_unreachable: bool,
    pub rebuilding: bool,
    /// Pointeur de racine du catalogue de l'ancien attachement et
    /// `K_dispersal_content` (hex ; vides : pas transmis).
    pub handoff_pointer: String,
    pub handoff_key: String,
    /// Une reconstruction a été menée depuis la transmission.
    pub rebuild_done: bool,
    pub last_error: Option<String>,
    /// Dernière reconstruction impossible (catalogue ou partenaires
    /// injoignables, délégation absente).
    #[serde(default)]
    pub rebuild_failed: bool,
    /// Instant du premier échec consécutif ; 0 : aucun
    /// (`protocols.migration-noeud#rien-de-recuperable`).
    #[serde(default)]
    pub failing_since: u64,
}

impl Incoming {
    /// Raison d'échec de la dernière passe : rien obtenu alors que l'ancien
    /// Nœud ne répond pas et que la reconstruction est impossible, ou des
    /// blocs précis introuvables partout. Une passe incomplète mais qui a
    /// obtenu des blocs laisse la bascule vérifier ce qui manque.
    pub fn failure(&self) -> Failure {
        if self.passes > 0
            && self.old_unreachable
            && self.rebuild_failed
            && self.from_old_node + self.rebuilt == 0
        {
            Failure::NothingRecoverable
        } else if self.missing > 0 && self.rebuild_done {
            Failure::BlocksMissing
        } else {
            Failure::None
        }
    }

    /// Après une passe : instant du premier échec continu gardé, remis à
    /// zéro dès que la migration repart.
    pub fn note_failure(&mut self, now: u64) {
        self.failing_since = match self.failure() {
            Failure::None => 0,
            _ if self.failing_since == 0 => now,
            _ => self.failing_since,
        };
    }

    /// `MigrationProgress` à l'instant `now`.
    pub fn progress(&self, now: u64) -> Progress {
        let needs_handoff = (self.old_unreachable || self.missing > 0) && self.handoff_pointer.is_empty();
        let failure = self.failure();
        let state = if now >= self.expires_at {
            State::WaitingGrant
        } else if self.rebuilding {
            State::Rebuilding
        } else if failure != Failure::None {
            State::Failed
        } else if self.passes > 0 && self.missing == 0 && (!self.old_unreachable || self.rebuild_done) {
            State::Complete
        } else {
            State::Transferring
        };
        Progress {
            state,
            total: self.total,
            from_old_node: self.from_old_node,
            rebuilt: self.rebuilt,
            missing: self.missing,
            needs_handoff,
            failure,
            failing_since: if failure == Failure::None { 0 } else { self.failing_since },
        }
    }
}

/// État de migration d'un Nœud, persisté avec son état (`state.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MigrationBook {
    /// Ancien Nœud : écritures gelées, Utilisateur (hex) → avis (hex).
    pub frozen: BTreeMap<String, String>,
    /// Ancien Nœud : Utilisateurs partis (hex).
    pub departed: BTreeMap<String, Departed>,
    /// Ancien Nœud : `migration_id` révoqués (hex) → instant.
    pub revoked: BTreeMap<String, u64>,
    /// Nouveau Nœud : migrations entrantes par Utilisateur (hex).
    pub incoming: BTreeMap<String, Incoming>,
    /// Comptes à effacer par le démon (blocs, fragments) : migration conclue
    /// (ancien Nœud) ou annulée (nouveau Nœud).
    pub forget: Vec<String>,
    /// Nouveau Nœud : Utilisateurs dont la migration a été annulée ; leur
    /// identité VDF peut servir à un nouveau rattachement automatique.
    pub cancelled: std::collections::BTreeSet<String>,
}

impl MigrationBook {
    /// Avis de gel ou de départ de `u`, s'il y en a un.
    pub fn frozen_notice(&self, u: &Id) -> Option<Vec<u8>> {
        self.frozen.get(&hex::encode(u)).and_then(|n| hex::decode(n).ok())
    }

    /// Utilisateur revenu (rattachement réussi) après l'annulation de sa
    /// migration, avant que le démon n'ait effacé son compte : le compte et
    /// les blocs reçus sont gardés pour ce nouvel essai, jamais effacés sous
    /// lui (`protocols.migration-noeud#annulation`).
    pub fn keep_on_return(&mut self, u: &Id) {
        let key = hex::encode(u);
        if self.cancelled.contains(&key) {
            self.forget.retain(|k| *k != key);
        }
    }

    /// Oublie les avis et révocations échus.
    pub fn prune(&mut self, now: u64) {
        self.departed.retain(|_, d| now < d.at.saturating_add(pm::NOTICE_KEEP_S));
        // Une autorisation vit 24 h au plus : la révocation ne sert plus ensuite.
        self.revoked.retain(|_, t| now < t.saturating_add(pm::GRANT_MAX_S));
    }
}

fn unhex32(s: &str) -> Option<Id> {
    hex::decode(s).ok()?.try_into().ok()
}

/// Adresse de l'ancien Nœud, `/p2p/<PeerId>` ajouté s'il manque.
fn dial_addr(addr: &str, node_id: &Id) -> Option<Multiaddr> {
    let mut a: Multiaddr = addr.parse().ok()?;
    if !a.iter().any(|p| matches!(p, Protocol::P2p(_))) {
        let pk = identity::ed25519::PublicKey::try_from_bytes(node_id).ok()?;
        a.push(Protocol::P2p(PeerId::from(identity::PublicKey::from(pk))));
    }
    Some(a)
}

/// Délégation de secours reçue pour lire les fragments de `old_node`.
fn delegation_for(s: &NodeService, old_node: &Id, now: u64) -> Option<s3m_protocol::exchange::Delegation> {
    s.delegations
        .iter()
        .rev()
        .find(|d| {
            d.delegate_node_id == s.node_id()
                && s3m_protocol::exchange::open_delegation(d, now)
                    .is_ok_and(|g| g.issuer_node_id == *old_node || g.covered_node_ids.contains(old_node))
        })
        .cloned()
}

/// Liste des blocs de l'Utilisateur chez l'ancien Nœud ; `Err` : injoignable
/// ou refus.
async fn list_old(
    server: &crate::exchange::BlockServer,
    addr: &Multiaddr,
    cred: &Credential,
) -> Result<Vec<Id>, String> {
    let mut out = Vec::new();
    let mut after = Vec::new();
    loop {
        let req = Request {
            credential: Some(cred.clone()),
            body: Body::ListBlocks {
                after: after.clone(),
                limit: s3m_protocol::exchange::MAX_RELEASE_BLOCKS as u32,
            },
        };
        match server.request(addr.clone(), req).await.map_err(|e| e.to_string())? {
            Response::BlockList { hashes, more } => {
                let page: Vec<Id> = hashes.chunks(32).filter_map(|c| c.try_into().ok()).collect();
                let last = page.last().copied();
                out.extend(page);
                match (more, last) {
                    (true, Some(l)) => after = l.to_vec(),
                    _ => return Ok(out),
                }
            }
            Response::Failure(r) => return Err(r.to_string()),
            other => return Err(format!("réponse inattendue : {other:?}")),
        }
    }
}

/// Un bloc lu chez l'ancien Nœud ; `None` : non servi.
async fn get_old(
    server: &crate::exchange::BlockServer,
    addr: &Multiaddr,
    cred: &Credential,
    h: &Id,
) -> Option<Vec<u8>> {
    // Débit borné par l'ancien Nœud (64/s, rafale 256) : courte attente.
    for _ in 0..5 {
        let req = Request {
            credential: Some(cred.clone()),
            body: Body::GetBlock { hash: h.to_vec() },
        };
        match server.request(addr.clone(), req).await {
            Ok(Response::BlockData(d)) if hash_sha256(&d) == *h => return Some(d),
            Ok(Response::Failure(Refusal::RateLimited)) => {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            _ => return None,
        }
    }
    None
}

/// Une passe de migration pour chaque Utilisateur entrant dont
/// l'autorisation court : transfert direct, puis reconstruction depuis la
/// parité si l'ancien Nœud ne fournit pas tout et que le Connecteur l'a
/// permise (`HandoffDispersal`). Rend des lignes pour le journal.
pub async fn tick(
    service: &crate::service_lock::ServiceLock<NodeService>,
    net: &crate::recovery::Net<'_>,
    now: u64,
) -> (Vec<String>, crate::schedule::Tally) {
    let mut tally = crate::schedule::Tally::default();
    let todo: Vec<(Id, Incoming)> = {
        let s = service.lock().unwrap();
        s.migrations
            .incoming
            .iter()
            .filter(|(_, m)| now < m.expires_at)
            .filter_map(|(u, m)| Some((unhex32(u)?, m.clone())))
            .collect()
    };
    let mut notes = Vec::new();
    for (u, m) in todo {
        let r = pass(service, net, &u, m, now).await;
        let mut s = service.lock().unwrap();
        // Annulée ou remplacée pendant la passe : résultat abandonné.
        let key = hex::encode(u);
        let Some(cur) = s.migrations.incoming.get_mut(&key) else { continue };
        if cur.migration_id != r.migration_id {
            continue;
        }
        let before = cur.progress(now).state;
        let counts = (cur.total, cur.from_old_node, cur.rebuilt);
        // Champs propres à la passe ; autorisation et transmission gardées.
        cur.total = r.total;
        cur.from_old_node = r.from_old_node;
        cur.rebuilt = r.rebuilt;
        cur.missing = r.missing;
        cur.passes = r.passes;
        cur.old_unreachable = r.old_unreachable;
        cur.rebuilding = false;
        cur.rebuild_done |= r.rebuild_done;
        cur.rebuild_failed = r.rebuild_failed;
        cur.last_error = r.last_error.clone();
        cur.note_failure(now);
        let after = cur.progress(now).state;
        if let Some(e) = &cur.last_error {
            tally.fail(e.clone());
        } else if before != after || counts != (cur.total, cur.from_old_node, cur.rebuilt) {
            tally.ok += 1;
        }
        if before != after {
            notes.push(format!(
                "migration of user {}...: {after:?} ({} block(s), {} from the old node, {} rebuilt, {} missing)",
                &key[..16],
                r.total,
                r.from_old_node,
                r.rebuilt,
                r.missing
            ));
        }
    }
    (notes, tally)
}

async fn pass(
    service: &crate::service_lock::ServiceLock<NodeService>,
    net: &crate::recovery::Net<'_>,
    u: &Id,
    mut m: Incoming,
    now: u64,
) -> Incoming {
    let Some(old) = unhex32(&m.old_node_id) else {
        m.last_error = Some("ancien Nœud illisible".into());
        return m;
    };
    let cred = Credential::Migration(pm::SignedGrant {
        grant: hex::decode(&m.grant).unwrap_or_default(),
        signature: hex::decode(&m.signature).unwrap_or_default(),
    });
    let have = |h: &Id| {
        service
            .lock()
            .unwrap()
            .store
            .get(Space::UserBlock, h)
            .is_some_and(|(o, _)| o == *u)
    };
    // 1. Transfert direct.
    let mut listed: Option<Vec<Id>> = None;
    let mut last_err = None;
    for a in m.old_addrs.iter().filter_map(|a| dial_addr(a, &old)) {
        match list_old(net.server, &a, &cred).await {
            Ok(list) => {
                for h in &list {
                    if have(h) {
                        continue;
                    }
                    if let Some(d) = get_old(net.server, &a, &cred, h).await {
                        if service.lock().unwrap().put_user_block(u, &d).is_ok() {
                            m.from_old_node += 1;
                        }
                    }
                }
                listed = Some(list);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    m.old_unreachable = listed.is_none();
    m.last_error = last_err.filter(|_| listed.is_none());
    let mut wanted: Vec<Id> = listed.clone().unwrap_or_default();
    // 2. Reconstruction de ce qui manque, si le Connecteur l'a permise.
    let missing_now = wanted.iter().filter(|h| !have(h)).count();
    if (m.old_unreachable || missing_now > 0) && !m.handoff_pointer.is_empty() {
        let ptr = hex::decode(&m.handoff_pointer)
            .ok()
            .and_then(|b| s3m_protocol::dispersal::decode_root_pointer(&b).ok());
        let key: Option<[u8; 32]> = hex::decode(&m.handoff_key).ok().and_then(|k| k.try_into().ok());
        let deleg = delegation_for(&service.lock().unwrap(), &old, now);
        match (ptr, key, deleg) {
            (Some(ptr), Some(kdc), Some(deleg)) => {
                if let Some(cur) = service.lock().unwrap().migrations.incoming.get_mut(&hex::encode(u)) {
                    cur.rebuilding = true;
                }
                match crate::recovery::rebuild_from_catalogue(service, net, *u, &ptr, &kdc, deleg, now).await {
                    Ok((hashes, n)) => {
                        m.rebuilt += n as u64;
                        m.rebuild_done = true;
                        m.rebuild_failed = false;
                        for h in hashes {
                            if !wanted.contains(&h) {
                                wanted.push(h);
                            }
                        }
                    }
                    Err(e) => {
                        m.rebuild_done = true;
                        m.rebuild_failed = true;
                        m.last_error = Some(e);
                    }
                }
            }
            (_, _, None) => {
                m.rebuild_failed = true;
                m.last_error = Some("délégation de secours absente : reconstruction impossible".into());
            }
            _ => {
                m.rebuild_failed = true;
                m.last_error = Some("transmission du catalogue illisible".into());
            }
        }
    } else if !m.old_unreachable {
        m.rebuild_failed = false;
    }
    m.total = wanted.len() as u64;
    m.missing = wanted.iter().filter(|h| !have(h)).count() as u64;
    m.passes += 1;
    m
}
