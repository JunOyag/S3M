//! Dispersion automatique par le Nœud — id
//! `protocols.dispersion-transactionnelle` (orchestration), avec
//! `protocols.erasure-coding` et `protocols.index-adaptatif`. Réf. spec :
//! docs/04-protocols/dispersion-transactionnelle.md § Orchestration.
//!
//! Un cycle, pour chaque Utilisateur rattaché :
//! 1. regroupe les blocs reçus en stripes de k (padding après le délai
//!    d'inactivité ; un stripe partiel est recréé dès l'arrivée de vrais
//!    blocs) ;
//! 2. calcule la parité et la place chez coef×k partenaires distincts
//!    (distance XOR au `stripe_id`), reçu signé exigé, au moins k+2 ;
//! 3. une fois tous les stripes de données confirmés, réémet l'arbre
//!    d'index de bas en haut (chaque nœud chiffré = bloc 0 d'un stripe
//!    d'index), puis la racine ;
//! 4. publie l'entrée DHT DispersalManifest (commit), la republie à son
//!    échéance, et purge par tombstones les fragments devenus orphelins
//!    après le délai de grâce.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use s3m_core::erasure::{encode_parity, padding_block};
use s3m_core::k_attach::derive_k_attach_as_node;
use s3m_core::k_dispersal::derive_k_dispersal_content;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_core::version::CURRENT_HEADER;
use s3m_protocol::dht::{dispersal_dht_key, next_republish_at};
use s3m_protocol::dispersal::*;
use s3m_protocol::exchange::{verify_receipt, Body, Request};
use s3m_protocol::index::seal_index_node;
use serde::{Deserialize, Serialize};

use crate::schedule::{self, Job, Wait, Why};
use crate::chunk_store::Space;
use crate::exchange::NodeService;
use crate::tombstones::{apply_acknowledged, TombstoneNotice};

/// Blocs de données par stripe : constante du logiciel
/// (`protocols.erasure-coding#parametres`).
pub const K: usize = 4;
/// Coefficient de redondance (parité = coef×k) : constante du logiciel.
pub const COEF: usize = 3;

fn const_k() -> usize {
    K
}
fn const_coef() -> usize {
    COEF
}

/// Paramètres de dispersion. `k` et `coef` ne sont jamais lus ni écrits dans
/// la configuration : ils valent [`K`] et [`COEF`] (les tests seuls les
/// réduisent).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct EngineConfig {
    #[serde(skip, default = "const_k")]
    pub k: usize,
    #[serde(skip, default = "const_coef")]
    pub coef: usize,
    /// `duree_max_idle_seconds` : délai avant padding d'un paquet incomplet.
    pub idle_timeout_s: u64,
    /// Délai de grâce avant purge des fragments orphelins.
    pub grace_s: u64,
    /// Confirmations minimales par stripe : k + 2 (0 = k + 2), abaissable
    /// jusqu'à 1 pour des essais sur un réseau local de quelques Nœuds
    /// (`protocols.dispersion-transactionnelle`).
    #[serde(default)]
    pub min_confirmations: usize,
    /// Intervalle minimal entre deux publications du catalogue, en secondes
    /// (`protocols.dispersion-transactionnelle#orchestration` : 600 par
    /// défaut, 60 au moins hors essais).
    #[serde(default = "default_publish_interval")]
    pub publish_interval_s: u64,
}

fn default_publish_interval() -> u64 {
    600
}

impl EngineConfig {
    /// Seuil de confirmation effectif, entre 1 et k + 2.
    pub fn min_confirmations(&self) -> usize {
        match self.min_confirmations {
            0 => self.k + 2,
            n => n.clamp(1, self.k + 2),
        }
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            k: K,
            coef: COEF,
            idle_timeout_s: 60,
            grace_s: 3_600,
            min_confirmations: 0,
            publish_interval_s: 600,
        }
    }
}

/// Partenaire joignable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reachable {
    pub node_id: Id,
    pub ip: String,
    pub port: u16,
}

/// Accès réseau du moteur (échange de blocs et DHT).
#[async_trait::async_trait]
pub trait Fabric: Send + Sync {
    fn partners(&self) -> Vec<Reachable>;
    /// Dépose un fragment ; rend la signature du reçu.
    async fn store(&self, partner: &Id, data: Vec<u8>) -> Result<Vec<u8>, String>;
    /// Envoie un avis de suppression ; rend le nombre de blocs libérés.
    async fn tombstone(&self, partner: &Id, notice: &TombstoneNotice) -> Result<u64, String>;
    async fn publish(&self, key: Vec<u8>, envelope: Vec<u8>) -> Result<(), String>;
    /// Requête quelconque à un partenaire (`Err` : injoignable).
    async fn request(
        &self,
        partner: &Id,
        req: Request,
    ) -> Result<s3m_protocol::exchange::Response, String>;
}

/// Reçu valide, signé par la clé hybride retenue pour ce partenaire.
pub(crate) fn receipt_ok(service: &crate::service_lock::ServiceLock<NodeService>, partner: &Id, hash: &Id, me: &Id, signature: &[u8]) -> bool {
    let Some(signer) = verify_receipt(partner, hash, me, signature) else {
        return false;
    };
    service.lock().unwrap().partners.get_mut(partner).is_none_or(|st| st.recognizes(&signer))
}

/// Requête `Tombstone` d'un avis.
pub fn tombstone_request(n: &TombstoneNotice) -> Request {
    Request {
        credential: None,
        body: Body::Tombstone {
            timestamp: n.timestamp,
            hashes: n.block_hashes.concat(),
            signature: n.signature.clone(),
        },
    }
}

// ------------------------------------------------------------------ état

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn id(s: &str) -> Id {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or([0; 32])
}

/// Stripe dispersé.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeRec {
    pub id: String,
    /// Hashes des k blocs de données.
    pub data: Vec<String>,
    pub padding: Vec<bool>,
    /// `(indice, hash, node_id du partenaire)` des fragments de parité placés.
    pub parity: Vec<(u16, String, String)>,
    /// Sel du nœud d'index encodé (stripes d'index seulement).
    pub salt: Option<String>,
}

/// Fragment à purger après le délai de grâce.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Retired {
    pub at: u64,
    pub hash: String,
    pub partner: String,
    /// Encore désigné par le catalogue publié : ni purgé ni daté avant la
    /// publication suivante (`protocols.dispersion-transactionnelle`, étape 4).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held: bool,
}

/// État de dispersion d'un Utilisateur.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserDispersal {
    /// Blocs reçus, pas encore dans un stripe.
    pub pending: Vec<String>,
    pub pending_since: u64,
    pub stripes: Vec<StripeRec>,
    /// Stripes de l'arbre d'index courant (racine en dernier).
    pub index: Vec<StripeRec>,
    pub retired: Vec<Retired>,
    /// Pointeur racine publié (sérialisé, hex).
    pub pointer: Option<String>,
    pub published_at: u64,
    pub next_republish: u64,
    /// Catalogue modifié depuis la dernière publication.
    pub dirty: bool,
    pub last_error: Option<String>,
    /// Arbre d'index persistant (`protocols.index-adaptatif#copy-on-write`).
    #[serde(default)]
    pub tree: IndexTree,
    /// Blocs dispersés qui ne figurent pas encore dans un catalogue publié :
    /// « pas encore dispersés » pour `BlockStatus`.
    #[serde(default)]
    pub unpublished: Vec<String>,
    /// Rotation du sel (`securite.rotation-attachement`) : catalogue à
    /// réémettre sous la nouvelle clé.
    #[serde(default)]
    pub rekey_pending: bool,
    /// Nouveau sel (hex) pas encore porté par un snapshot dispersé du Nœud :
    /// rien de cet Utilisateur n'est purgé ni déplacé d'ici là (`#deroule`,
    /// étape 6).
    #[serde(default)]
    pub rekey_salt: String,
    /// Fragments de données exposés à déplacer : (stripe, indice).
    #[serde(default)]
    pub exposed: Vec<(String, u16)>,
}

/// Arbre d'index persistant : seuls les nœuds touchés sont réémis
/// (`protocols.index-adaptatif#copy-on-write`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IndexTree {
    /// Niveaux sous la racine, des feuilles vers le haut.
    pub levels: Vec<Vec<TreeNode>>,
    /// Table `Partner` stable : `node_id` (hex) → `partner_id`.
    pub partner_ids: BTreeMap<String, u16>,
    /// Dernier `partner_id` attribué (jamais réattribué).
    pub next_partner_id: u16,
    pub next_uid: u64,
    /// Stripes d'index à réémettre même inchangés (trop peu de fragments
    /// sûrs).
    pub force: Vec<String>,
}

/// Nœud d'index sous la racine.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreeNode {
    pub uid: u64,
    /// Enfants : id de stripe (feuille) ou `uid` du nœud enfant.
    pub members: Vec<String>,
    /// SHA-256 (hex) du nœud encodé en clair lors de sa dernière émission.
    pub digest: String,
    /// Stripe d'index qui porte ce nœud.
    pub stripe: String,
}

/// Regroupe `keys` dans des nœuds stables : les membres disparus sont
/// retirés, les nœuds vides supprimés, deux voisins qui tiennent ensemble
/// dans `fanout / 2` fusionnés, les nouvelles clés ajoutées en fin.
pub fn regroup(groups: &mut Vec<TreeNode>, keys: &[String], fanout: usize, next_uid: &mut u64) {
    let present: std::collections::HashSet<&str> = keys.iter().map(String::as_str).collect();
    let mut assigned: std::collections::HashSet<String> = std::collections::HashSet::new();
    for g in groups.iter_mut() {
        let before = g.members.len();
        g.members
            .retain(|k| present.contains(k.as_str()) && assigned.insert(k.clone()));
        if g.members.len() != before {
            g.digest.clear();
        }
    }
    groups.retain(|g| !g.members.is_empty());
    let mut i = 0;
    while i + 1 < groups.len() {
        if groups[i].members.len() + groups[i + 1].members.len() <= fanout / 2 {
            let next = groups.remove(i + 1);
            groups[i].members.extend(next.members);
            groups[i].digest.clear();
        } else {
            i += 1;
        }
    }
    for k in keys {
        if assigned.contains(k) {
            continue;
        }
        if groups.last().is_none_or(|g| g.members.len() >= fanout) {
            *next_uid += 1;
            groups.push(TreeNode { uid: *next_uid, ..Default::default() });
        }
        let g = groups.last_mut().unwrap();
        g.members.push(k.clone());
        g.digest.clear();
        assigned.insert(k.clone());
    }
}

/// État de dispersion du Nœud (persisté en JSON).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DispersalState {
    pub users: BTreeMap<String, UserDispersal>,
    /// Dernier horodatage d'avis envoyé, par partenaire (anti-rejeu).
    pub last_tombstone: BTreeMap<String, u64>,
    /// Contrôles et réparation (`crate::upkeep`).
    #[serde(default)]
    pub upkeep: crate::upkeep::UpkeepState,
    /// Snapshot du NodeManifest (`crate::snapshot_engine`).
    #[serde(default)]
    pub snapshot: SnapshotRec,
    /// Partenariats automatiques (`crate::partnering`).
    #[serde(default)]
    pub partnering: crate::partnering::PartneringState,
    /// Reprise depuis les catalogues publiés en cours
    /// (`protocols.dispersion-transactionnelle#reprise-catalogue`).
    #[serde(default)]
    pub resume: Option<crate::recovery::ResumeState>,
}

/// Snapshot du NodeManifest dispersé.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRec {
    /// SHA-256 du contenu (horodatage exclu) du dernier snapshot dispersé.
    pub digest: String,
    pub stripe: Option<StripeRec>,
    /// `NodeSnapshotPointer` sérialisé (hex).
    pub pointer: Option<String>,
    pub last_at: u64,
    pub retired: Vec<Retired>,
    pub last_error: Option<String>,
    /// Contenu modifié pas encore dispersé : son empreinte, l'heure de sa
    /// dernière modification et celle de la première modification non
    /// sauvegardée (`deploiement.disaster-recovery#snapshot`).
    #[serde(default)]
    pub pending_digest: String,
    #[serde(default)]
    pub pending_since: u64,
    #[serde(default)]
    pub first_unsaved: u64,
}

impl DispersalState {
    /// Blocs déjà connus (en attente ou dans un stripe) d'un Utilisateur.
    pub fn known(&self, user: &Id) -> std::collections::HashSet<String> {
        let mut s = std::collections::HashSet::new();
        if let Some(u) = self.users.get(&hx(user)) {
            s.extend(u.pending.iter().cloned());
            for st in &u.stripes {
                s.extend(st.data.iter().cloned());
            }
        }
        s
    }

    /// Fragments encore attendus chez leur partenaire `(hash, partenaire)` :
    /// stripes de données, d'index et du snapshot.
    pub fn referenced(&self) -> std::collections::HashSet<(String, String)> {
        let snap = self.snapshot.stripe.iter();
        self.users
            .values()
            .flat_map(|u| u.stripes.iter().chain(u.index.iter()))
            .chain(snap)
            .flat_map(|st| st.parity.iter().map(|(_, h, p)| (h.clone(), p.clone())))
            .collect()
    }

    /// Retire `node` (hex) de la liste noire ; il est aussi oublié de la
    /// recherche de partenaires, qui pourra le reproposer.
    pub fn unblacklist(&mut self, node: &str) -> bool {
        let found = self.upkeep.blacklist.remove(node).is_some();
        if found {
            self.partnering.peers.remove(node);
            // La rupture a effacé de part et d'autre les fragments échangés :
            // ceux qu'on croyait chez lui sont perdus. Oubliés, ils ne sont
            // plus challengés (sinon nouvelle « fraude ») et la réparation
            // les replace.
            let stripes = self
                .users
                .values_mut()
                .flat_map(|u| u.stripes.iter_mut().chain(u.index.iter_mut()))
                .chain(self.snapshot.stripe.iter_mut());
            for st in stripes {
                st.parity.retain(|(_, _, p)| p != node);
            }
            for u in self.users.values_mut() {
                u.retired.retain(|r| r.partner != node);
            }
            self.snapshot.retired.retain(|r| r.partner != node);
        }
        found
    }

    /// Vide la liste noire ; rend le nombre de Nœuds retirés.
    pub fn clear_blacklist(&mut self) -> usize {
        let all: Vec<String> = self.upkeep.blacklist.keys().cloned().collect();
        all.iter().filter(|n| self.unblacklist(n)).count()
    }

    /// Retire des listes d'orphelins les fragments encore attendus : un
    /// stripe redispersé à l'identique (nouvel essai après des confirmations
    /// insuffisantes) replace les mêmes fragments chez les mêmes partenaires,
    /// et l'avis d'effacement les détruirait.
    pub fn drop_referenced_retired(&mut self) {
        let live = self.referenced();
        let keep = |r: &Retired| !live.contains(&(r.hash.clone(), r.partner.clone()));
        for u in self.users.values_mut() {
            u.retired.retain(keep);
        }
        self.snapshot.retired.retain(keep);
    }
}

/// Bilan d'un cycle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CycleReport {
    pub stripes_dispersed: usize,
    pub published: usize,
    pub purged: u64,
    pub errors: Vec<String>,
}

// ---------------------------------------------------------------- moteur

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("CSPRNG du système");
    b
}

/// Place des fragments chez des partenaires distincts, en parallèle :
/// chaque tour confie chaque fragment non placé au candidat suivant (ordre
/// donné, distance XOR) et tous les envois du tour partent ensemble ; un
/// refus passe au tour suivant. Rend `(index, hash, partenaire)` des
/// fragments dont le reçu est valide ; le grand livre est mis à jour.
pub(crate) async fn place(
    service: &crate::service_lock::ServiceLock<NodeService>,
    fabric: &dyn Fabric,
    frags: Vec<(u16, Vec<u8>)>,
    candidates: &[Id],
    now: u64,
) -> Vec<(u16, Id, Id)> {
    let me = service.lock().unwrap().node_id();
    let mut todo = frags;
    let mut next = 0;
    let mut placed = Vec::new();
    while !todo.is_empty() && next < candidates.len() {
        let n = todo.len().min(candidates.len() - next);
        let round: Vec<((u16, Vec<u8>), Id)> = todo
            .drain(..n)
            .zip(&candidates[next..next + n])
            .map(|(f, p)| (f, *p))
            .collect();
        next += n;
        let sent = futures::future::join_all(
            round.iter().map(|((_, frag), p)| fabric.store(p, frag.clone())),
        )
        .await;
        for (((i, frag), p), r) in round.into_iter().zip(sent) {
            let h = hash_sha256(&frag);
            match r {
                Ok(sig) if receipt_ok(service, &p, &h, &me, &sig) => {
                    if let Some(st) = service.lock().unwrap().partners.get_mut(&p) {
                        st.ledger.hosted_for_partner += 1;
                    }
                    placed.push((i, h, p));
                }
                Err(e) => {
                    if e.contains("QuotaExceeded") {
                        refused(service, &p, now);
                    }
                    todo.push((i, frag));
                }
                _ => todo.push((i, frag)),
            }
        }
    }
    placed
}

/// Refus `QuotaExceeded` d'un partenaire : jamais un manquement (les
/// comptes des deux Nœuds peuvent diverger, ex. fragments orphelins après
/// une restauration) ; le partenaire est compté plein et du remplissage y
/// sera libéré (`node.PartnerAccount#manquements`).
pub(crate) fn refused(service: &crate::service_lock::ServiceLock<NodeService>, p: &Id, _now: u64) {
    let mut s = service.lock().unwrap();
    let Some(st) = s.partners.get(p).copied() else {
        return;
    };
    let limit = s.partner_policy.limit(&st);
    if let Some(x) = s.partners.get_mut(p) {
        x.ledger.hosted_for_partner = x.ledger.hosted_for_partner.max(limit);
    }
    s.need_room.insert(*p);
}

/// Disperse un stripe de k blocs de 65 536 o.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn disperse(
    service: &crate::service_lock::ServiceLock<NodeService>,
    fabric: &dyn Fabric,
    cfg: &EngineConfig,
    data: &[Vec<u8>],
    padding: &[bool],
    salt: Option<[u8; 16]>,
    retired: &mut Vec<Retired>,
    now: u64,
) -> Result<StripeRec, String> {
    let hashes: Vec<Id> = data.iter().map(|d| hash_sha256(d)).collect();
    let sid = stripe_id(&hashes);
    let refs: Vec<&[u8]> = data.iter().map(|d| d.as_slice()).collect();
    let parity = encode_parity(&refs, cfg.coef).map_err(|e| e.to_string())?;
    let mut candidates: Vec<Id> = fabric.partners().iter().map(|p| p.node_id).collect();
    by_xor_distance(&mut candidates, &sid);
    // Pas assez de partenaires avec de la place : aucun dépôt (il serait
    // aussitôt mis au rebut) ; le remplissage des partenaires pleins est
    // libéré, nouvel essai au cycle suivant.
    {
        let mut s = service.lock().unwrap();
        let full: Vec<Id> = candidates
            .iter()
            .filter(|p| {
                s.partners
                    .get(*p)
                    .is_some_and(|st| st.ledger.hosted_for_partner >= s.partner_policy.limit(st))
            })
            .copied()
            .collect();
        let room = candidates.len() - full.len();
        if room < cfg.min_confirmations() {
            s.need_room.extend(full);
            crate::schedule::lacking(room, cfg.min_confirmations());
            return Err(format!(
                "en attente de place : {room} partenaire(s) avec de la place sur {}, il en faut {}",
                candidates.len(),
                cfg.min_confirmations()
            ));
        }
    }
    let frags = parity
        .into_iter()
        .enumerate()
        .map(|(i, f)| ((cfg.k + i) as u16, f))
        .collect();
    let mut placed: Vec<(u16, String, String)> = place(service, fabric, frags, &candidates, now)
        .await
        .into_iter()
        .map(|(i, h, p)| (i, hx(&h), hx(&p)))
        .collect();
    placed.sort();
    // Partenaires manquants (`protocols.partenariat-automatique`) : la
    // recherche relève sa cible d'autant.
    service.lock().unwrap().missing_partners =
        cfg.k * cfg.coef - placed.len().min(cfg.k * cfg.coef);
    let rec = StripeRec {
        id: hx(&sid),
        data: hashes.iter().map(|h| hx(h)).collect(),
        padding: padding.to_vec(),
        parity: placed,
        salt: salt.map(|s| hx(&s)),
    };
    if rec.parity.len() < cfg.min_confirmations() {
        retire(&rec, retired, now);
        return Err(format!(
            "confirmations insuffisantes : {}/{} (partenaires joignables : {})",
            rec.parity.len(),
            cfg.min_confirmations(),
            candidates.len()
        ));
    }
    Ok(rec)
}

/// Taux de redondance des données dispersées, en % : fragments de parité
/// placés rapportés aux k blocs de données de chaque stripe (100 % : au
/// moins l'équivalent d'une copie complète ; coef×100 % : toute la parité
/// placée). Les blocs en attente comptent pour 0 %. Rend `(global, plus
/// faible stripe)`, `None` sans données.
pub fn redundancy(state: &DispersalState, k: usize) -> Option<(f64, f64)> {
    let k = k.max(1) as f64;
    let (mut placed, mut data, mut min) = (0f64, 0f64, f64::INFINITY);
    for u in state.users.values() {
        for s in u.stripes.iter().chain(&u.index) {
            let p = s.parity.len() as f64;
            placed += p;
            data += k;
            min = min.min(p / k * 100.0);
        }
        if !u.pending.is_empty() {
            data += u.pending.len() as f64;
            min = 0.0;
        }
    }
    (data > 0.0).then(|| (placed / data * 100.0, min))
}

/// Délai entre la libération d'un bloc par son Utilisateur et son
/// effacement (`protocols.echange-blocs` § Libération).
pub const RELEASE_GRACE_S: u64 = 86_400;

/// Efface les blocs libérés dont le délai est échu : bloc en attente de
/// dispersion, ou stripe dont tous les blocs réels sont libérés (stripe
/// retiré, parité purgée chez les partenaires). Un stripe partiellement
/// libéré garde ses blocs (les contrôles PoS en recalculent la parité).
/// Rend le nombre de blocs effacés.
pub fn purge_released(service: &crate::service_lock::ServiceLock<NodeService>, state: &mut DispersalState, now: u64) -> usize {
    if service.lock().unwrap().clock_freeze.is_some() {
        return 0;
    }
    let due: Vec<(Id, std::collections::HashSet<Id>)> = {
        let s = service.lock().unwrap();
        // Blocs libérés gardés au moins la durée de l'historique : une
        // libération ne peut pas effacer les versions passées plus tôt
        // qu'une purge (protégée par le 2FA).
        s.released
            .iter()
            .map(|(u, m)| {
                // Plus de versions passées (purgées) : délai court.
                let grace = if s.root_history.get(u).is_none_or(|h| h.is_empty()) {
                    RELEASE_GRACE_S
                } else {
                    RELEASE_GRACE_S.max(s.history_retention_s)
                };
                let d: std::collections::HashSet<Id> = m
                    .iter()
                    .filter(|(_, t)| **t + grace <= now)
                    .map(|(h, _)| *h)
                    .collect();
                (*u, d)
            })
            .filter(|(_, d)| !d.is_empty())
            .collect()
    };
    let mut erased = 0;
    for (u, set) in due {
        let mut erase: Vec<Id> = Vec::new();
        let mut kept: std::collections::HashSet<String> = std::collections::HashSet::new();
        if let Some(ud) = state.users.get_mut(&hx(&u)) {
            let freed = |h: &String| id_of(h).is_some_and(|x| set.contains(&x));
            ud.pending.retain(|h| !freed(h));
            let mut stripes = Vec::new();
            for rec in std::mem::take(&mut ud.stripes) {
                let real: Vec<&String> = rec
                    .data
                    .iter()
                    .zip(&rec.padding)
                    .filter(|(_, pad)| !**pad)
                    .map(|(h, _)| h)
                    .collect();
                if !real.is_empty() && real.iter().all(|h| freed(h)) {
                    retire(&rec, &mut ud.retired, now);
                    ud.dirty = true;
                } else {
                    kept.extend(rec.data.iter().cloned());
                    stripes.push(rec);
                }
            }
            ud.stripes = stripes;
        }
        // Effacés : tout bloc dû qui ne sert plus à un stripe gardé.
        erase.extend(set.iter().filter(|h| !kept.contains(&hx(*h))).copied());
        let mut s = service.lock().unwrap();
        s.dispersal_queue
            .retain(|(owner, h)| !(*owner == u && erase.contains(h)));
        for h in &erase {
            s.store.remove(Space::UserBlock, &u, h);
            if let Some(m) = s.released.get_mut(&u) {
                m.remove(h);
            }
            erased += 1;
        }
    }
    erased
}

fn id_of(h: &str) -> Option<Id> {
    hex::decode(h).ok()?.try_into().ok()
}

pub(crate) fn retire(rec: &StripeRec, retired: &mut Vec<Retired>, now: u64) {
    retired.extend(rec.parity.iter().map(|(_, h, p)| Retired {
        at: now,
        hash: h.clone(),
        partner: p.clone(),
        held: false,
    }));
}

/// Comme [`retire`], pour un stripe que le catalogue publié désigne encore.
fn retire_held(rec: &StripeRec, retired: &mut Vec<Retired>, now: u64) {
    let n = retired.len();
    retire(rec, retired, now);
    retired[n..].iter_mut().for_each(|r| r.held = true);
}

/// Table `Partner` du manifeste : `node_id` → `partner_id` (1, 2, …).
#[derive(Default)]
pub(crate) struct PartnerTable {
    ids: HashMap<Id, u16>,
    pub(crate) list: Vec<PartnerDesc>,
    /// Numéros déjà attribués (arbre persistant) et dernier attribué.
    known: HashMap<Id, u16>,
    next: u16,
}

impl PartnerTable {
    /// Table aux numéros stables de l'arbre persistant.
    pub(crate) fn stable(tree: &IndexTree) -> Self {
        PartnerTable {
            known: tree
                .partner_ids
                .iter()
                .filter_map(|(n, i)| Some((id_of(n)?, *i)))
                .collect(),
            next: tree.next_partner_id,
            ..Default::default()
        }
    }

    pub(crate) fn id_of(&mut self, node: &Id, reach: &[Reachable]) -> u16 {
        if let Some(i) = self.ids.get(node) {
            return *i;
        }
        let i = match self.known.get(node) {
            Some(i) => *i,
            None => {
                self.next += 1;
                self.next
            }
        };
        let r = reach.iter().find(|r| r.node_id == *node);
        self.list.push(PartnerDesc {
            partner_id: i,
            node_id: *node,
            ip: r.map(|r| r.ip.clone()).unwrap_or_default(),
            port: r.map(|r| r.port).unwrap_or(0),
        });
        self.ids.insert(*node, i);
        i
    }

    pub(crate) fn desc(&mut self, rec: &StripeRec, k: usize, reach: &[Reachable]) -> StripeDesc {
        let mut blocks: Vec<BlockRef> = rec
            .data
            .iter()
            .enumerate()
            .map(|(i, h)| BlockRef {
                hash: id(h),
                index: i as u16,
                partner_id: 0,
                key_version: 1,
                is_padding: rec.padding.get(i).copied().unwrap_or(false),
            })
            .collect();
        for (i, h, p) in &rec.parity {
            blocks.push(BlockRef {
                hash: id(h),
                index: *i,
                partner_id: self.id_of(&id(p), reach),
                key_version: 1,
                is_padding: false,
            });
        }
        StripeDesc {
            stripe_id: id(&rec.id),
            k: k as u8,
            m: (blocks.len()) as u8,
            blocks,
            encryption_salt: rec.salt.as_deref().map(|s| {
                hex::decode(s)
                    .ok()
                    .and_then(|v| v.try_into().ok())
                    .unwrap_or([0; 16])
            }),
        }
    }
}

/// Stripe d'index : bloc chiffré + k−1 blocs de padding.
fn index_blocks(frame: Vec<u8>, k: usize) -> (Vec<Vec<u8>>, Vec<bool>) {
    let mut data = vec![frame];
    let mut pad = vec![false];
    for _ in 1..k {
        data.push(padding_block());
        pad.push(true);
    }
    (data, pad)
}

/// Réémet les nœuds d'index touchés, la racine, et publie l'entrée DHT
/// (`protocols.index-adaptatif#copy-on-write`).
#[allow(clippy::too_many_arguments)]
async fn publish_tree(
    service: &crate::service_lock::ServiceLock<NodeService>,
    fabric: &dyn Fabric,
    cfg: &EngineConfig,
    user: &Id,
    k_attach: &[u8; 32],
    u: &mut UserDispersal,
    now: u64,
) -> Result<(), String> {
    let kdc = derive_k_dispersal_content(k_attach).map_err(|e| e.to_string())?;
    // Numéros de partenaires presque épuisés : arbre entièrement réémis.
    if u.tree.next_partner_id > u16::MAX - 1_024 {
        u.tree = IndexTree::default();
    }
    let saved = u.tree.clone();
    let mut emitted: Vec<StripeRec> = Vec::new();
    let result = emit_tree(service, fabric, cfg, user, k_attach, &kdc, u, &mut emitted, now).await;
    match result {
        Ok(new_index) => {
            // Commit : le délai de grâce de l'ancienne version commence, et
            // les stripes d'index remplacés deviennent orphelins.
            for r in u.retired.iter_mut().filter(|r| r.held) {
                r.held = false;
                r.at = now;
            }
            let kept: std::collections::HashSet<&str> =
                new_index.iter().map(|r| r.id.as_str()).collect();
            let old = std::mem::take(&mut u.index);
            for r in old.iter().filter(|r| !kept.contains(r.id.as_str())) {
                retire(r, &mut u.retired, now);
            }
            u.index = new_index;
            u.unpublished.clear();
            u.dirty = false;
            u.rekey_pending = false;
            Ok(())
        }
        Err(e) => {
            // Rien de publié : l'arbre reste l'ancien, les stripes émis pour
            // rien sont purgés après le délai de grâce.
            u.tree = saved;
            for r in &emitted {
                retire(r, &mut u.retired, now);
            }
            Err(e)
        }
    }
}

/// Émet l'arbre (nœuds touchés seulement) et publie ; rend les stripes
/// d'index en vigueur, racine en dernier.
#[allow(clippy::too_many_arguments)]
async fn emit_tree(
    service: &crate::service_lock::ServiceLock<NodeService>,
    fabric: &dyn Fabric,
    cfg: &EngineConfig,
    user: &Id,
    k_attach: &[u8; 32],
    kdc: &[u8; 32],
    u: &mut UserDispersal,
    emitted: &mut Vec<StripeRec>,
    now: u64,
) -> Result<Vec<StripeRec>, String> {
    let reach = fabric.partners();
    let mut table = PartnerTable::stable(&u.tree);
    let force: std::collections::HashSet<String> = std::mem::take(&mut u.tree.force).into_iter().collect();
    let old: HashMap<String, StripeRec> = u.index.iter().map(|r| (r.id.clone(), r.clone())).collect();
    let seal = |salt: &[u8; 16], bytes: &[u8]| {
        seal_index_node(kdc, salt, &CURRENT_HEADER, &random::<12>(), bytes)
            .map_err(|e| e.to_string())
    };
    // Clés uniques, même pour deux stripes identiques.
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut items: Vec<(String, StripeDesc)> = u
        .stripes
        .iter()
        .map(|s| {
            let n = seen.entry(s.id.clone()).or_default();
            *n += 1;
            let key = if *n == 1 { s.id.clone() } else { format!("{}#{n}", s.id) };
            (key, table.desc(s, cfg.k, &reach))
        })
        .collect();
    let mut new_index: Vec<StripeRec> = Vec::new();
    let mut is_leaf = true;
    let mut lvl = 0;
    // Niveaux intermédiaires, de bas en haut, jusqu'à tenir dans la racine.
    while items.len() > INDEX_FANOUT {
        if u.tree.levels.len() <= lvl {
            u.tree.levels.push(Vec::new());
        }
        let keys: Vec<String> = items.iter().map(|(k, _)| k.clone()).collect();
        let mut next_uid = u.tree.next_uid;
        regroup(&mut u.tree.levels[lvl], &keys, INDEX_FANOUT, &mut next_uid);
        u.tree.next_uid = next_uid;
        let by_key: HashMap<&str, &StripeDesc> = items.iter().map(|(k, d)| (k.as_str(), d)).collect();
        let mut parents = Vec::new();
        for g in u.tree.levels[lvl].iter_mut() {
            let node = IndexNodeDesc {
                is_leaf,
                entries: g.members.iter().map(|k| by_key[k.as_str()].clone()).collect(),
            };
            let bytes = encode_index_node(&node);
            let digest = hx(&hash_sha256(&bytes));
            let rec = match old.get(&g.stripe) {
                Some(r) if g.digest == digest && !force.contains(&g.stripe) => r.clone(),
                _ => {
                    let salt = random::<16>();
                    let (data, pad) = index_blocks(seal(&salt, &bytes)?, cfg.k);
                    let rec = disperse(service, fabric, cfg, &data, &pad, Some(salt), &mut u.retired, now).await?;
                    emitted.push(rec.clone());
                    g.digest = digest;
                    g.stripe = rec.id.clone();
                    rec
                }
            };
            parents.push((g.uid.to_string(), table.desc(&rec, cfg.k, &reach)));
            new_index.push(rec);
        }
        items = parents;
        is_leaf = false;
        lvl += 1;
    }
    u.tree.levels.truncate(lvl);
    let node_id = service.lock().unwrap().node_id();
    let manifest = ManifestDesc {
        user_id: *user,
        node_id,
        partners: table.list.clone(),
        root: IndexNodeDesc {
            is_leaf,
            entries: items.into_iter().map(|(_, d)| d).collect(),
        },
        timestamp: now,
    };
    let salt = random::<16>();
    let frame = seal(&salt, &encode_manifest(&manifest))?;
    let root_hash = hash_sha256(&frame);
    let (data, pad) = index_blocks(frame, cfg.k);
    let root = disperse(service, fabric, cfg, &data, &pad, Some(salt), &mut u.retired, now).await?;
    emitted.push(root.clone());
    let mut root_table = PartnerTable::default();
    let root_stripe = root_table.desc(&root, cfg.k, &reach);
    let pointer = RootPointer {
        root_hash,
        partners: root_table.list,
        salt,
        root_stripe,
    };
    new_index.push(root);
    let priv_node = service.lock().unwrap().priv_node();
    publish(fabric, &priv_node, user, k_attach, &pointer, u, now).await?;
    u.tree.partner_ids = table.ids.iter().map(|(n, i)| (hx(n), *i)).collect();
    u.tree.next_partner_id = table.next;
    Ok(new_index)
}

async fn publish(
    fabric: &dyn Fabric,
    priv_node: &[u8; 32],
    user: &Id,
    k_attach: &[u8; 32],
    pointer: &RootPointer,
    u: &mut UserDispersal,
    now: u64,
) -> Result<(), String> {
    let env = dispersal_entry_envelope(priv_node, k_attach, now, &random::<12>(), pointer)
        .map_err(|e| e.to_string())?;
    fabric
        .publish(dispersal_dht_key(k_attach).to_vec(), env)
        .await?;
    u.pointer = Some(hx(&encode_root_pointer(pointer)));
    u.published_at = now;
    let node_id = crate::channel::pub_of(priv_node);
    u.next_republish = next_republish_at(&[&user[..], &node_id[..]].concat(), now + 1);
    Ok(())
}

/// Forme et disperse les stripes de données en attente.
async fn disperse_pending(
    service: &crate::service_lock::ServiceLock<NodeService>,
    fabric: &dyn Fabric,
    cfg: &EngineConfig,
    user: &Id,
    u: &mut UserDispersal,
    now: u64,
    report: &mut CycleReport,
) -> Result<(), String> {
    // Stripe partiel recréé dès l'arrivée de vrais blocs.
    if !u.pending.is_empty() && u.stripes.last().is_some_and(|s| s.padding.contains(&true)) {
        let old = u.stripes.pop().unwrap();
        let real: Vec<String> = old
            .data
            .iter()
            .zip(&old.padding)
            .filter(|(_, p)| !**p)
            .map(|(h, _)| h.clone())
            .collect();
        let mut pending = real;
        pending.append(&mut u.pending);
        u.pending = pending;
        retire_held(&old, &mut u.retired, now);
        u.dirty = true;
    }
    loop {
        let full = u.pending.len() >= cfg.k;
        let idle = !u.pending.is_empty() && now >= u.pending_since + cfg.idle_timeout_s;
        if !full && !idle {
            return Ok(());
        }
        let take = u.pending.len().min(cfg.k);
        let mut data = Vec::with_capacity(cfg.k);
        let mut pad = Vec::with_capacity(cfg.k);
        for h in &u.pending[..take] {
            let block = service
                .lock()
                .unwrap()
                .store
                .get(Space::UserBlock, &id(h))
                .filter(|(o, _)| o == user)
                .map(|(_, d)| d)
                .ok_or(format!("bloc {h} introuvable"))?;
            if block.len() != padding_block().len() {
                return Err(format!(
                    "bloc {h} : taille {} au lieu de 65 536",
                    block.len()
                ));
            }
            data.push(block);
            pad.push(false);
        }
        while data.len() < cfg.k {
            data.push(padding_block());
            pad.push(true);
        }
        let rec = disperse(service, fabric, cfg, &data, &pad, None, &mut u.retired, now).await?;
        u.pending.drain(..take);
        u.pending_since = now;
        u.unpublished.extend(
            rec.data
                .iter()
                .zip(&rec.padding)
                .filter(|(_, p)| !**p)
                .map(|(h, _)| h.clone()),
        );
        u.stripes.push(rec);
        u.dirty = true;
        report.stripes_dispersed += 1;
        service.lock().unwrap().cycle_stripes += 1;
    }
}

/// Purge les fragments orphelins dont le délai de grâce est échu.
async fn purge(
    service: &crate::service_lock::ServiceLock<NodeService>,
    fabric: &dyn Fabric,
    cfg: &EngineConfig,
    state: &mut DispersalState,
    now: u64,
) -> u64 {
    let priv_node = service.lock().unwrap().priv_node();
    state.drop_referenced_retired();
    let mut by_partner: BTreeMap<String, Vec<Id>> = BTreeMap::new();
    // Rotation du sel pas encore portée par un snapshot : rien de purgé.
    let lists = state
        .users
        .values()
        .filter(|u| u.rekey_salt.is_empty())
        // Plus aucune donnée : plus de catalogue à protéger ni à venir.
        .map(|u| (&u.retired, u.stripes.is_empty() && u.pending.is_empty()))
        .chain(std::iter::once((&state.snapshot.retired, true)));
    for (list, empty) in lists {
        let held: std::collections::HashSet<(&str, &str)> = list
            .iter()
            .filter(|r| r.held && !empty)
            .map(|r| (r.hash.as_str(), r.partner.as_str()))
            .collect();
        for r in list
            .iter()
            .filter(|r| r.at + cfg.grace_s <= now && !held.contains(&(r.hash.as_str(), r.partner.as_str())))
        {
            by_partner
                .entry(r.partner.clone())
                .or_default()
                .push(id(&r.hash));
        }
    }
    let mut freed_total = 0;
    for (partner, hashes) in by_partner {
        let last = state.last_tombstone.get(&partner).copied().unwrap_or(0);
        let ts = now.max(last + 1);
        let notice = TombstoneNotice::sign(&priv_node, ts, hashes.clone());
        if let Ok(freed) = fabric.tombstone(&id(&partner), &notice).await {
            state.last_tombstone.insert(partner.clone(), ts);
            if let Some(st) = service.lock().unwrap().partners.get_mut(&id(&partner)) {
                apply_acknowledged(&mut st.ledger, freed);
            }
            freed_total += freed;
            let done: std::collections::HashSet<String> = hashes.iter().map(|h| hx(h)).collect();
            for u in state.users.values_mut() {
                u.retired
                    .retain(|r| !(r.partner == partner && done.contains(&r.hash)));
            }
            state
                .snapshot
                .retired
                .retain(|r| !(r.partner == partner && done.contains(&r.hash)));
        }
    }
    freed_total
}

/// Un cycle de dispersion pour tous les Utilisateurs rattachés.
pub async fn run_cycle(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &mut DispersalState,
    fabric: &dyn Fabric,
    cfg: &EngineConfig,
    now: u64,
) -> CycleReport {
    let mut report = CycleReport::default();
    let (users, queue, priv_node) = {
        let mut s = service.lock().unwrap();
        // Copie locale en cours de restauration : rien n'est republié.
        let users: Vec<(Id, Vec<u8>)> = s
            .users
            .iter()
            .filter(|(i, _)| !s.restoring.contains(*i))
            .map(|(i, a)| (*i, a.salt.clone()))
            .collect();
        // Rotations d'identité : l'état suit le compte ; le catalogue est
        // republié sous le nouvel attachement.
        for (old, new) in std::mem::take(&mut s.renamed_users) {
            if let Some(mut d) = state.users.remove(&hx(&old)) {
                d.dirty = true;
                d.pointer = None;
                // Nouvelle `K_attach` : tout l'arbre est réémis, sans attendre.
                d.tree = IndexTree::default();
                d.published_at = 0;
                state.users.insert(hx(&new), d);
            }
        }
        // Rotations du sel d'attachement : même réémission, sous la nouvelle
        // clé ; fragments de données du catalogue exposé à déplacer.
        for (u, _) in std::mem::take(&mut s.salts.pending) {
            let Some(salt) = hex::decode(&u).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).and_then(|id| s.users.get(&id)).map(|a| hx(&a.salt)) else {
                continue;
            };
            let d = state.users.entry(u).or_default();
            d.pointer = None;
            d.tree = IndexTree::default();
            d.published_at = 0;
            d.dirty = !d.stripes.is_empty();
            d.rekey_pending = d.dirty;
            d.rekey_salt = salt;
            d.exposed = d
                .stripes
                .iter()
                .flat_map(|r| r.parity.iter().map(move |(i, _, _)| (r.id.clone(), *i)))
                .collect();
        }
        let queue = std::mem::take(&mut s.dispersal_queue);
        // Toujours « pas encore dispersés » pendant le cycle
        // (`protocols.dispersion-transactionnelle#copie-locale`).
        for (u, h) in &queue {
            s.undispersed.entry(*u).or_default().insert(*h);
        }
        (users, queue, s.priv_node())
    };
    for (user, hash) in queue {
        let known = state.known(&user);
        let u = state.users.entry(hx(&user)).or_default();
        if !known.contains(&hx(&hash)) {
            if u.pending.is_empty() {
                u.pending_since = now;
            }
            u.pending.push(hx(&hash));
        }
    }
    let mut grouping = false;
    for (user, salt) in users {
        let Ok(k_attach) = derive_k_attach_as_node(&priv_node, &user, &salt) else {
            continue;
        };
        let mut u = state.users.remove(&hx(&user)).unwrap_or_default();
        // Relevé (`deploiement.packaging#planification`).
        let ready = u.pending.len() >= cfg.k || (!u.pending.is_empty() && now >= u.pending_since + cfg.idle_timeout_s);
        grouping |= !ready && !u.pending.is_empty();
        let span = ready.then(|| schedule::enter(Job::Placement, now, Why::Work));
        let before = report.stripes_dispersed;
        let mut result = crate::usage::attribute(
            user,
            disperse_pending(service, fabric, cfg, &user, &mut u, now, &mut report),
        )
        .await;
        if let Some(s) = span {
            s.ok((report.stripes_dispersed - before) as u32);
            s.result(0, &result);
        }
        // Publications regroupées (`protocols.dispersion-transactionnelle#orchestration`).
        let due = u.published_at == 0 || now >= u.published_at + cfg.publish_interval_s;
        if result.is_ok() && u.dirty && due && !u.stripes.is_empty() {
            let span = schedule::enter(Job::Publish, now, Why::Work);
            result = crate::usage::attribute(user, publish_tree(service, fabric, cfg, &user, &k_attach, &mut u, now))
                .await;
            span.result(1, &result);
            if result.is_ok() {
                report.published += 1;
            }
        } else if result.is_ok() && !u.dirty && u.pointer.is_some() && now >= u.next_republish {
            let pointer = u
                .pointer
                .as_deref()
                .and_then(|p| hex::decode(p).ok())
                .and_then(|b| decode_root_pointer(&b).ok());
            if let Some(p) = pointer {
                let span = schedule::enter(Job::Publish, now, Why::Due);
                result = publish(fabric, &priv_node, &user, &k_attach, &p, &mut u, now).await;
                span.result(1, &result);
                if result.is_ok() {
                    report.published += 1;
                }
            }
        }
        // Nouvelle version pas encore publiée : l'ancienne reste en DHT.
        if u.dirty && now >= u.next_republish {
            let old = u.pointer.as_deref().and_then(|p| hex::decode(p).ok()).and_then(|b| decode_root_pointer(&b).ok());
            if let Some(p) = old {
                let last = u.published_at;
                if publish(fabric, &priv_node, &user, &k_attach, &p, &mut u, now).await.is_ok() {
                    report.published += 1;
                }
                u.published_at = last;
            }
        }
        if let Err(e) = &result {
            report.errors.push(format!("{} : {e}", &hx(&user)[..16]));
        }
        u.last_error = result.err();
        state.users.insert(hx(&user), u);
    }
    schedule::wait(Job::Placement, if grouping { Wait::Grouping } else { Wait::Nothing });
    schedule::backlog(Job::Placement, state.users.values().map(|u| u.pending.len()).sum());
    let published = state.users.values().any(|u| u.dirty || u.pointer.is_some());
    schedule::wait(Job::Publish, if published { Wait::NotDue } else { Wait::Nothing });
    {
        let span = schedule::enter(Job::Expiry, now, Why::Due);
        report.purged = purge(service, fabric, cfg, state, now).await;
        span.ok(report.purged as u32);
    }
    // Blocs restés en attente, pour `BlockStatus`.
    let undispersed = state
        .users
        .iter()
        .filter(|(_, d)| !d.pending.is_empty() || !d.unpublished.is_empty())
        .map(|(u, d)| (id(u), d.pending.iter().chain(&d.unpublished).map(|h| id(h)).collect()))
        .collect();
    service.lock().unwrap().undispersed = undispersed;
    report
}

/// Remet en attente les blocs d'Utilisateurs absents de l'état (reprise
/// après arrêt brutal entre réception et cycle).
pub fn reconcile(service: &crate::service_lock::ServiceLock<NodeService>, state: &mut DispersalState, now: u64) -> usize {
    let s = service.lock().unwrap();
    let mut added = 0;
    for user in s.users.keys() {
        let known = state.known(user);
        let u = state.users.entry(hx(user)).or_default();
        for h in s.store.hashes(Space::UserBlock, user) {
            if !known.contains(&hx(&h)) {
                if u.pending.is_empty() {
                    u.pending_since = now;
                }
                u.pending.push(hx(&h));
                added += 1;
            }
        }
    }
    added
}

// ------------------------------------------------------- réseau réel

/// `Fabric` sur le serveur d'échange de blocs et l'adaptateur DHT du Nœud.
pub struct NetFabric {
    pub server: std::sync::Arc<crate::exchange::BlockServer>,
    pub dht: std::sync::Arc<crate::dht_directory::DhtNode>,
    pub service: std::sync::Arc<crate::service_lock::ServiceLock<NodeService>>,
    /// Adresses `/ip4/…/tcp/…/p2p/<PeerId>` des partenaires.
    pub addrs: std::sync::Arc<Mutex<HashMap<Id, String>>>,
    /// Partenaires exclus des nouveaux placements (score bas, retrait).
    pub excluded: std::sync::Arc<Mutex<std::collections::HashSet<Id>>>,
}

impl NetFabric {
    fn addr(&self, partner: &Id) -> Result<libp2p::Multiaddr, String> {
        self.addrs
            .lock()
            .unwrap()
            .get(partner)
            .ok_or("adresse inconnue")?
            .parse()
            .map_err(|e: libp2p::multiaddr::Error| e.to_string())
    }
}

#[async_trait::async_trait]
impl Fabric for NetFabric {
    fn partners(&self) -> Vec<Reachable> {
        let excluded = self.excluded.lock().unwrap().clone();
        let known: Vec<Id> = self
            .service
            .lock()
            .unwrap()
            .partners
            .keys()
            .copied()
            .filter(|p| !excluded.contains(p))
            .collect();
        let direct = self.service.lock().unwrap().catalog_addrs.clone();
        let addrs = self.addrs.lock().unwrap();
        known
            .into_iter()
            .filter_map(|id| {
                let a = addrs.get(&id)?;
                // Sans adresse directe (relais) : vide, l'entrée Node du
                // partenaire donne ses adresses.
                let (ip, port) = direct
                    .get(&id)
                    .cloned()
                    .or_else(|| crate::partnering::catalog_addr(std::slice::from_ref(a)))
                    .unwrap_or_default();
                Some(Reachable {
                    node_id: id,
                    ip,
                    port,
                })
            })
            .collect()
    }

    async fn store(&self, partner: &Id, data: Vec<u8>) -> Result<Vec<u8>, String> {
        let req = Request {
            credential: None,
            body: Body::StoreFragment { data },
        };
        match self.server.request(self.addr(partner)?, req).await {
            Ok(s3m_protocol::exchange::Response::FragmentReceipt { signature, .. }) => {
                Ok(signature)
            }
            Ok(r) => Err(format!("{r:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn tombstone(&self, partner: &Id, notice: &TombstoneNotice) -> Result<u64, String> {
        match self
            .server
            .request(self.addr(partner)?, tombstone_request(notice))
            .await
        {
            Ok(s3m_protocol::exchange::Response::Ack { freed }) => Ok(freed),
            Ok(r) => Err(format!("{r:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    async fn publish(&self, key: Vec<u8>, envelope: Vec<u8>) -> Result<(), String> {
        self.dht.put(key, envelope).await.map_err(|e| e.to_string())
    }

    async fn request(
        &self,
        partner: &Id,
        req: Request,
    ) -> Result<s3m_protocol::exchange::Response, String> {
        self.server
            .request(self.addr(partner)?, req)
            .await
            .map_err(|e| e.to_string())
    }
}
