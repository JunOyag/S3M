//! Invariants de `protocols.dispersion-transactionnelle`, sur le moteur
//! qu'exécute `s3m-node` : dispersion ascendante, seuil k + 2, publication en
//! dernier, purge différée, reprise.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::chunk_store::Space;
use s3m_node::dispersal_engine::*;
use s3m_node::exchange::{NodeService, PartnerState, UserAccount};
use s3m_node::service_lock::ServiceLock;
use s3m_node::tombstones::TombstoneNotice;
use s3m_protocol::exchange::{sign_receipt, Request, Response};

const NODE: [u8; 32] = [0x10; 32];
const USER: [u8; 32] = [0x40; 32];
/// Fragments par stripe (coef × k) et seuil (k + 2).
const N: usize = 6;
const MIN: usize = 4;
const GRACE: u64 = 3_600;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

fn cfg() -> EngineConfig {
    EngineConfig { k: 2, coef: 3, idle_timeout_s: 100, grace_s: GRACE, min_confirmations: 0, publish_interval_s: 0 }
}

/// Partenaires en mémoire.
struct Mem {
    seeds: HashMap<[u8; 32], [u8; 32]>,
    /// Fragments acceptés avant de tout refuser.
    accept: Mutex<usize>,
    /// Partenaires dont le reçu est mal signé.
    liars: Mutex<HashSet<[u8; 32]>>,
    dht_down: Mutex<bool>,
    /// Dépôts demandés, publications faites.
    asked: Mutex<usize>,
    /// Nombre de dépôts demandés lors de chaque publication.
    published: Mutex<Vec<(usize, Vec<u8>)>>,
    erased: Mutex<HashSet<[u8; 32]>>,
}

#[async_trait::async_trait]
impl Fabric for Mem {
    fn partners(&self) -> Vec<Reachable> {
        self.seeds.keys().map(|n| Reachable { node_id: *n, ip: "127.0.0.1".into(), port: 1 }).collect()
    }
    async fn store(&self, partner: &[u8; 32], data: Vec<u8>) -> Result<Vec<u8>, String> {
        *self.asked.lock().unwrap() += 1;
        let mut left = self.accept.lock().unwrap();
        *left = left.checked_sub(1).ok_or("refus")?;
        let signer = if self.liars.lock().unwrap().contains(partner) { &NODE } else { &self.seeds[partner] };
        Ok(sign_receipt(signer, &hash_sha256(&data), &pk(&NODE)))
    }
    async fn tombstone(&self, _: &[u8; 32], n: &TombstoneNotice) -> Result<u64, String> {
        self.erased.lock().unwrap().extend(n.block_hashes.iter().copied());
        Ok(n.block_hashes.len() as u64)
    }
    async fn publish(&self, _: Vec<u8>, envelope: Vec<u8>) -> Result<(), String> {
        if *self.dht_down.lock().unwrap() {
            return Err("DHT injoignable".into());
        }
        self.published.lock().unwrap().push((*self.asked.lock().unwrap(), envelope));
        Ok(())
    }
    async fn request(&self, _: &[u8; 32], _: Request) -> Result<Response, String> {
        Err("non géré".into())
    }
}

impl Mem {
    fn accept(&self, n: usize) {
        *self.accept.lock().unwrap() = n;
        *self.asked.lock().unwrap() = 0;
    }
    fn asked(&self) -> usize {
        *self.asked.lock().unwrap()
    }
    fn published(&self) -> usize {
        self.published.lock().unwrap().len()
    }
}

fn node() -> (ServiceLock<NodeService>, Mem) {
    let mut s = NodeService::new(NODE);
    s.partner_policy.filler = false;
    s.partner_policy.trust_initial_blocks = 100_000;
    s.users.insert(pk(&USER), UserAccount { salt: attach::attachment(&USER, &NODE, &[7; 16]), quota_bytes: 1 << 34, used_bytes: 0, root: [0; 32] });
    let mut seeds = HashMap::new();
    for i in 0..N as u8 {
        let seed = [0x60 + i; 32];
        s.partners.insert(pk(&seed), PartnerState::default());
        seeds.insert(pk(&seed), seed);
    }
    let mem = Mem {
        seeds,
        accept: Mutex::new(usize::MAX),
        liars: Default::default(),
        dht_down: Default::default(),
        asked: Default::default(),
        published: Default::default(),
        erased: Default::default(),
    };
    (ServiceLock::new(s), mem)
}

fn put(service: &ServiceLock<NodeService>, blocks: std::ops::Range<u32>) {
    let mut s = service.lock().unwrap();
    for n in blocks {
        let mut b = vec![0u8; 65_536];
        b[..4].copy_from_slice(&n.to_le_bytes());
        let h = hash_sha256(&b);
        s.store.put(Space::UserBlock, &pk(&USER), &h, &b).unwrap();
        s.dispersal_queue.push((pk(&USER), h));
    }
}

fn user(st: &DispersalState) -> &UserDispersal {
    &st.users[&hex::encode(pk(&USER))]
}

fn hashes(rec: &StripeRec) -> HashSet<[u8; 32]> {
    rec.parity.iter().map(|(_, h, _)| hex::decode(h).unwrap().try_into().unwrap()).collect()
}

/// Aucun niveau n'est envoyé avant k + 2 confirmations de chaque stripe du
/// niveau inférieur ; la publication vient après la racine confirmée.
#[tokio::test]
async fn each_level_waits_for_k_plus_2_confirmations_and_publication_comes_last() {
    let (service, mem) = node();
    let mut st = DispersalState::default();
    // 65 stripes : deux feuilles d'index sous la racine.
    put(&service, 0..130);
    let data = 65 * N;

    // Dernier stripe de données : une confirmation de moins que le seuil.
    mem.accept(data - N + MIN - 1);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), 1_000).await;
    assert!(r.errors[0].contains("confirmations insuffisantes : 3/4"), "{r:?}");
    assert_eq!((mem.asked(), mem.published(), user(&st).stripes.len()), (data, 0, 64), "aucun nœud d'index envoyé");

    // Juste le seuil pour lui, une de moins pour la seconde feuille d'index :
    // la racine n'est pas envoyée.
    mem.accept(N + N + MIN - 1);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), 1_010).await;
    assert!(r.errors[0].contains("3/4"), "{r:?}");
    assert_eq!((mem.asked(), mem.published(), user(&st).stripes.len()), (3 * N, 0, 65));
    assert!(user(&st).index.is_empty() && user(&st).dirty);

    // Racine : une confirmation de moins, rien de publié.
    mem.accept(2 * N + MIN - 1);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), 1_020).await;
    assert_eq!((r.errors.len(), mem.asked(), mem.published()), (1, 3 * N, 0), "{r:?}");
    assert!(user(&st).pointer.is_none());

    // Tout au seuil exact ou plus : publié une fois, après tous les dépôts.
    mem.accept(2 * N + MIN);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), 1_030).await;
    assert_eq!((r.errors.len(), r.published), (0, 1), "{r:?}");
    assert_eq!(mem.published.lock().unwrap()[0].0, 3 * N);
    assert_eq!(user(&st).index.last().unwrap().parity.len(), MIN);
}

/// Un reçu mal signé ne compte pas ; un partenaire ne porte qu'un fragment
/// d'un stripe.
#[tokio::test]
async fn only_valid_receipts_from_distinct_partners_count() {
    let (service, mem) = node();
    let mut st = DispersalState::default();
    put(&service, 0..2);
    let all: Vec<[u8; 32]> = mem.seeds.keys().copied().collect();
    mem.liars.lock().unwrap().extend(&all[..N - MIN + 1]);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), 1_000).await;
    assert!(r.errors[0].contains("3/4"), "{r:?}");
    assert_eq!((user(&st).stripes.len(), mem.published()), (0, 0));

    mem.liars.lock().unwrap().remove(&all[0]);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), 1_010).await;
    assert_eq!((r.errors.len(), r.published), (0, 1), "{r:?}");
    let holders: HashSet<&String> = user(&st).stripes[0].parity.iter().map(|(_, _, p)| p).collect();
    assert_eq!((user(&st).stripes[0].parity.len(), holders.len()), (MIN, MIN));
}

/// L'ancienne version reste entière chez les partenaires et en DHT tant que la
/// nouvelle n'est pas publiée, puis pendant le délai de grâce.
#[tokio::test]
async fn the_old_version_stays_whole_until_the_next_publication_plus_the_grace_period() {
    let (service, mem) = node();
    let mut st = DispersalState::default();
    // Stripe complété par du remplissage, publié.
    put(&service, 0..1);
    run_cycle(&service, &mut st, &mem, &cfg(), 1_000).await;
    let r = run_cycle(&service, &mut st, &mem, &cfg(), 1_100).await;
    assert_eq!(r.published, 1, "{r:?}");
    let mut old = hashes(&user(&st).stripes[0]);
    old.extend(hashes(&user(&st).index[0]));
    let pointer = user(&st).pointer.clone();
    let due = user(&st).next_republish;

    // Un vrai bloc le remplace ; la DHT ne répond plus, bien au-delà du délai.
    *mem.dht_down.lock().unwrap() = true;
    put(&service, 1..2);
    for t in [1_200, 1_200 + 2 * GRACE, 1_200 + 4 * GRACE] {
        let r = run_cycle(&service, &mut st, &mem, &cfg(), t).await;
        assert_eq!((r.errors.len(), r.published), (1, 0), "{r:?}");
    }
    assert!(mem.erased.lock().unwrap().is_disjoint(&old), "ancienne version intacte");
    assert!(!mem.erased.lock().unwrap().is_empty(), "essais sans suite purgés");

    // Partenaires sans place, DHT revenue : l'ancien catalogue est republié.
    *mem.dht_down.lock().unwrap() = false;
    mem.accept(0);
    let t = due.max(1_200 + 5 * GRACE);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), t).await;
    assert_eq!((r.errors.len(), r.published), (1, 1), "{r:?}");
    assert!(user(&st).pointer == pointer && user(&st).dirty);
    assert!(mem.erased.lock().unwrap().is_disjoint(&old));

    // Nouvelle version publiée : purge après le délai de grâce seulement.
    mem.accept(usize::MAX);
    let r = run_cycle(&service, &mut st, &mem, &cfg(), t + 10).await;
    assert_eq!((r.errors.len(), r.published), (0, 1), "{r:?}");
    assert_ne!(user(&st).pointer, pointer);
    run_cycle(&service, &mut st, &mem, &cfg(), t + 9 + GRACE).await;
    assert!(mem.erased.lock().unwrap().is_disjoint(&old), "grâce en cours");
    run_cycle(&service, &mut st, &mem, &cfg(), t + 10 + GRACE).await;
    assert!(mem.erased.lock().unwrap().is_superset(&old), "orphelins purgés");
    let mut live = hashes(&user(&st).stripes[0]);
    live.extend(user(&st).index.iter().flat_map(hashes));
    assert!(mem.erased.lock().unwrap().is_disjoint(&live), "version courante intacte");
}

/// Plus aucune donnée : rien à protéger, les fragments sont purgés.
#[tokio::test]
async fn nothing_is_held_once_the_user_has_no_data_left() {
    let (service, mem) = node();
    let mut st = DispersalState::default();
    let held = Retired { at: 0, hash: hex::encode([1; 32]), partner: hex::encode(mem.seeds.keys().next().unwrap()), held: true };
    st.users.insert(hex::encode(pk(&USER)), UserDispersal { retired: vec![held], dirty: true, ..Default::default() });
    run_cycle(&service, &mut st, &mem, &cfg(), GRACE).await;
    assert!(mem.erased.lock().unwrap().contains(&[1; 32]) && user(&st).retired.is_empty());
}

/// Arrêt en cours de dispersion : l'état relu reprend où il en était, les
/// stripes confirmés ne sont pas renvoyés ; blocs déjà connus ignorés.
#[tokio::test]
async fn a_restart_resumes_without_dispersing_twice() {
    let (service, mem) = node();
    let mut st = DispersalState::default();
    put(&service, 0..6);
    mem.accept(2 * N);
    run_cycle(&service, &mut st, &mem, &cfg(), 1_000).await;
    assert_eq!(user(&st).stripes.len(), 2);

    let mut again: DispersalState = serde_json::from_slice(&serde_json::to_vec(&st).unwrap()).unwrap();
    assert_eq!(again, st);
    assert_eq!(reconcile(&service, &mut again, 1_010), 0, "tous les blocs sont connus");
    put(&service, 0..6);
    mem.accept(usize::MAX);
    let r = run_cycle(&service, &mut again, &mem, &cfg(), 1_010).await;
    assert_eq!((r.stripes_dispersed, r.published, mem.asked()), (1, 1, 2 * N), "troisième stripe et racine");
    let ids: BTreeMap<&String, ()> = user(&again).stripes.iter().map(|s| (&s.id, ())).collect();
    assert_eq!((ids.len(), user(&again).pending.len()), (3, 0));
}
