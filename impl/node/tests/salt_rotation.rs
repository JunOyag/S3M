//! Rotation du sel d'attachement (`securite.rotation-attachement`, partie
//! node) : un Nœud et sept partenaires réels sur TCP local.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use s3m_core::k_attach::derive_k_attach_as_node;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::chunk_store::Space;
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_node::dispersal_engine::*;
use s3m_node::exchange::{BlockServer, NodeService, PartnerState, UserAccount};
use s3m_node::salt_rotation::TRANSITION_S;
use s3m_node::service_lock::ServiceLock;
use s3m_node::snapshot_engine::run_snapshot;
use s3m_node::upkeep::*;
use s3m_protocol::dht::dispersal_dht_key;
use s3m_protocol::dispersal::open_dispersal_entry;
use s3m_protocol::exchange::*;

const NODE: [u8; 32] = [0x10; 32];
const USER: [u8; 32] = [0x40; 32];
const SALT: [u8; 16] = [7; 16];
const NEW_SALT: [u8; 16] = [8; 16];
const NOW: u64 = 1_000;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

fn block(seed: u8) -> Vec<u8> {
    (0..65_536u32).map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed)).collect()
}

fn account(salt: &[u8]) -> UserAccount {
    UserAccount { salt: attach::attachment(&USER, &NODE, salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] }
}

fn call(s: &mut NodeService, salt: &[u8], body: Body, now: u64) -> Response {
    let k = attach::k_attach(&USER, &NODE, salt);
    let req = Request {
        credential: Some(Credential::User {
            user_id: pk(&USER).to_vec(),
            proof: connector_proof(&k, b"c", b"n").to_vec(),
        }),
        body,
    };
    s.handle(b"c", None, b"n", req, now)
}

fn rotate(salt: &[u8]) -> Body {
    Body::RotateAttachment { new_salt: attach::attachment(&USER, &NODE, salt) }
}

#[test]
fn new_salt_replaces_the_old_one_which_only_points_to_it_for_thirty_days() {
    let mut s = NodeService::new(NODE);
    s.users.insert(pk(&USER), account(&SALT));
    let b = block(1);
    let h = hash_sha256(&b);
    s.store.put(Space::UserBlock, &pk(&USER), &h, &b).unwrap();
    let get = || Body::GetBlock { hash: h.to_vec() };

    // Sel mal formé, ou identique : refusé.
    assert_eq!(call(&mut s, &SALT, Body::RotateAttachment { new_salt: vec![1; 16] }, NOW), Response::Failure(Refusal::Malformed));
    assert_eq!(call(&mut s, &SALT, rotate(&SALT), NOW), Response::Failure(Refusal::Malformed));
    assert_eq!(call(&mut s, &SALT, rotate(&NEW_SALT), NOW), Response::Ack { freed: 0 });
    assert_eq!(s.users[&pk(&USER)].salt, attach::attachment(&USER, &NODE, &NEW_SALT));
    // Tous les appareils sont prévenus par le Nœud.
    assert!(s.channel.outbox.sent.iter().any(|(m, _)| m.recipient == Some(pk(&USER))), "message aux appareils");

    // Nouveau sel : service normal ; ancien : le sel courant, 30 jours.
    assert_eq!(call(&mut s, &NEW_SALT, get(), NOW), Response::BlockData(b.clone()));
    assert_eq!(
        call(&mut s, &SALT, get(), NOW + 60),
        Response::SaltRotated { new_salt: NEW_SALT.to_vec() }
    );
    assert_eq!(
        call(&mut s, &SALT, get(), NOW + TRANSITION_S - 1),
        Response::SaltRotated { new_salt: NEW_SALT.to_vec() }
    );
    assert_eq!(call(&mut s, &SALT, get(), NOW + TRANSITION_S), Response::Failure(Refusal::Unauthorized));
    // Un ancien sel ne redevient jamais courant.
    assert_eq!(call(&mut s, &NEW_SALT, rotate(&SALT), NOW + 120), Response::Failure(Refusal::Malformed));
    // Une autre identité ne reçoit rien.
    let other = [0x41; 32];
    let k = attach::k_attach(&other, &NODE, &SALT);
    let req = Request {
        credential: Some(Credential::User { user_id: pk(&USER).to_vec(), proof: connector_proof(&k, b"c", b"n").to_vec() }),
        body: get(),
    };
    assert_eq!(s.handle(b"c", None, b"n", req, NOW + 60), Response::Failure(Refusal::Unauthorized));
}

#[tokio::test(flavor = "multi_thread")]
async fn catalogue_is_reissued_and_old_index_purged_only_after_a_snapshot_then_fragments_move() {
    let cfg = EngineConfig { k: 2, coef: 2, idle_timeout_s: 100, grace_s: 0, min_confirmations: 0, publish_interval_s: 0 };
    let ucfg = UpkeepConfig { challenges_per_cycle: 0, analysis_period_s: 1 << 40, available_window_s: 150, scrub_period_s: 1 << 40 };
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();

    let mut partners: HashMap<[u8; 32], Arc<ServiceLock<NodeService>>> = HashMap::new();
    let mut servers = Vec::new();
    let mut addrs = HashMap::new();
    let mut service = NodeService::new(NODE);
    service.partner_policy.filler = false;
    for i in 0..7u8 {
        let seed = [0x60 + i; 32];
        let mut ps = NodeService::new(seed);
        ps.partners.insert(
            pk(&NODE),
            PartnerState {
                ledger: s3m_node::tombstones::PartnerLedger { hosted_for_partner: 1_000, ..Default::default() },
                ..Default::default()
            },
        );
        let ps = Arc::new(ServiceLock::new(ps));
        let s = BlockServer::start(seed, listen.clone(), ps.clone(), clock.clone()).await.unwrap();
        addrs.insert(pk(&seed), s.listen_addr().await.unwrap().to_string());
        service.partners.insert(pk(&seed), PartnerState::default());
        partners.insert(pk(&seed), ps);
        servers.push(s);
    }
    service.users.insert(pk(&USER), account(&SALT));
    let service = Arc::new(ServiceLock::new(service));
    for b in [block(1), block(2)] {
        let mut s = service.lock().unwrap();
        let h = hash_sha256(&b);
        s.store.put(Space::UserBlock, &pk(&USER), &h, &b).unwrap();
        s.dispersal_queue.push((pk(&USER), h));
    }
    let dht = Arc::new(
        DhtNode::start(DhtConfig {
            node_seed: NODE,
            listen: listen.clone(),
            bootstrap: vec![],
            vdf: Arc::new(|_, _| Ok(true)),
            clock: clock.clone(),
        })
        .await
        .unwrap(),
    );
    let fabric = NetFabric {
        server: Arc::new(BlockServer::start(NODE, listen, service.clone(), clock).await.unwrap()),
        dht: dht.clone(),
        service: service.clone(),
        addrs: Arc::new(Mutex::new(addrs)),
        excluded: Default::default(),
    };
    let user = hex::encode(pk(&USER));
    let mut state = DispersalState::default();
    let r = run_cycle(&service, &mut state, &fabric, &cfg, NOW).await;
    assert_eq!((r.stripes_dispersed, r.published), (1, 1), "{r:?}");
    assert!(run_snapshot(&service, &mut state, &fabric, &cfg, NOW).await, "premier snapshot");
    let old_index: Vec<(String, String)> = state.users[&user]
        .index
        .iter()
        .flat_map(|r| r.parity.iter().map(|(_, h, p)| (h.clone(), p.clone())))
        .collect();
    let holds = |h: &str, p: &str| {
        let p: [u8; 32] = hex::decode(p).unwrap().try_into().unwrap();
        let h: [u8; 32] = hex::decode(h).unwrap().try_into().unwrap();
        partners[&p].lock().unwrap().store.get(Space::Fragment, &h).is_some()
    };
    assert!(old_index.iter().all(|(h, p)| holds(h, p)));

    // Rotation : le catalogue est réémis sous la nouvelle clé.
    let t = NOW + 10;
    assert_eq!(call(&mut service.lock().unwrap(), &SALT, rotate(&NEW_SALT), t), Response::Ack { freed: 0 });
    let r = run_cycle(&service, &mut state, &fabric, &cfg, t).await;
    assert_eq!(r.published, 1, "{r:?}");
    let k_new = derive_k_attach_as_node(&NODE, &pk(&USER), &attach::attachment(&USER, &NODE, &NEW_SALT)).unwrap();
    let env = dht.get(dispersal_dht_key(&k_new).to_vec()).await.unwrap().expect("nouvelle entrée");
    open_dispersal_entry(&k_new, &env).expect("lisible sous la nouvelle clé");
    let d = &state.users[&user];
    assert!(!d.rekey_pending && !d.rekey_salt.is_empty());
    assert_eq!(d.exposed.len(), 4, "fragments de parité exposés (k × coef)");

    // Pas de snapshot portant le nouveau sel : l'ancien catalogue reste
    // intact (un Nœud restauré le relirait), aucun fragment déplacé.
    for p in partners.keys() {
        service.lock().unwrap().partners.get_mut(p).unwrap().trust = 1_000;
    }
    let holders: Vec<String> = state.users[&user].stripes[0].parity.iter().map(|(_, _, p)| p.clone()).collect();
    for p in &holders {
        let p: [u8; 32] = hex::decode(p).unwrap().try_into().unwrap();
        service.lock().unwrap().partners.get_mut(&p).unwrap().trust = 10;
    }
    run_cycle(&service, &mut state, &fabric, &cfg, t + 1).await;
    let r = run_upkeep(&service, &mut state, &fabric, &cfg, &ucfg, t + 1).await;
    assert_eq!(r.relocated, 0);
    assert!(old_index.iter().all(|(h, p)| holds(h, p)), "ancien index purgé trop tôt");

    // Snapshot du nouveau sel (après 1 min sans modification) : purge et
    // déplacements permis.
    run_snapshot(&service, &mut state, &fabric, &cfg, t + 2).await;
    assert!(run_snapshot(&service, &mut state, &fabric, &cfg, t + 100).await, "snapshot du nouveau sel");
    assert!(state.users[&user].rekey_salt.is_empty());
    let r = run_cycle(&service, &mut state, &fabric, &cfg, t + 101).await;
    assert!(r.purged > 0, "{r:?}");
    assert!(old_index.iter().all(|(h, p)| !holds(h, p)), "ancien index purgé");

    // Fragments exposés : chez des partenaires plus sûrs, retirés de l'ancien.
    let r = run_upkeep(&service, &mut state, &fabric, &cfg, &ucfg, t + 102).await;
    // Trois partenaires plus sûrs libres pour ce stripe : le quatrième
    // fragment reste en place.
    assert_eq!(r.relocated, 3, "{r:?}");
    let d = &state.users[&user];
    assert!(d.exposed.is_empty());
    let now_held: Vec<String> = d.stripes[0].parity.iter().map(|(_, _, p)| p.clone()).collect();
    assert_eq!(now_held.iter().filter(|p| holders.contains(p)).count(), 1, "{now_held:?}");
    assert!(d.dirty, "catalogue à republier avec les nouveaux emplacements");
    let r = run_cycle(&service, &mut state, &fabric, &cfg, t + 103).await;
    assert_eq!(r.published, 1, "{r:?}");
}
