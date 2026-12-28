//! Migration vers un nouveau Nœud (`protocols.migration-noeud`, partie
//! node) : contrôles de l'ancien Nœud (autorisation, gel, départ), suivi du
//! nouveau, puis transfert réel sur TCP local — direct depuis l'ancien Nœud,
//! ou reconstruction depuis la parité chez ses partenaires s'il est
//! injoignable.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use s3m_core::k_attach::derive_k_attach_as_node;
use s3m_core::k_dispersal::derive_k_dispersal_content;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::chunk_store::Space;
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_node::dispersal_engine::*;
use s3m_node::exchange::{BlockServer, NodeService, PartnerState, UserAccount};
use s3m_node::recovery::Net;
use s3m_node::service_lock::ServiceLock;
use s3m_protocol::exchange::*;
use s3m_protocol::migration::{self as pm, Notice, State};

const OLD: [u8; 32] = [0x10; 32];
const NEW: [u8; 32] = [0x30; 32];
const OTHER: [u8; 32] = [0x31; 32];
const USER: [u8; 32] = [0x40; 32];
const DEVICE: [u8; 32] = [0x50; 32];
const SALT: [u8; 16] = [7; 16];
const NEW_SALT: [u8; 16] = [8; 16];
const MID: [u8; 16] = [9; 16];
const NOW: u64 = 1_000;

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

/// Compte de `USER` chez l'ancien Nœud (`SALT`) ou le nouveau (`NEW_SALT`).
fn account(salt: &[u8]) -> UserAccount {
    let node = if salt == SALT { &OLD } else { &NEW };
    UserAccount { salt: attach::attachment(&USER, node, salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] }
}

fn user_req(node: &[u8; 32], salt: &[u8], body: Body) -> Request {
    let k = attach::k_attach(&USER, node, salt);
    Request {
        credential: Some(Credential::User {
            user_id: pk(&USER).to_vec(),
            proof: connector_proof(&k, b"c", b"n").to_vec(),
        }),
        body,
    }
}

fn call(s: &mut NodeService, node: &[u8; 32], salt: &[u8], body: Body, now: u64) -> Response {
    s.handle(b"c", None, b"n", user_req(node, salt, body), now)
}

fn grant() -> pm::SignedGrant {
    pm::issue_grant(&USER, &pk(&OLD), &pk(&NEW), &MID, NOW, pm::GRANT_MAX_S)
}

fn notice() -> Vec<u8> {
    pm::sign_notice(
        &USER,
        &Notice {
            user_id: pk(&USER),
            old_node_id: pk(&OLD),
            new_node_id: pk(&NEW),
            new_node_addrs: vec!["/ip4/127.0.0.1/tcp/4001".into()],
            new_salt: NEW_SALT,
            migration_id: MID,
            frozen_at: NOW,
        },
    )
}

fn migration_read(s: &mut NodeService, requester: &[u8; 32], g: &pm::SignedGrant, body: Body, now: u64) -> Response {
    s.handle(
        b"x",
        Some(pk(requester)),
        b"n",
        Request { credential: Some(Credential::Migration(g.clone())), body },
        now,
    )
}

fn block(seed: u8) -> Vec<u8> {
    (0..65_536u32).map(|i| (i as u8).wrapping_mul(seed).wrapping_add(seed)).collect()
}

#[test]
fn old_node_serves_the_users_blocks_to_the_new_node_only_and_read_only() {
    let mut s = NodeService::new(OLD);
    s.users.insert(pk(&USER), account(&SALT));
    let data = vec![3u8; 100];
    let h = s.put_user_block(&pk(&USER), &data).unwrap();
    let g = grant();
    let list = Body::ListBlocks { after: vec![], limit: 100 };
    assert_eq!(
        migration_read(&mut s, &NEW, &g, list.clone(), NOW + 1),
        Response::BlockList { hashes: h.to_vec(), more: false }
    );
    assert_eq!(
        migration_read(&mut s, &NEW, &g, Body::GetBlock { hash: h.to_vec() }, NOW + 1),
        Response::BlockData(data.clone())
    );
    // Autorisation interceptée : inutile à tout autre pair.
    assert_eq!(
        migration_read(&mut s, &OTHER, &g, list.clone(), NOW + 1),
        Response::Failure(Refusal::Unauthorized)
    );
    // Lecture seule : aucune écriture sous cette autorisation.
    for body in [
        Body::PutBlock { data: vec![1; 10] },
        Body::ReleaseBlocks { hashes: h.to_vec() },
        Body::CommitRoot { base_root: vec![0; 32], new_root: vec![1; 32], root_seal: vec![] },
    ] {
        assert_eq!(migration_read(&mut s, &NEW, &g, body, NOW + 1), Response::Failure(Refusal::Unauthorized));
    }
    // Expirée : refusée.
    assert_eq!(
        migration_read(&mut s, &NEW, &g, list.clone(), NOW + pm::GRANT_MAX_S),
        Response::Failure(Refusal::Unauthorized)
    );
    // Utilisateur que ce Nœud n'héberge pas.
    let mut other = NodeService::new(OLD);
    assert_eq!(migration_read(&mut other, &NEW, &g, list.clone(), NOW + 1), Response::Failure(Refusal::Unauthorized));
    // Révoquée par l'Utilisateur (`CancelMigration`).
    assert_eq!(
        call(&mut s, &OLD, &SALT, Body::CancelMigration { migration_id: MID.to_vec() }, NOW + 2),
        Response::Ack { freed: 0 }
    );
    assert_eq!(migration_read(&mut s, &NEW, &g, list, NOW + 3), Response::Failure(Refusal::Unauthorized));
}

#[test]
fn migration_reads_are_rate_limited_per_migration() {
    let mut s = NodeService::new(OLD);
    s.users.insert(pk(&USER), account(&SALT));
    let g = grant();
    let list = Body::ListBlocks { after: vec![], limit: 1 };
    let mut limited = false;
    for _ in 0..(RESCUE_BURST + 1) {
        if migration_read(&mut s, &NEW, &g, list.clone(), NOW + 1) == Response::Failure(Refusal::RateLimited) {
            limited = true;
        }
    }
    assert!(limited, "rafale au-delà de {RESCUE_BURST}");
}

#[test]
fn freeze_refuses_writes_with_the_notice_and_cancel_lifts_it() {
    let mut s = NodeService::new(OLD);
    s.users.insert(pk(&USER), account(&SALT));
    let n = notice();
    // Avis signé par un autre que l'Utilisateur : refusé.
    let forged = pm::sign_notice(&DEVICE, &pm::open_notice(&n, &pk(&USER), None).unwrap());
    assert_eq!(
        call(&mut s, &OLD, &SALT, Body::FreezeForMigration { notice: forged }, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    assert_eq!(call(&mut s, &OLD, &SALT, Body::FreezeForMigration { notice: n.clone() }, NOW), Response::Ack { freed: 0 });
    for body in [
        Body::PutBlock { data: vec![1; 10] },
        Body::CommitRoot { base_root: vec![0; 32], new_root: vec![1; 32], root_seal: vec![] },
        Body::ReleaseBlocks { hashes: vec![2; 32] },
    ] {
        assert_eq!(call(&mut s, &OLD, &SALT, body, NOW + 1), Response::Migrated { notice: n.clone() });
    }
    // Lecture toujours servie au nouveau Nœud.
    assert!(matches!(
        migration_read(&mut s, &NEW, &grant(), Body::ListBlocks { after: vec![], limit: 10 }, NOW + 1),
        Response::BlockList { .. }
    ));
    // Annulation : gel levé, écritures acceptées.
    call(&mut s, &OLD, &SALT, Body::CancelMigration { migration_id: MID.to_vec() }, NOW + 2);
    assert!(matches!(call(&mut s, &OLD, &SALT, Body::PutBlock { data: vec![1; 10] }, NOW + 3), Response::Stored(_)));
}

#[test]
fn concluded_migration_answers_the_users_devices_with_the_notice_for_six_months() {
    let mut s = NodeService::new(OLD);
    s.users.insert(pk(&USER), account(&SALT));
    s.put_user_block(&pk(&USER), &[4u8; 100]).unwrap();
    // Sans gel préalable : refusée.
    assert_eq!(
        call(&mut s, &OLD, &SALT, Body::ConcludeMigration { migration_id: MID.to_vec() }, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    let n = notice();
    call(&mut s, &OLD, &SALT, Body::FreezeForMigration { notice: n.clone() }, NOW);
    assert_eq!(
        call(&mut s, &OLD, &SALT, Body::ConcludeMigration { migration_id: [1; 16].to_vec() }, NOW),
        Response::Failure(Refusal::Unauthorized),
        "autre migration"
    );
    assert_eq!(
        call(&mut s, &OLD, &SALT, Body::ConcludeMigration { migration_id: MID.to_vec() }, NOW),
        Response::Ack { freed: 1 }
    );
    assert_eq!(s.migrations.forget, vec![hex::encode(pk(&USER))], "compte et blocs à effacer");
    s.users.remove(&pk(&USER)); // effacement fait par le démon
    // Toute requête de l'Utilisateur : l'avis, à ses appareils seulement.
    for body in [Body::ListRoots, Body::GetBlock { hash: vec![0; 32] }, Body::ReadMessages { since_info: 0, since_alert: 0 }] {
        assert_eq!(call(&mut s, &OLD, &SALT, body, NOW + 10), Response::Migrated { notice: n.clone() });
    }
    let mut bad = user_req(&OLD, &SALT, Body::ListRoots);
    if let Some(Credential::User { proof, .. }) = &mut bad.credential {
        proof[0] ^= 1;
    }
    assert_eq!(s.handle(b"c", None, b"n", bad, NOW + 10), Response::Failure(Refusal::Unauthorized));
    // Avis oublié après 6 mois.
    s.migrations.prune(NOW + pm::NOTICE_KEEP_S);
    assert_eq!(call(&mut s, &OLD, &SALT, Body::ListRoots, NOW + pm::NOTICE_KEEP_S), Response::Failure(Refusal::Unauthorized));
}

#[test]
fn new_node_tracks_the_migration_until_the_switch_or_its_cancellation() {
    let mut s = NodeService::new(NEW);
    s.users.insert(pk(&USER), account(&NEW_SALT));
    let g = grant();
    let start = |s: &mut NodeService, g: &pm::SignedGrant, now| {
        call(s, &NEW, &NEW_SALT, Body::StartMigration { grant: g.clone(), old_node_addrs: vec!["/ip4/127.0.0.1/tcp/1".into()] }, now)
    };
    assert_eq!(call(&mut s, &NEW, &NEW_SALT, Body::MigrationStatus, NOW), Response::Failure(Refusal::NotFound));
    // Autorisation d'un autre Utilisateur ou pour un autre Nœud : refusée.
    let foreign = pm::issue_grant(&DEVICE, &pk(&OLD), &pk(&NEW), &MID, NOW, 3_600);
    assert_eq!(start(&mut s, &foreign, NOW), Response::Failure(Refusal::Unauthorized));
    let elsewhere = pm::issue_grant(&USER, &pk(&OLD), &pk(&OTHER), &MID, NOW, 3_600);
    assert_eq!(start(&mut s, &elsewhere, NOW), Response::Failure(Refusal::Unauthorized));
    let Response::MigrationProgress(p) = start(&mut s, &g, NOW) else { panic!() };
    assert_eq!((p.state, p.total, p.needs_handoff), (State::Transferring, 0, false));
    // Autorisation échue sans renouvellement : en pause ; renouvelée : reprise.
    let Response::MigrationProgress(p) = call(&mut s, &NEW, &NEW_SALT, Body::MigrationStatus, NOW + pm::GRANT_MAX_S) else { panic!() };
    assert_eq!(p.state, State::WaitingGrant);
    let renewed = pm::issue_grant(&USER, &pk(&OLD), &pk(&NEW), &MID, NOW + pm::GRANT_MAX_S, pm::GRANT_MAX_S);
    let Response::MigrationProgress(p) = start(&mut s, &renewed, NOW + pm::GRANT_MAX_S) else { panic!() };
    assert_eq!(p.state, State::Transferring);
    // Transmission du catalogue : illisible refusée, valide gardée.
    assert_eq!(
        call(&mut s, &NEW, &NEW_SALT, Body::HandoffDispersal { dispersal_root_pointer: vec![1, 2], k_dispersal_content: vec![0; 32] }, NOW),
        Response::Failure(Refusal::Malformed)
    );
    // Annulation : compte et blocs reçus à libérer.
    let h = s.put_user_block(&pk(&USER), &[5u8; 100]).unwrap();
    assert_eq!(call(&mut s, &NEW, &NEW_SALT, Body::CancelMigration { migration_id: MID.to_vec() }, NOW + 5), Response::Ack { freed: 0 });
    assert!(s.migrations.incoming.is_empty());
    assert_eq!(s.migrations.forget, vec![hex::encode(pk(&USER))]);
    assert!(s.store.get(Space::UserBlock, &h).is_some(), "effacé par le démon");
    // Une migration annulée n'épuise pas le rattachement automatique.
    assert!(s.migrations.cancelled.contains(&hex::encode(pk(&USER))));
    // Nouvel essai avant l'effacement par le démon : le compte et les blocs
    // reçus sont gardés, jamais effacés sous lui.
    let attach = Body::Attach { salt: attach::attachment(&USER, &NEW, &NEW_SALT), sig_pub_user: vec![0; 32], vdf_y: vec![], vdf_pi: vec![], signature: vec![] };
    assert!(matches!(call(&mut s, &NEW, &NEW_SALT, attach, NOW + 6), Response::Attached { .. }));
    assert!(s.migrations.forget.is_empty(), "compte gardé pour le nouvel essai");

    // Bascule : la validation de la racine close la migration entrante.
    let mut s = NodeService::new(NEW);
    s.users.insert(pk(&USER), account(&NEW_SALT));
    start(&mut s, &g, NOW);
    call(&mut s, &NEW, &NEW_SALT, Body::CommitRoot { base_root: vec![0; 32], new_root: vec![0; 32], root_seal: vec![] }, NOW);
    assert_eq!(s.migrations.incoming.len(), 1, "lecture neutre : migration toujours en cours");
    let r = call(&mut s, &NEW, &NEW_SALT, Body::CommitRoot { base_root: vec![0; 32], new_root: vec![6; 32], root_seal: vec![1; 47] }, NOW);
    assert!(matches!(r, Response::RootState { committed: true, .. }), "{r:?}");
    assert!(s.migrations.incoming.is_empty());
}

/// `protocols.migration-noeud#rien-de-recuperable` : ancien Nœud injoignable
/// et reconstruction impossible sans aucun bloc obtenu : échec avec sa
/// raison, jamais « terminé » à 0 bloc ; l'instant du premier échec est
/// gardé tant que l'échec dure, et la migration repart si un partenaire
/// revient. Des blocs déjà obtenus laissent la bascule vérifier le reste.
#[test]
fn nothing_recoverable_is_a_failure_with_its_reason_never_an_empty_completion() {
    use s3m_node::migration::Incoming;
    use s3m_protocol::migration::Failure;
    let mut m = Incoming {
        expires_at: NOW + pm::GRANT_MAX_S,
        passes: 1,
        old_unreachable: true,
        rebuild_done: true,
        rebuild_failed: true,
        ..Default::default()
    };
    m.note_failure(NOW);
    let p = m.progress(NOW);
    assert_eq!((p.state, p.failure, p.failing_since, p.total), (State::Failed, Failure::NothingRecoverable, NOW, 0));
    // Échec qui dure : premier instant gardé.
    m.passes += 1;
    m.note_failure(NOW + 60);
    assert_eq!(m.progress(NOW + 60).failing_since, NOW);
    // Un partenaire revient, rien à reconstruire (Utilisateur sans fichier) :
    // terminé, échec oublié.
    m.rebuild_failed = false;
    m.note_failure(NOW + 120);
    let p = m.progress(NOW + 120);
    assert_eq!((p.state, p.failure, p.failing_since), (State::Complete, Failure::None, 0));
    // Blocs déjà reçus de l'ancien Nœud avant sa disparition : pas « rien de
    // récupérable », la bascule vérifie ce qui manque.
    m.rebuild_failed = true;
    m.from_old_node = 10;
    m.note_failure(NOW + 180);
    assert_eq!(m.progress(NOW + 180).failure, Failure::None);
    // Blocs précis introuvables partout : échec, raison « blocs manquants ».
    m.missing = 3;
    m.note_failure(NOW + 240);
    let p = m.progress(NOW + 240);
    assert_eq!((p.state, p.failure, p.failing_since), (State::Failed, Failure::BlocksMissing, NOW + 240));
}

type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

async fn dht(seed: [u8; 32], bootstrap: Vec<libp2p::Multiaddr>, clock: &Clock) -> DhtNode {
    DhtNode::start(DhtConfig {
        node_seed: seed,
        listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap,
        vdf: Arc::new(|_, _| Ok(true)),
        clock: clock.clone(),
    })
    .await
    .unwrap()
}

fn progress(s: &ServiceLock<NodeService>, now: u64) -> pm::Progress {
    s.lock().unwrap().migrations.incoming[&hex::encode(pk(&USER))].progress(now)
}

/// Bout en bout : l'ancien Nœud a dispersé sa parité chez quatre
/// partenaires. Le nouveau Nœud reçoit tout de l'ancien joignable ; un
/// second, face à un ancien Nœud injoignable, demande la transmission puis
/// reconstruit chaque bloc depuis la parité, sous la délégation de secours.
#[allow(clippy::await_holding_lock)]
#[tokio::test(flavor = "multi_thread")]
async fn new_node_gets_every_block_directly_or_rebuilds_it_from_parity() {
    let cfg = EngineConfig { k: 2, coef: 2, idle_timeout_s: 100, grace_s: 0, min_confirmations: 0, publish_interval_s: 0 };
    let clock: Clock = Arc::new(|| NOW);
    let listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let boot = dht([0x99; 32], vec![], &clock).await;
    let boot_addr = boot.listen_addr().await.unwrap();

    // Ancien Nœud, ses partenaires et les blocs de l'Utilisateur dispersés.
    let mut partner_servers = Vec::new();
    let mut addrs = HashMap::new();
    let mut old = NodeService::new(OLD);
    for i in 0..4u8 {
        let seed = [0x60 + i; 32];
        let mut ps = NodeService::new(seed);
        ps.partners.insert(
            pk(&OLD),
            PartnerState {
                ledger: s3m_node::tombstones::PartnerLedger { hosted_for_partner: 1_000, ..Default::default() },
                ..Default::default()
            },
        );
        let s = BlockServer::start(seed, listen.clone(), Arc::new(ServiceLock::new(ps)), clock.clone()).await.unwrap();
        addrs.insert(pk(&seed), s.listen_addr().await.unwrap().to_string());
        old.partners.insert(pk(&seed), PartnerState { last_seen: 500 + i as u64, ..Default::default() });
        partner_servers.push(s);
    }
    old.users.insert(pk(&USER), account(&SALT));
    let old = Arc::new(ServiceLock::new(old));
    let originals = [block(1), block(2), block(3)];
    for b in &originals {
        old.lock().unwrap().put_user_block(&pk(&USER), b).unwrap();
    }
    let old_server = Arc::new(BlockServer::start(OLD, listen.clone(), old.clone(), clock.clone()).await.unwrap());
    let old_addr = old_server.listen_addr().await.unwrap().to_string();
    let fabric = NetFabric {
        server: old_server.clone(),
        dht: Arc::new(dht(OLD, vec![boot_addr.clone()], &clock).await),
        service: old.clone(),
        addrs: Arc::new(Mutex::new(addrs.clone())),
        excluded: Default::default(),
    };
    let mut state = DispersalState::default();
    run_cycle(&old, &mut state, &fabric, &cfg, NOW).await;
    let r = run_cycle(&old, &mut state, &fabric, &cfg, NOW + 200).await;
    assert!(r.errors.is_empty(), "{r:?}");
    let pointer = hex::decode(state.users[&hex::encode(pk(&USER))].pointer.as_ref().unwrap()).unwrap();

    // 1. Ancien Nœud joignable : transfert direct.
    let new = Arc::new(ServiceLock::new(NodeService::new(NEW)));
    new.lock().unwrap().users.insert(pk(&USER), account(&NEW_SALT));
    let new_server = BlockServer::start(NEW, listen.clone(), new.clone(), clock.clone()).await.unwrap();
    let new_dht = dht(NEW, vec![boot_addr.clone()], &clock).await;
    let found = Mutex::new(HashMap::new());
    let net = Net { server: &new_server, dht: &new_dht, cfg: &cfg, addrs: &found };
    let r = call(&mut new.lock().unwrap(), &NEW, &NEW_SALT, Body::StartMigration { grant: grant(), old_node_addrs: vec![old_addr] }, NOW);
    assert!(matches!(r, Response::MigrationProgress(_)), "{r:?}");
    let (_, t) = s3m_node::migration::tick(&new, &net, NOW + 1).await;
    assert_eq!((t.ok, t.failed, t.error), (1, 0, None));
    let (_, t) = s3m_node::migration::tick(&new, &net, NOW + 1).await;
    assert_eq!((t.ok, t.failed), (0, 0), "rien de neuf : passage sans travail");
    let p = progress(&new, NOW + 1);
    assert_eq!((p.state, p.total, p.from_old_node, p.rebuilt, p.missing), (State::Complete, 3, 3, 0, 0), "{p:?}");
    {
        let s = new.lock().unwrap();
        for b in &originals {
            let h = hash_sha256(b);
            assert_eq!(s.store.get(Space::UserBlock, &h).map(|x| x.0), Some(pk(&USER)));
            assert!(s.dispersal_queue.contains(&(pk(&USER), h)), "à disperser chez ses propres partenaires");
        }
        assert_eq!(s.users[&pk(&USER)].used_bytes, 3 * 65_536);
    }
    // Rien n'a bougé chez l'ancien Nœud.
    assert_eq!(old.lock().unwrap().list_user_blocks(&pk(&USER), &[], 10).0.len(), 3);

    // 2. Ancien Nœud injoignable : transmission demandée, puis reconstruction.
    let second = Arc::new(ServiceLock::new(NodeService::new(NEW)));
    second.lock().unwrap().users.insert(pk(&USER), account(&NEW_SALT));
    let second_server = BlockServer::start(NEW, listen, second.clone(), clock.clone()).await.unwrap();
    let found = Mutex::new(HashMap::new());
    let net = Net { server: &second_server, dht: &new_dht, cfg: &cfg, addrs: &found };
    let lost = "/ip4/127.0.0.1/tcp/1".to_string();
    call(&mut second.lock().unwrap(), &NEW, &NEW_SALT, Body::StartMigration { grant: grant(), old_node_addrs: vec![lost] }, NOW);
    let (_, t) = s3m_node::migration::tick(&second, &net, NOW + 1).await;
    assert!(t.failed == 1 && t.error.is_some(), "ancien Nœud injoignable : un échec");
    let p = progress(&second, NOW + 1);
    assert!(p.needs_handoff && p.state == State::Transferring, "{p:?}");
    // Le Connecteur transmet le catalogue et sa délégation de secours.
    let k_attach = derive_k_attach_as_node(&OLD, &pk(&USER), &attach::attachment(&USER, &OLD, &SALT)).unwrap();
    let kdc = derive_k_dispersal_content(&k_attach).unwrap();
    let g = issue_grant(&OLD, &s3m_protocol::dht::signer_id(&DEVICE), NOW, &[]);
    let d = delegate(&DEVICE, g, &pk(&NEW), NOW + 86_400);
    {
        let mut s = second.lock().unwrap();
        assert_eq!(call(&mut s, &NEW, &NEW_SALT, Body::Delegate(d), NOW), Response::Ack { freed: 0 });
        let r = call(
            &mut s,
            &NEW,
            &NEW_SALT,
            Body::HandoffDispersal { dispersal_root_pointer: pointer, k_dispersal_content: kdc.to_vec() },
            NOW,
        );
        assert_eq!(r, Response::Ack { freed: 0 });
        assert!(!s.migrations.incoming[&hex::encode(pk(&USER))].progress(NOW).needs_handoff);
    }
    s3m_node::migration::tick(&second, &net, NOW + 2).await;
    let p = progress(&second, NOW + 2);
    assert_eq!((p.state, p.total, p.from_old_node, p.rebuilt, p.missing), (State::Complete, 3, 0, 3, 0), "{p:?}");
    let s = second.lock().unwrap();
    for b in &originals {
        let (o, data) = s.store.get(Space::UserBlock, &hash_sha256(b)).unwrap();
        assert_eq!((o, &data), (pk(&USER), b));
        assert!(s.dispersal_queue.contains(&(pk(&USER), hash_sha256(b))));
    }
    drop(s);
    drop(partner_servers);
}
