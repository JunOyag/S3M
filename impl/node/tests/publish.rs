//! Publication de l'entrée DHT Node (`network.dht-directory`).

use std::sync::{Arc, Mutex};

use s3m_core::vdf::VdfProof;
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_node::publish::*;
use s3m_protocol::entries::{encode_proof, node_identity};
use s3m_protocol::fb::dht as fb;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn node_entry_is_published_cached_proof_reused_and_republished_on_schedule() {
    let seed = [0x10; 32];
    let pub_node = pk(&seed);
    let want = node_identity(&seed).unwrap();
    let dht = DhtNode::start(DhtConfig {
        node_seed: seed,
        listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap: vec![],
        vdf: Arc::new(move |id, _| Ok(*id == want)),
        clock: Arc::new(|| 1_000),
    })
    .await
    .unwrap();

    // Preuve déjà en cache : aucun calcul.
    let dir = std::env::temp_dir().join(format!("p2p-publish-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cache = dir.join("vdf_proof.bin");
    let fake = VdfProof {
        y: vec![1; 100],
        pi: vec![2; 100],
    };
    std::fs::write(&cache, encode_proof(&fake)).unwrap();
    let proof = ensure_node_proof(&cache, &pub_node).await.unwrap();
    assert_eq!(proof.y, fake.y);

    let state = Mutex::new(NodeEntryState::default());
    let addr = ("203.0.113.9".to_string(), 4002);
    publish_if_due(
        &dht,
        &seed,
        &pub_node,
        &[7; 32],
        addr.clone(),
        &proof,
        None,
        &state,
        1_000,
    )
    .await;
    let s = state.lock().unwrap().clone();
    assert_eq!(s.published_at, Some(1_000), "{:?}", s.last_error);
    assert!(s.next_republish > 1_000);

    let env = dht.get(pub_node.to_vec()).await.unwrap().unwrap();
    let e = flatbuffers::root::<fb::DhtEnvelope>(&env).unwrap();
    let n = fb::root_as_node_entry(e.payload().unwrap().bytes()).unwrap();
    assert_eq!((n.ip(), n.port()), (Some("203.0.113.9"), 4002));

    // Pas due : rien ; nouvelle adresse : republication.
    publish_if_due(
        &dht, &seed, &pub_node, &[7; 32], addr, &proof, None, &state, 1_001,
    )
    .await;
    assert_eq!(state.lock().unwrap().published_at, Some(1_000));
    publish_if_due(
        &dht,
        &seed,
        &pub_node,
        &[7; 32],
        ("203.0.113.10".into(), 4002),
        &proof,
        None,
        &state,
        1_002,
    )
    .await;
    assert_eq!(state.lock().unwrap().published_at, Some(1_002));

    // Configuration changée : republiée, lisible par ce Nœud seulement
    // (`deploiement.configuration-noeud#publication`).
    let c = s3m_protocol::node_config::NodeConfig { settings_json: r#"{"history_days":12}"#.into(), updated_at: 1_003, ..Default::default() };
    state.lock().unwrap().config = Some(c.clone());
    let addr = || ("203.0.113.10".to_string(), 4002);
    publish_if_due(&dht, &seed, &pub_node, &[7; 32], addr(), &proof, None, &state, 1_003).await;
    assert_eq!(state.lock().unwrap().published_at, Some(1_003));
    let env = dht.get(pub_node.to_vec()).await.unwrap().unwrap();
    assert_eq!(s3m_protocol::node_config::open_node_entry_config(&seed, &env).unwrap(), Some(c));
    assert!(!env.windows(12).any(|w| w == b"history_days"));
    publish_if_due(&dht, &seed, &pub_node, &[7; 32], addr(), &proof, None, &state, 1_004).await;
    assert_eq!(state.lock().unwrap().published_at, Some(1_003), "inchangée : rien à publier");
}

/// Nœud de remplacement (`securite.incidents-compromissions
/// #annonce-remplacement`) : pointeur signé par la clé de secours, publié
/// dans l'entrée de l'ancien Nœud ; `seq` croissant, retrait possible.
#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_node_is_published_replaced_and_withdrawn() {
    use s3m_node::exchange::successor_from_node_entry;
    use s3m_node::incidents::{node_identity as identity, Replacement};
    let me = identity(&[3; 64], 0).unwrap();
    let (pub_node, recovery) = (pk(&me.node_seed), s3m_protocol::dht::signer_id(&me.recovery_seed));
    let want = node_identity(&me.node_seed).unwrap();
    let dht = DhtNode::start(DhtConfig {
        node_seed: me.node_seed,
        listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap: vec![],
        vdf: Arc::new(move |id, _| Ok(*id == want)),
        clock: Arc::new(|| 1_000),
    })
    .await
    .unwrap();
    let dir = std::env::temp_dir().join(format!("p2p-replacement-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let proof = VdfProof { y: vec![1; 100], pi: vec![2; 100] };
    let state = Mutex::new(NodeEntryState::default());
    let (b, c) = ([8u8; 32], [9u8; 32]);
    for (i, (to, seq)) in [(None, 0), (Some(b), 1), (Some(c), 2), (None, 3), (Some(b), 4)].into_iter().enumerate() {
        let now = 1_000 + i as u64;
        if i > 0 {
            assert_eq!(Replacement::announce(&dir, &me.recovery_seed, &pub_node, to.as_ref(), now).unwrap().seq, seq);
        }
        state.lock().unwrap().replacement = Replacement::load(&dir).bytes();
        publish_if_due(&dht, &me.node_seed, &pub_node, &recovery, ("203.0.113.9".into(), 4002), &proof, None, &state, now).await;
        assert_eq!(state.lock().unwrap().published_at, Some(now), "republiée sans attendre l'échéance");
        let env = dht.get(pub_node.to_vec()).await.unwrap().unwrap();
        assert_eq!(successor_from_node_entry(&env, &pub_node), to);
    }
    // Signé par une autre clé (celle du Nœud, compromise) : ignoré.
    Replacement::announce(&dir, &me.node_seed, &pub_node, Some(&c), 1_010).unwrap();
    state.lock().unwrap().replacement = Replacement::load(&dir).bytes();
    publish_if_due(&dht, &me.node_seed, &pub_node, &recovery, ("203.0.113.9".into(), 4002), &proof, None, &state, 1_010).await;
    let env = dht.get(pub_node.to_vec()).await.unwrap().unwrap();
    assert_eq!(successor_from_node_entry(&env, &pub_node), None);
    let _ = std::fs::remove_dir_all(&dir);
}
