//! Connecteur neuf (`network.bootstrap#reseau-local`, `network.reseaux`) :
//! l'assistant détecte sur le réseau local un Nœud sous identité temporaire
//! du **même** réseau S3m, jamais celui de l'autre réseau (poignée de main
//! Noise et protocole d'administration propres au réseau).
//!
//! Un Connecteur configuré et en marche cherche lui aussi en permanence et
//! propose de configurer le Nœud trouvé. L'annuaire est joint par la liste
//! de confiance du réseau sélectionné.
//!
//! Seul test de ce fichier : il change le réseau du processus.

use std::time::Duration;

use s3m_connector::daemon::{configure_node, start, status, Config, NodeLink, Shared, DEFAULT_Q_MAX_BYTES};
use s3m_connector::lan::{node_id_of, scan, FoundNode};
use s3m_node::admin::{serve, AdminServer, Mode};
use s3m_node::local_http::Switch;
use s3m_protocol::network::{set_current, Network};

async fn temporary_node(n: Network) -> ([u8; 32], String, AdminServer) {
    set_current(n);
    let key = libp2p::identity::Keypair::generate_ed25519();
    let peer = key.public().to_peer_id();
    let id = node_id_of(&peer).unwrap();
    let switch = Switch::new();
    let server = serve(
        key,
        "/ip4/0.0.0.0/tcp/0",
        false,
        true,
        Mode::Setup { code: "ABCD2345".into() },
        switch.status_fn(),
        switch.action_fn(),
        None,
    )
    .await
    .unwrap();
    (id, peer.to_string(), server)
}

/// Recherche sous le réseau `n`, répétée (une annonce mDNS peut manquer).
async fn found(n: Network, wanted: [u8; 32]) -> Vec<FoundNode> {
    set_current(n);
    let mut last = Vec::new();
    for _ in 0..3 {
        last = scan(Duration::from_secs(4)).await.unwrap();
        if last.iter().any(|f| f.node_id == wanted) {
            break;
        }
    }
    last
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_connector_finds_a_temporary_node_of_its_own_network_only() {
    let (test_id, test_peer, _t) = temporary_node(Network::Testnet).await;
    let (main_id, main_peer, _m) = temporary_node(Network::Mainnet).await;

    let on_testnet = found(Network::Testnet, test_id).await;
    let t = on_testnet.iter().find(|f| f.node_id == test_id);
    assert!(t.is_some_and(|f| f.to_configure), "Nœud temporaire testnet : {on_testnet:?}");
    assert!(!on_testnet.iter().any(|f| f.node_id == main_id), "Nœud mainnet vu sur testnet");

    let on_mainnet = found(Network::Mainnet, main_id).await;
    let m = on_mainnet.iter().find(|f| f.node_id == main_id);
    assert!(m.is_some_and(|f| f.to_configure), "Nœud temporaire mainnet : {on_mainnet:?}");
    assert!(!on_mainnet.iter().any(|f| f.node_id == test_id), "Nœud testnet vu sur mainnet");

    // L'annuaire est joint par la liste de confiance du réseau sélectionné.
    let tmp = std::env::temp_dir().join(format!("s3m-lan-setup-{}", std::process::id()));
    let entry = s3m_connector::find_node::entry_points(&tmp, &[]);
    assert!(entry
        .iter()
        .any(|a| a.to_string() == s3m_protocol::network::bootstrap(Network::Mainnet)[0]));

    // Connecteur configuré et en marche : il cherche en permanence et
    // propose de configurer le Nœud temporaire de son réseau.
    let shared = running_connector(&tmp).await;
    let mut listed = serde_json::Value::Null;
    for _ in 0..30 {
        listed = status(&shared)["nœuds à configurer sur le réseau local"].clone();
        if listed.to_string().contains(&main_peer) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let text = listed.to_string();
    assert!(text.contains(&main_peer), "Nœud mainnet proposé : {text}");
    assert!(!text.contains(&test_peer), "Nœud testnet proposé sur mainnet : {text}");
    assert!(text.contains("configure_node"));
    let mut k = listed.clone();
    s3m_protocol::i18n::keyify(&mut k);
    assert!(s3m_protocol::i18n::french_leftovers(&k).is_empty(), "{k}");
    // Nœud hors de la liste : refusé.
    let v = serde_json::json!({ "adresse": "/ip4/127.0.0.1/tcp/9", "code d'appairage": "ABCD2345" });
    assert!(configure_node(&shared, &v).is_err());
    set_current(Network::Mainnet);
}

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

async fn running_connector(dir: &std::path::Path) -> std::sync::Arc<Shared> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let node = [0x6Cu8; 32];
    let pub_node = ed25519_dalek::SigningKey::from_bytes(&node).verifying_key().to_bytes();
    let peer = libp2p::PeerId::from(libp2p::identity::PublicKey::from(
        libp2p::identity::ed25519::PublicKey::try_from_bytes(&pub_node).unwrap(),
    ));
    let config = Config {
        seed_file: dir.join("user.seed"),
        identity_index: 0,
        data_dir: dir.join("data"),
        node: NodeLink {
            addr: format!("/ip4/127.0.0.1/tcp/9/p2p/{peer}"),
            node_id: hex::encode(pub_node),
            salt: hex::encode([7u8; 16]),
        },
        api_port: 0,
        q_max_bytes: DEFAULT_Q_MAX_BYTES,
        watch_interval_s: 3600,
        mount_point: None,
        access: None,
        folder: None,
        dht_bootstrap: vec![],
        auto_attach: false,
        emergency_write: false,
        n_secours: 4,
        free_after_days: 0,
        always_free: false,
        free_dispersed_only: false,
        keep_offline: vec![],
        cache_dir: None,
        cache_max_bytes: s3m_connector::block_cache::DEFAULT_MAX_BYTES,
        audit: Default::default(),
        source: None,
    };
    start(config, std::sync::Arc::new(|| 1_000_000)).await.unwrap().0
}
