//! Connecteur neuf (`network.bootstrap#reseau-local`, `network.reseaux`) :
//! l'assistant détecte sur le réseau local un Nœud sous identité temporaire
//! du **même** réseau S3m, jamais celui de l'autre réseau (poignée de main
//! Noise et protocole d'administration propres au réseau).
//!
//! Seul test de ce fichier : il change le réseau du processus.

use std::time::Duration;

use s3m_connector::lan::{node_id_of, scan, FoundNode};
use s3m_node::admin::{serve, AdminServer, Mode};
use s3m_node::local_http::Switch;
use s3m_protocol::network::{set_current, Network};

async fn temporary_node(n: Network) -> ([u8; 32], AdminServer) {
    set_current(n);
    let key = libp2p::identity::Keypair::generate_ed25519();
    let id = node_id_of(&key.public().to_peer_id()).unwrap();
    let switch = Switch::new();
    let server = serve(
        key,
        "/ip4/0.0.0.0/tcp/0",
        true,
        Mode::Setup { code: "ABCD2345".into() },
        switch.status_fn(),
        switch.action_fn(),
        None,
    )
    .await
    .unwrap();
    (id, server)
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
    let (test_id, _t) = temporary_node(Network::Testnet).await;
    let (main_id, _m) = temporary_node(Network::Mainnet).await;

    let on_testnet = found(Network::Testnet, test_id).await;
    let t = on_testnet.iter().find(|f| f.node_id == test_id);
    assert!(t.is_some_and(|f| f.to_configure), "Nœud temporaire testnet : {on_testnet:?}");
    assert!(!on_testnet.iter().any(|f| f.node_id == main_id), "Nœud mainnet vu sur testnet");

    let on_mainnet = found(Network::Mainnet, main_id).await;
    let m = on_mainnet.iter().find(|f| f.node_id == main_id);
    assert!(m.is_some_and(|f| f.to_configure), "Nœud temporaire mainnet : {on_mainnet:?}");
    assert!(!on_mainnet.iter().any(|f| f.node_id == test_id), "Nœud testnet vu sur mainnet");
    set_current(Network::Mainnet);
}
