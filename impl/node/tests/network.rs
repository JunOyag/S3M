//! Réseaux mainnet et testnet hermétiques (`network.reseaux`), partie node :
//! transport (prologue Noise, protocoles), stockage local par réseau.

use std::sync::Arc;
use std::time::Duration;

use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use s3m_node::exchange::NodeService;
use s3m_node::net::{start, NetConfig, NodeNet, RelayLimits, IDENTIFY_DEADLINE};
use s3m_protocol::exchange::{Body, Request, Response};
use s3m_protocol::network::Network;

fn config(seed: u8, network: Network) -> NetConfig {
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    NetConfig {
        network,
        node_seed: [seed; 32],
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock,
        service: Arc::new(s3m_node::service_lock::ServiceLock::new(NodeService::new([seed; 32]))),
        upnp: false,
        relay_server: false,
        relay_limits: RelayLimits::default(),
        relays: vec![],
        force_relay: false,
        external: vec![],
        records_file: None,
        assume_listen_public: true,
        mdns: false,
    }
}

async fn node(seed: u8, network: Network) -> NodeNet {
    start(config(seed, network)).await.unwrap()
}

fn probe() -> Request {
    Request {
        credential: None,
        body: Body::Probe { nonce: vec![9; 16] },
    }
}

async fn reaches(from: &NodeNet, addr: &Multiaddr) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(10), from.blocks.request(addr.clone(), probe())).await,
        Ok(Ok(Response::ProbeReply { .. }))
    )
}

/// Adresse QUIC de `n` (le port UDP n'est pas celui de TCP : tous deux tirés
/// par le système).
async fn quic(n: &NodeNet) -> Multiaddr {
    for _ in 0..50 {
        let a = n.nat.lock().unwrap().listen.iter().find(|a| a.contains("/quic-v1")).cloned();
        if let Some(a) = a {
            return a.parse::<Multiaddr>().unwrap().with(Protocol::P2p(n.blocks.peer_id()));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("pas d'écoute QUIC : {:?}", n.nat.lock().unwrap());
}

/// Invariants 2 et 3 : un Nœud testnet ne parle pas à un Nœud mainnet, ni en
/// TCP (poignée de main Noise refusée), ni en QUIC (aucun protocole commun) ;
/// deux Nœuds du même réseau se parlent.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_of_different_networks_cannot_talk() {
    let main_a = node(0x81, Network::Mainnet).await;
    let main_b = node(0x82, Network::Mainnet).await;
    let test_c = node(0x83, Network::Testnet).await;
    let a_addr = main_a.blocks.listen_addr().await.unwrap();
    assert!(reaches(&main_b, &a_addr).await, "même réseau, TCP");
    assert!(!reaches(&test_c, &a_addr).await, "testnet → mainnet, TCP");
    // Nœuds neufs : sans connexion TCP déjà ouverte, QUIC est réellement pris.
    let a_quic = quic(&main_a).await;
    let main_d = node(0x85, Network::Mainnet).await;
    let test_e = node(0x86, Network::Testnet).await;
    assert!(reaches(&main_d, &a_quic).await, "même réseau, QUIC");
    assert!(!reaches(&test_e, &a_quic).await, "testnet → mainnet, QUIC");
}

/// Invariant 6 : données d'un réseau, Nœud lancé sur l'autre : refus.
#[test]
fn data_of_the_other_network_is_refused() {
    use s3m_node::daemon::check_network;
    let dir = std::env::temp_dir().join(format!("s3m-net-marker-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    check_network(&dir, Network::Testnet).unwrap();
    check_network(&dir, Network::Testnet).unwrap();
    let e = check_network(&dir, Network::Mainnet).unwrap_err().to_string();
    assert!(e.contains("--net testnet"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Dossiers de données et volumes propres au réseau.
#[test]
fn data_and_volumes_live_in_a_folder_per_network() {
    let raw = serde_json::json!({
        "seed_file": "node.seed", "identity_index": 0, "data_dir": "data",
        "volumes": [{ "volume_id": 1, "mount_path": "vol", "max_capacity_bytes": 1, "draining": false }]
    });
    let c: s3m_node::daemon::Config = serde_json::from_value(raw).unwrap();
    assert!(c.trusted_bootstrap, "liste de confiance par défaut");
    let t = c.clone().for_network(Network::Testnet);
    assert_eq!(t.data_dir, std::path::Path::new("data").join("testnet"));
    assert_eq!(t.volumes[0].mount_path, std::path::Path::new("vol").join("testnet"));
    let m = c.for_network(Network::Mainnet);
    assert_eq!(m.data_dir, std::path::Path::new("data").join("mainnet"));
}

/// Listes d'amorçage en dur : multiaddrs valides terminées par un `PeerId`
/// (une adresse invalide empêcherait le Nœud de démarrer).
#[test]
fn trusted_bootstrap_addresses_are_valid_multiaddrs_with_a_peer_id() {
    for n in Network::ALL {
        for a in s3m_protocol::network::bootstrap(n) {
            let m: Multiaddr = a.parse().unwrap_or_else(|e| panic!("{n} : {a} : {e}"));
            assert!(matches!(m.iter().last(), Some(Protocol::P2p(_))), "{n} : {a}");
        }
    }
}

/// Un pair joint en QUIC sans jamais présenter d'Identify peut obtenir une
/// réservation de relais (limite connue, `network.reseaux`), mais sa connexion
/// est fermée à l'échéance, et la réservation avec elle.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_without_identify_is_cut_at_the_deadline_with_its_reservation() {
    use futures::StreamExt;
    use libp2p::{noise, relay, swarm::SwarmEvent, yamux};
    let mut c = config(0x84, Network::Mainnet);
    c.relay_server = true;
    let n = start(c).await.unwrap();
    let addr = quic(&n).await;
    let mut sw = libp2p::SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_quic()
        .with_relay_client(noise::Config::new, yamux::Config::default)
        .unwrap()
        .with_behaviour(|_, relay| relay)
        .unwrap()
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    sw.dial(addr.clone()).unwrap();
    let (mut since, mut reserved) = (std::time::Instant::now(), false);
    // Contrôle toutes les 2 s : au plus tard 12 s, et la marge d'une machine chargée.
    let limit = IDENTIFY_DEADLINE + Duration::from_secs(10);
    let cut = tokio::time::timeout(limit, async {
        loop {
            match sw.select_next_some().await {
                SwarmEvent::ConnectionEstablished { .. } => {
                    since = std::time::Instant::now();
                    sw.listen_on(addr.clone().with(Protocol::P2pCircuit)).unwrap();
                }
                SwarmEvent::Behaviour(relay::client::Event::ReservationReqAccepted { .. }) => reserved = true,
                SwarmEvent::ConnectionClosed { .. } => return since.elapsed(),
                _ => {}
            }
        }
    })
    .await
    .expect("connexion sans Identify gardée au-delà de l'échéance");
    assert!(reserved, "sans réservation, rien ne prouve qu'elle est coupée : limite connue levée ? mettre à jour reseaux.md");
    assert!(cut >= IDENTIFY_DEADLINE - Duration::from_secs(1), "coupée trop tôt pour un pair lent : {cut:?}");
}
