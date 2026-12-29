//! Découverte de Nœuds par le Connecteur (`network.decouverte-noeuds`) :
//! Nœuds de la même adresse IP publique (fournisseurs Kademlia de `ip_key`,
//! vérifiés par l'entrée Node) et 20 plus proches de `pub_user`, sur des
//! Nœuds réels (pile réseau de production, boucle locale).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use libp2p::Multiaddr;
use s3m_connector::dht_directory::{DhtClient, DhtClientConfig};
use s3m_connector::discovery::{entry_publishes_ip, is_public_ip, near, same_ip};
use s3m_connector::exchange::BlockClient;
use s3m_connector::lan::Origin;
use s3m_core::vdf::VdfProof;
use s3m_node::exchange::NodeService;
use s3m_node::net::{start, NetConfig, NodeNet, RelayLimits};
use s3m_protocol::entries::{node_entry_envelope, NodeEntryParams};
use s3m_protocol::network::{ip_key, Network};

const NOW: u64 = 1_800_000_000;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

async fn node(seed: u8, bootstrap: Vec<Multiaddr>) -> NodeNet {
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    start(NetConfig {
        network: Network::Mainnet,
        node_seed: [seed; 32],
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        bootstrap,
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
    })
    .await
    .unwrap()
}

/// Entrée Node publiée sous l'adresse `ip` (TCP direct) et ses adresses.
fn entry(seed: u8, ip: &str, port: u16, addrs: &[String]) -> Vec<u8> {
    let s = [seed; 32];
    node_entry_envelope(
        &s,
        &NodeEntryParams {
            ip,
            port,
            timestamp: NOW,
            proof: &VdfProof { y: vec![1; 100], pi: vec![2; 100] },
            pub_node_recovery: &pk(&s),
            snapshot_pointer: None,
            addrs,
            pub_node_announce: None,
            name: None,
            config_ciphertext: None,
            migration_pointer: None,
        },
        &[seed; 12],
    )
    .unwrap()
}

fn port_of(a: &Multiaddr) -> u16 {
    a.iter()
        .find_map(|p| match p {
            libp2p::multiaddr::Protocol::Tcp(p) => Some(p),
            _ => None,
        })
        .unwrap()
}

#[test]
fn an_entry_publishes_an_ip_only_as_a_direct_address() {
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let relayed = "/ip4/203.0.113.9/tcp/4001/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d/p2p-circuit/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d".to_string();
    assert!(entry_publishes_ip(&entry(0x11, "203.0.113.9", 4001, &[]), &ip));
    assert!(entry_publishes_ip(&entry(0x11, "", 0, &["/ip4/203.0.113.9/udp/4001/quic-v1".into()]), &ip));
    assert!(!entry_publishes_ip(&entry(0x11, "", 0, &[relayed]), &ip), "relais : pas une adresse du Nœud");
    assert!(!entry_publishes_ip(&entry(0x11, "198.51.100.1", 4001, &[]), &ip));
    // IPv6 : une autre machine du même réseau /64 est de la même box.
    let v6: IpAddr = "2001:db8:1:2::9".parse().unwrap();
    assert!(entry_publishes_ip(&entry(0x11, "203.0.113.9", 4001, &["/ip6/2001:db8:1:2:aaaa::1/tcp/4001".into()]), &v6));
    assert!(entry_publishes_ip(&entry(0x11, "2001:db8:1:2::7", 4001, &[]), &v6));
    assert!(!entry_publishes_ip(&entry(0x11, "2001:db8:1:3::7", 4001, &[]), &v6));
    assert!(is_public_ip(&ip));
    for p in ["192.168.1.1", "10.0.0.1", "127.0.0.1", "100.64.0.1", "fe80::1"] {
        assert!(!is_public_ip(&p.parse().unwrap()), "{p}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connector_finds_the_nodes_of_its_ip_and_the_nearest_ones() {
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let key = ip_key(Network::Mainnet, &ip);
    let boot = node(0x91, vec![]).await;
    let boot_addr = boot.dht.listen_addr().await.unwrap();
    let mut nodes = vec![boot];
    for seed in [0x92u8, 0x93] {
        nodes.push(node(seed, vec![boot_addr.clone()]).await);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Chaque Nœud publie son entrée Node (adresse 127.0.0.1) et se déclare
    // fournisseur de la clé de son adresse ; un quatrième se déclare sans
    // publier cette adresse (déclaration mensongère : écarté).
    for (n, seed) in nodes.iter().zip([0x91u8, 0x92, 0x93]) {
        let a = n.blocks.listen_addr().await.unwrap();
        n.dht.put(pk(&[seed; 32]).to_vec(), entry(seed, "127.0.0.1", port_of(&a), &[a.to_string()])).await.unwrap();
        n.dht.provide(key.clone()).await.unwrap();
    }
    let liar = node(0x94, vec![boot_addr.clone()]).await;
    let la = liar.blocks.listen_addr().await.unwrap();
    liar.dht.put(pk(&[0x94; 32]).to_vec(), entry(0x94, "198.51.100.7", port_of(&la), &[la.to_string()])).await.unwrap();
    liar.dht.provide(key.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;

    let client = DhtClient::start(DhtClientConfig {
        bootstrap: vec![boot_addr],
        vdf: Arc::new(|_, _| Ok(true)),
        clock: Arc::new(|| NOW),
    })
    .await
    .unwrap();
    let blocks = BlockClient::start().unwrap();
    let expected: Vec<[u8; 32]> = [0x91u8, 0x92, 0x93].iter().map(|s| pk(&[*s; 32])).collect();

    let mut found = Vec::new();
    for _ in 0..10 {
        found = same_ip(&client, &blocks, ip, &[]).await;
        if expected.iter().all(|id| found.iter().any(|f| f.node_id == *id)) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    for id in &expected {
        assert!(found.iter().any(|f| f.node_id == *id), "Nœud de la même IP introuvable : {found:?}");
    }
    assert!(!found.iter().any(|f| f.node_id == pk(&[0x94; 32])), "déclaration non vérifiée gardée");
    assert!(found.iter().all(|f| f.origin == Origin::SameIp && !f.to_configure));

    let pub_user = [0x5Au8; 32];
    let close = near(&client, &blocks, &pub_user, &[]).await;
    assert!(close.len() >= 3 && close.len() <= 20, "{close:?}");
    assert!(close.iter().all(|f| f.origin == Origin::Near));
    drop((nodes, liar));
}
