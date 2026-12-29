//! Traversée de NAT (`network.traversee-nat`) : pile réseau unique (DHT et
//! échange de blocs sur un même swarm), relais circuit v2 et joignabilité
//! d'un Nœud par sa seule adresse via relais. UPnP désactivé : les tests ne
//! touchent jamais la box de la machine.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use s3m_node::exchange::NodeService;
use s3m_node::net::{start, NatState, NetConfig, NodeNet, RelayLimits};
use s3m_protocol::exchange::{Body, Request, Response};

const NOW: u64 = 1_000_000;

async fn node(
    seed: u8,
    bootstrap: Vec<Multiaddr>,
    relays: Vec<Multiaddr>,
    force_relay: bool,
) -> NodeNet {
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    start(NetConfig {
        network: s3m_protocol::network::Network::Mainnet,
        node_seed: [seed; 32],
        // N (0x73) et C (0x74) n'écoutent nulle part : comme derrière un NAT, N n'est
        // joignable que par son relais.
        listen: if matches!(seed, 0x73 | 0x74) {
            vec![]
        } else {
            vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]
        },
        bootstrap,
        vdf: Arc::new(|_, _| Ok(true)),
        clock,
        service: Arc::new(s3m_node::service_lock::ServiceLock::new(NodeService::new([seed; 32]))),
        upnp: false,
        relay_server: true,
        relay_limits: RelayLimits::default(),
        relays,
        force_relay,
        external: vec![],
        records_file: None,
        assume_listen_public: seed == 0x71,
        mdns: false,
    })
    .await
    .unwrap()
}

fn probe() -> Request {
    Request {
        credential: None,
        body: Body::Probe { nonce: vec![5; 16] },
    }
}

async fn wait(nat: &Arc<Mutex<NatState>>, f: impl Fn(&NatState) -> bool) -> bool {
    for _ in 0..100 {
        if f(&nat.lock().unwrap()) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn one_swarm_carries_dht_blocks_and_relayed_reachability() {
    // Pile unique : l'adresse d'échange est aussi celle de la DHT.
    let r = node(0x71, vec![], vec![], false).await;
    let r_addr = r.blocks.listen_addr().await.unwrap();
    assert_eq!(
        r_addr,
        r.dht.listen_addr().await.unwrap(),
        "un seul point d'accès"
    );
    assert!(
        wait(&r.nat, |n| n.listen.iter().any(|a| a.contains("/quic-v1"))).await,
        "QUIC écoute aussi"
    );
    let a = node(0x72, vec![r_addr.clone()], vec![], false).await;
    a.dht.put(b"cle".to_vec(), vec![]).await.ok(); // enveloppe invalide : refusée, sans panique
    let resp = a.blocks.request(r_addr.clone(), probe()).await.unwrap();
    assert!(matches!(resp, Response::ProbeReply { .. }));

    // N réserve une place chez R et annonce une adresse via relais.
    let n = node(0x73, vec![r_addr.clone()], vec![r_addr.clone()], true).await;
    assert!(
        wait(&n.nat, |s| !s.relayed.is_empty()).await,
        "réservation de relais : {:?}",
        n.nat.lock().unwrap()
    );
    let relayed: Multiaddr = n.nat.lock().unwrap().relayed[0].parse().unwrap();
    assert!(relayed.iter().any(|p| matches!(p, Protocol::P2pCircuit)));
    // Relais d'adresse locale (127.0.0.1) : jamais publié
    // (`network.traversee-nat#annonce`).
    assert!(n.nat.lock().unwrap().announced().is_empty());

    // C joint N uniquement par l'adresse via relais.
    let c = node(0x74, vec![r_addr], vec![], false).await;
    let mut resp = None;
    let mut last = String::new();
    for _ in 0..10 {
        match tokio::time::timeout(
            Duration::from_secs(10),
            c.blocks.request(relayed.clone(), probe()),
        )
        .await
        {
            Ok(Ok(r)) => {
                resp = Some(r);
                break;
            }
            Ok(Err(e)) => last = e.to_string(),
            Err(_) => last = "délai".into(),
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    let resp = resp.unwrap_or_else(|| panic!("via relais : {last}"));
    assert_eq!(
        resp,
        Response::ProbeReply {
            nonce: vec![5; 16],
            accepting_partners: true,
            node_name: None,
            accepting_users: false,
        }
    );
    assert!(
        wait(&r.nat, |s| s.relay_circuits_served >= 1).await,
        "circuit relayé par R"
    );
}

/// Annonce (`network.traversee-nat#annonce`) : adresses publiables (TCP
/// puis QUIC), relais publics ; jamais d'adresse observée par un pair, de
/// réseau local, ni de relais d'adresse locale.
#[test]
fn announced_addresses_put_direct_tcp_first_then_quic_then_relays() {
    let me = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let relay = libp2p::identity::Keypair::generate_ed25519()
        .public()
        .to_peer_id();
    let n = NatState {
        published: vec![
            format!("/ip4/203.0.113.9/udp/4002/quic-v1/p2p/{me}"),
            format!("/ip4/203.0.113.9/tcp/4002/p2p/{me}"),
            format!("/ip4/192.168.1.20/tcp/4002/p2p/{me}"),
        ],
        // Adresse observée par le Nœud d'amorçage : jamais publiée.
        external: vec![format!("/ip4/198.51.100.7/tcp/51000/p2p/{me}")],
        relayed: vec![
            format!("/ip4/198.51.100.1/tcp/4002/p2p/{relay}/p2p-circuit/p2p/{me}"),
            format!("/ip4/192.168.1.5/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{me}"),
            format!("/ip4/100.64.0.9/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{me}"),
        ],
        lan: vec![format!("/ip4/192.168.1.20/tcp/4002/p2p/{me}")],
        ..Default::default()
    };
    let a = n.announced();
    assert_eq!(a.len(), 3, "{a:?}");
    assert!(a[0].contains("/tcp/") && a[1].contains("/quic-v1") && a[2].contains("p2p-circuit"));
    assert!(a.iter().all(|x| !x.contains("192.168.") && !x.contains("100.64.") && !x.contains("198.51.100.7")));
    assert_eq!(n.published_tcp(), Some(("203.0.113.9".into(), 4002)));
    assert_eq!(n.direct_tcp(), Some(("198.51.100.7".into(), 51000)));

    // Ni adresse paramétrée, ni UPnP, ni relais : rien.
    let none = NatState {
        external: vec![format!("/ip4/198.51.100.7/tcp/51000/p2p/{me}")],
        lan: vec![format!("/ip4/10.0.0.5/tcp/4001/p2p/{me}")],
        ..Default::default()
    };
    assert!(none.announced().is_empty());
    assert_eq!(none.published_tcp(), None);
}

/// Nœud en essai local, avec ou sans IPv6.
async fn dual(seed: u8, v6: bool, bootstrap: Vec<Multiaddr>) -> NodeNet {
    let mut listen: Vec<Multiaddr> = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    if v6 {
        listen.push("/ip6/::1/tcp/0".parse().unwrap());
    }
    start(NetConfig {
        network: s3m_protocol::network::Network::Mainnet,
        node_seed: [seed; 32],
        listen,
        bootstrap,
        vdf: Arc::new(|_, _| Ok(true)),
        clock: Arc::new(|| NOW),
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

/// `network.traversee-nat#verification-ipv6`, face à de vrais Nœuds : reliés
/// en IPv4, chacun publie son IPv6 une fois joint par l'autre, après son IPv4.
#[tokio::test(flavor = "multi_thread")]
async fn an_ipv6_address_is_published_once_another_node_reached_it() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        return; // machine sans IPv6
    }
    let a = dual(0x81, true, vec![]).await;
    let boot = a.dht.listen_addr().await.unwrap();
    assert!(boot.to_string().starts_with("/ip4/"), "{boot}");
    let b = dual(0x82, true, vec![boot]).await;
    for (name, n) in [("a", &a), ("b", &b)] {
        let ok = |s: &NatState| s.ipv6 == "joignable en IPv6" && s.announced().iter().any(|x| x.starts_with("/ip6/::1/tcp/"));
        assert!(wait(&n.nat, ok).await, "{name}");
        let s = n.nat.lock().unwrap().clone();
        assert!(s.announced()[0].starts_with("/ip4/127.0.0.1/tcp/"), "{:?}", s.announced());
        assert_eq!(s.published_tcp().unwrap().0, "127.0.0.1");
    }
}

/// Joignable en IPv6 seulement : garde des relais, quoi qu'en dise AutoNAT
/// (`network.traversee-nat#ipv6`).
#[test]
fn a_node_reachable_only_over_ipv6_still_needs_relays() {
    let state = |a: &[&str]| {
        let mut n = NatState::default();
        a.iter().for_each(|x| n.add_published(x.to_string()));
        n
    };
    let (v4, v6) = ("/ip4/203.0.113.9/tcp/4001/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d", "/ip6/2001:db8::1/tcp/4001/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d");
    assert!(state(&[v6]).only_ipv6());
    assert!(!state(&[v4, v6]).only_ipv6() && !state(&[v4]).only_ipv6() && !state(&[]).only_ipv6());
}

/// Aucun pair en IPv6 : l'adresse n'est pas publiée, l'IPv4 l'est.
#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_ipv6_address_is_not_published() {
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        return; // machine sans IPv6
    }
    let a = dual(0x83, false, vec![]).await;
    let b = dual(0x84, true, vec![a.dht.listen_addr().await.unwrap()]).await;
    assert!(wait(&b.nat, |s| s.ipv6.contains("en attente")).await);
    tokio::time::sleep(Duration::from_secs(6)).await;
    let s = b.nat.lock().unwrap().clone();
    assert!(!s.announced().is_empty() && s.announced().iter().all(|x| x.starts_with("/ip4/")), "{:?}", s.announced());
    assert_eq!(a.nat.lock().unwrap().ipv6, "désactivé");
}
