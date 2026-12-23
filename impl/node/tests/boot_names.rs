//! Nœuds d'amorçage désignés par un nom, face à des Nœuds réels
//! (`network.bootstrap#noms`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libp2p::Multiaddr;
use s3m_node::boot_names::{run, system_resolver, Resolver};
use s3m_node::exchange::NodeService;
use s3m_node::net::{start, NetConfig, NodeNet, RelayLimits};
use s3m_protocol::boot_names::BootName;

async fn node(seed: u8, bootstrap: Vec<Multiaddr>) -> NodeNet {
    start(NetConfig {
        network: s3m_protocol::network::Network::Mainnet,
        node_seed: [seed; 32],
        listen: vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()],
        bootstrap,
        vdf: Arc::new(|_, _| Ok(true)),
        clock: Arc::new(|| 1_800_000_000),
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

/// `(nom à résoudre, adresse nommée)` du Nœud `n`.
async fn named(n: &NodeNet, host: &str) -> (BootName, String) {
    let a = n.dht.listen_addr().await.unwrap().to_string();
    let a = a.replace("/ip4/127.0.0.1/", &format!("/dns4/{host}/"));
    (BootName::parse(&a).unwrap(), a)
}

async fn joined(n: &NodeNet, within: Duration) -> bool {
    let end = Instant::now() + within;
    while Instant::now() < end {
        if n.dht.connected_peers().await.unwrap() > 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Invariants 3 et 4 : une résolution en échec n'arrête rien, une IP changée
/// entre deux essais est prise en compte, et la résolution cesse une fois
/// l'annuaire joint.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_is_resolved_again_until_the_directory_is_joined() {
    let boot = node(1, vec![]).await;
    let (name, _) = named(&boot, "boot.example.org").await;
    let b = node(2, vec![]).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let c = calls.clone();
    let resolver: Resolver = Arc::new(move |host| {
        assert_eq!(host, "boot.example.org");
        let n = c.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match n {
                0 | 1 => Err("unreachable".to_string()),
                // Ancienne IP : aucun Nœud à cette adresse.
                2 => Ok(vec!["127.0.0.2".parse().unwrap()]),
                _ => Ok(vec!["127.0.0.1".parse().unwrap()]),
            }
        })
    });
    let logs = Arc::new(Mutex::new(Vec::new()));
    let l = logs.clone();
    tokio::spawn(run(b.dht.clone(), vec![name], resolver, Duration::from_millis(400), true, move |m| {
        l.lock().unwrap().push(m)
    }));
    assert!(joined(&b, Duration::from_secs(20)).await);
    assert!(calls.load(Ordering::SeqCst) >= 4);
    // Même cause deux fois : une seule ligne, en anglais dans le journal.
    let logs = logs.lock().unwrap().clone();
    assert_eq!(logs, ["Nœud d'amorçage boot.example.org non résolu : unreachable"]);
    assert_eq!(s3m_protocol::i18n::english(&logs[0]), "bootstrap Node boot.example.org not resolved: unreachable");
    // Annuaire joint : plus aucune résolution.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let n = calls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(calls.load(Ordering::SeqCst), n);
}

/// Invariant 2 : en production, un nom qui mène à la boucle locale ne
/// connecte à rien.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_leading_to_a_private_address_is_not_followed() {
    let boot = node(3, vec![]).await;
    let (name, _) = named(&boot, "localhost").await;
    let b = node(4, vec![]).await;
    let logs = Arc::new(Mutex::new(Vec::new()));
    let l = logs.clone();
    tokio::spawn(run(b.dht.clone(), vec![name.clone()], system_resolver(), Duration::from_millis(300), false, move |m| {
        l.lock().unwrap().push(m)
    }));
    assert!(!joined(&b, Duration::from_secs(2)).await);
    assert_eq!(logs.lock().unwrap().len(), 1);
    // Témoin : le même nom, adresses locales admises, joint le Nœud.
    tokio::spawn(run(b.dht.clone(), vec![name], system_resolver(), Duration::from_millis(300), true, |_| {}));
    assert!(joined(&b, Duration::from_secs(20)).await);
}

/// Invariant 6 : libp2p ne résout aucun nom ; une adresse `/dns4` arrivée
/// d'un pair reste sans effet.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_given_to_libp2p_is_never_resolved() {
    let boot = node(5, vec![]).await;
    let (_, addr) = named(&boot, "localhost").await;
    let b = node(6, vec![]).await;
    b.dht.add_peers(vec![addr.parse().unwrap()]).await.unwrap();
    assert!(!joined(&b, Duration::from_secs(3)).await);
}
