//! Nœuds d'amorçage désignés par un nom : le Connecteur face à un Nœud réel
//! (`network.bootstrap#noms`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use s3m_connector::boot_names::{resolve_once, run, system_resolver, Resolver};
use s3m_connector::dht_directory::{DhtClient, DhtClientConfig};
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_protocol::boot_names::BootName;

async fn node(seed: u8) -> DhtNode {
    DhtNode::start(DhtConfig {
        node_seed: [seed; 32],
        listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock: Arc::new(|| 1_800_000_000),
    })
    .await
    .unwrap()
}

async fn client() -> DhtClient {
    DhtClient::start_without_peers(DhtClientConfig {
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock: Arc::new(|| 1_800_000_000),
    })
    .await
    .unwrap()
}

/// Adresse nommée du Nœud `n`.
async fn named(n: &DhtNode, host: &str) -> String {
    let a = n.listen_addr().await.unwrap().to_string();
    a.replace("/ip4/127.0.0.1/", &format!("/dns4/{host}/"))
}

async fn joined(c: &DhtClient, within: Duration) -> bool {
    let end = Instant::now() + within;
    while Instant::now() < end {
        if c.connected_peers().await.unwrap() > 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// Invariants 3 et 4 : échec sans conséquence, IP changée prise en compte,
/// plus de résolution une fois l'annuaire joint.
#[tokio::test(flavor = "multi_thread")]
async fn a_connector_joins_the_directory_by_name_after_failures() {
    let boot = node(1).await;
    let name = BootName::parse(&named(&boot, "boot.example.org").await).unwrap();
    let c = client().await;
    let calls = Arc::new(AtomicUsize::new(0));
    let k = calls.clone();
    let resolver: Resolver = Arc::new(move |_| {
        let n = k.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match n {
                0 | 1 => Err("unreachable".to_string()),
                2 => Ok(vec!["127.0.0.2".parse().unwrap()]),
                _ => Ok(vec!["127.0.0.1".parse().unwrap()]),
            }
        })
    });
    let logs = Arc::new(Mutex::new(Vec::new()));
    let l = logs.clone();
    tokio::spawn(run(c.clone(), vec![name], resolver, Duration::from_millis(400), true, move |m| {
        l.lock().unwrap().push(m)
    }));
    assert!(joined(&c, Duration::from_secs(20)).await);
    assert_eq!(*logs.lock().unwrap(), ["Nœud d'amorçage boot.example.org non résolu : unreachable"]);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let n = calls.load(Ordering::SeqCst);
    assert!(n >= 4);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(calls.load(Ordering::SeqCst), n);
}

/// Assistant de premier lancement : le client rendu connaît déjà le Nœud.
/// En production, un nom qui mène à la boucle locale est écarté.
#[tokio::test(flavor = "multi_thread")]
async fn a_short_lived_client_resolves_names_before_its_queries() {
    let boot = node(2).await;
    let names = [BootName::parse(&named(&boot, "localhost").await).unwrap()];
    let c = client().await;
    resolve_once(&c, &names, system_resolver(), false).await;
    assert!(!joined(&c, Duration::from_secs(2)).await);
    resolve_once(&c, &names, system_resolver(), true).await;
    assert!(joined(&c, Duration::from_secs(20)).await);
}

/// Invariant 6 : libp2p ne résout aucun nom.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_given_to_libp2p_is_never_resolved() {
    let boot = node(3).await;
    let addr = named(&boot, "localhost").await;
    let c = client().await;
    c.add_peers(vec![addr.parse().unwrap()]).await.unwrap();
    assert!(!joined(&c, Duration::from_secs(3)).await);
}
