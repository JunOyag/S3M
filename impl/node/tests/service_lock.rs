//! Verrou de l'état du Nœud (`protocols.echange-blocs`) : une tâche qui le
//! garde longtemps ne gèle plus la boucle réseau, et elle est signalée.

use std::sync::Arc;
use std::time::{Duration, Instant};

use s3m_node::exchange::*;
use s3m_node::service_lock::{set_report, ServiceLock};
use s3m_protocol::exchange::*;

const NODE: [u8; 32] = [0x10; 32];
const PARTNER: [u8; 32] = [0x20; 32];
const NOW: u64 = 1_000_000;

/// Verrou gardé 3 s par une autre tâche : la boucle réseau du Nœud reste
/// disponible (connexions, commandes), la requête arrivée entre-temps est
/// servie dès qu'il est rendu, et le journal nomme la tâche (fichier et
/// ligne) ainsi que la requête lente.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_lock_neither_freezes_the_network_nor_goes_unreported() {
    let msgs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    {
        let m = msgs.clone();
        set_report(move |s| m.lock().unwrap().push(s));
    }
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let svc = Arc::new(ServiceLock::new(NodeService::new(PARTNER)));
    let partner = BlockServer::start(PARTNER, listen.clone(), svc.clone(), clock.clone())
        .await
        .unwrap();
    let node = BlockServer::start(NODE, listen, Arc::new(ServiceLock::new(NodeService::new(NODE))), clock)
        .await
        .unwrap();
    let addr = partner.listen_addr().await.unwrap();

    let (taken_tx, taken_rx) = std::sync::mpsc::channel();
    let held = {
        let svc = svc.clone();
        std::thread::spawn(move || {
            let _g = svc.lock().unwrap();
            taken_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_secs(3));
        })
    };
    taken_rx.recv().unwrap();
    let asked = Instant::now();
    let req = tokio::spawn(async move {
        node.request(addr, Request { credential: None, body: Body::FetchFragment { hash: vec![0; 32] } })
            .await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Pendant ce temps, la boucle réseau répond.
    let t = Instant::now();
    assert!(partner.listen_addr().await.is_some());
    assert!(t.elapsed() < Duration::from_secs(1), "boucle réseau gelée : {:?}", t.elapsed());
    // Requête servie après le verrou, sans erreur réseau.
    let r = req.await.unwrap();
    assert!(!matches!(r, Err(ExchangeError::Network(_))), "{r:?}");
    assert!(asked.elapsed() >= Duration::from_secs(2));
    held.join().unwrap();

    let m = msgs.lock().unwrap().join("\n");
    assert!(m.contains("verrou du Nœud gardé 3."), "{m}");
    assert!(m.contains("service_lock.rs:"), "endroit du code nommé : {m}");
    assert!(m.contains("requête lente (FetchFragment)"), "{m}");
}
