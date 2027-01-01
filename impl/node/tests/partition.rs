//! Partition puis réunion de l'annuaire (cahier de tests DHT-05), sur la
//! pile réseau de production (`crate::net` : Kademlia + identify).

use std::sync::Arc;
use std::time::Duration;

use flatbuffers::FlatBufferBuilder;
use libp2p::Multiaddr;
use s3m_node::exchange::NodeService;
use s3m_node::net::{start, NetConfig, NodeNet, RelayLimits};
use s3m_protocol::dht::{build_envelope, sign, EntryKind};
use s3m_protocol::fb::dht as fb;

const NOW: u64 = 1_800_000_000;

async fn node(seed: u8, bootstrap: Vec<Multiaddr>) -> NodeNet {
    node_with(seed, bootstrap, None).await
}

async fn node_with(
    seed: u8,
    bootstrap: Vec<Multiaddr>,
    records_file: Option<std::path::PathBuf>,
) -> NodeNet {
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    start(NetConfig {
        network: s3m_protocol::network::Network::Mainnet,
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
        records_file,
        assume_listen_public: true,
        mdns: false,
    })
    .await
    .unwrap()
}

fn envelope(seed: &[u8; 32]) -> Vec<u8> {
    envelope_at(seed, NOW)
}

fn envelope_at(seed: &[u8; 32], timestamp: u64) -> Vec<u8> {
    let pk = s3m_protocol::dht::signer_id(seed);
    let mut fbb = FlatBufferBuilder::new();
    let key = fbb.create_vector(&pk);
    let e = fb::DispersalEntry::create(
        &mut fbb,
        &fb::DispersalEntryArgs { sig_pub_dispersal: Some(key), timestamp, ciphertext: None, node_proof: None },
    );
    fb::finish_dispersal_entry_buffer(&mut fbb, e);
    let payload = fbb.finished_data().to_vec();
    build_envelope(&payload, &sign(seed, EntryKind::Dispersal.signature_label(), &payload))
}

/// Clé de recherche des entrées signées par `seed`.
fn key_of(seed: &[u8; 32]) -> Vec<u8> {
    s3m_protocol::dht::lookup_key(EntryKind::Dispersal, &s3m_protocol::dht::signer_id(seed)).unwrap().to_vec()
}

async fn read(n: &NodeNet, key: &[u8]) -> Option<Vec<u8>> {
    for _ in 0..10 {
        if let Ok(Ok(Some(e))) = tokio::time::timeout(Duration::from_secs(5), n.dht.get(key.to_vec())).await {
            return Some(e);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread")]
async fn a_partitioned_directory_converges_once_reconnected() {
    let a1 = node(0x41, vec![]).await;
    let a_addr = a1.dht.listen_addr().await.unwrap();
    let a2 = node(0x42, vec![a_addr.clone()]).await;
    let b1 = node(0x43, vec![]).await;
    let b_addr = b1.dht.listen_addr().await.unwrap();
    let b2 = node(0x44, vec![b_addr.clone()]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let env = envelope(&[0x51; 32]);
    let key = key_of(&[0x51; 32]);
    a2.dht.put(key.clone(), env.clone()).await.expect("put");
    let isolated = tokio::time::timeout(Duration::from_secs(5), b2.dht.get(key.clone())).await;
    assert!(!matches!(isolated, Ok(Ok(Some(_)))), "partition : invisible");
    // Réunion : un Nœud joint les deux groupes.
    let _bridge = node(0x45, vec![a_addr, b_addr]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(read(&b2, &key).await, Some(env.clone()), "sans republication");
}

/// Amorçage (`network.bootstrap#amorcage-noeud`) : une entrée rechargée du
/// disque est remplacée par la version plus récente de l'annuaire dès la
/// première requête d'amorçage réussie.
#[tokio::test(flavor = "multi_thread")]
async fn local_entries_are_replaced_by_newer_ones_after_bootstrap() {
    use libp2p::kad::store::RecordStore;
    use libp2p::kad::{Record, RecordKey};
    let seed = [0x52; 32];
    let key = key_of(&seed);
    let (old, new) = (envelope_at(&seed, NOW - 100), envelope_at(&seed, NOW - 10));
    let dir = std::env::temp_dir().join(format!("s3m-refresh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("dht_records.json");
    let id = libp2p::PeerId::random();
    let (mut store, mut guard) = (s3m_node::dht_guard::open_store(id), s3m_node::dht_guard::Guard::new(id));
    assert!(guard.admit(&mut store, &RecordKey::new(&key), &old, "1.2.3.0"));
    let mut r = Record::new(RecordKey::new(&key), old.clone());
    r.expires = Some(std::time::Instant::now() + Duration::from_secs(3_600));
    store.put(r).unwrap();
    s3m_node::dht_directory::save_records(&mut store, &mut guard, &path, NOW);

    let boot = node(0x61, vec![]).await;
    let boot_addr = boot.dht.listen_addr().await.unwrap();
    boot.dht.put(key.clone(), new.clone()).await.expect("put");
    let n = node_with(0x62, vec![boot_addr], Some(path)).await;
    let mut got = None;
    for _ in 0..40 {
        got = n.dht.get(key.clone()).await.ok().flatten();
        if got.as_ref() == Some(&new) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(got, Some(new), "entrée locale remplacée par la plus récente");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `network.dht-directory#lecture` : deux Nœuds rendent deux versions valides
/// de la même entrée ; la plus récente est lue, quel que soit le plus rapide.
#[tokio::test(flavor = "multi_thread")]
async fn the_freshest_answer_wins_whoever_answers_first() {
    let (a, b) = (node(0x71, vec![]).await, node(0x72, vec![]).await);
    let addrs = vec![a.dht.listen_addr().await.unwrap(), b.dht.listen_addr().await.unwrap()];
    let mut want = Vec::new();
    for n in 0..8u8 {
        let seed = [0x80 + n; 32];
        let (old, new) = (envelope_at(&seed, NOW - 100), envelope_at(&seed, NOW - 10));
        let (x, y) = if n % 2 == 0 { (&old, &new) } else { (&new, &old) };
        a.dht.put(key_of(&seed), x.clone()).await.unwrap();
        b.dht.put(key_of(&seed), y.clone()).await.unwrap();
        want.push((key_of(&seed), new));
    }
    let reader = node(0x73, addrs).await;
    for _ in 0..40 {
        if reader.dht.connected_peers().await.unwrap() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for (key, new) in want {
        assert_eq!(reader.dht.get(key).await.unwrap(), Some(new));
    }
}
