//! `network.dht-directory`, component `connector` : un Connecteur client face
//! à des Nœuds réels (libp2p TCP sur 127.0.0.1).

use std::sync::Arc;
use std::time::Duration;

use flatbuffers::FlatBufferBuilder;
use s3m_connector::dht_directory::{DhtClient, DhtClientConfig, DhtClientError};
use s3m_core::vdf::VdfProof;
use s3m_core::CoreError;
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_protocol::dht::{build_envelope, sign, DhtError, EntryKind};
use s3m_protocol::fb::dht as fb;

const NOW: u64 = 1_800_000_000;

type Vdf = Arc<dyn Fn(&[u8; 33], &VdfProof) -> Result<bool, CoreError> + Send + Sync>;

fn vdf(accept: bool) -> Vdf {
    Arc::new(move |_: &[u8; 33], _: &VdfProof| Ok::<bool, CoreError>(accept))
}

fn pub_of(seed: &[u8; 32]) -> [u8; 32] {
    s3m_protocol::dht::signer_id(seed)
}

/// Clé de recherche des entrées `kind` signées par `seed`.
fn key_of(kind: EntryKind, seed: &[u8; 32]) -> Vec<u8> {
    s3m_protocol::dht::lookup_key(kind, &pub_of(seed)).unwrap().to_vec()
}

fn dispersal_envelope(seed: &[u8; 32]) -> Vec<u8> {
    dispersal_at(seed, NOW)
}

fn dispersal_at(seed: &[u8; 32], timestamp: u64) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let key = fbb.create_vector(&pub_of(seed));
    let e = fb::DispersalEntry::create(
        &mut fbb,
        &fb::DispersalEntryArgs {
            sig_pub_dispersal: Some(key),
            timestamp,
            ciphertext: None,
            node_proof: None,
        },
    );
    fb::finish_dispersal_entry_buffer(&mut fbb, e);
    let payload = fbb.finished_data().to_vec();
    build_envelope(
        &payload,
        &sign(seed, EntryKind::Dispersal.signature_label(), &payload),
    )
}

fn user_envelope(seed: &[u8; 32]) -> Vec<u8> {
    let pk = pub_of(seed);
    let mut fbb = FlatBufferBuilder::new();
    let key = fbb.create_vector(&pk);
    let mut id = vec![2u8];
    id.extend_from_slice(&pk);
    let identity = fbb.create_vector(&id);
    let y = fbb.create_vector(&[1u8; 100]);
    let pi = fbb.create_vector(&[2u8; 100]);
    let proof = fb::VdfProof::create(
        &mut fbb,
        &fb::VdfProofArgs {
            identity: Some(identity),
            y: Some(y),
            pi: Some(pi),
        },
    );
    let e = fb::UserEntry::create(
        &mut fbb,
        &fb::UserEntryArgs {
            sig_pub_user: Some(key),
            timestamp: NOW,
            vdf_proof: Some(proof),
            ciphertext: None,
        },
    );
    fb::finish_user_entry_buffer(&mut fbb, e);
    let payload = fbb.finished_data().to_vec();
    build_envelope(
        &payload,
        &sign(seed, EntryKind::User.signature_label(), &payload),
    )
}

async fn nodes() -> (DhtNode, DhtNode, libp2p::Multiaddr) {
    let start = |seed, bootstrap| {
        DhtNode::start(DhtConfig {
            node_seed: [seed; 32],
            listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
            bootstrap,
            vdf: vdf(true),
            clock: Arc::new(|| NOW),
        })
    };
    let a = start(1, vec![]).await.unwrap();
    let addr = a.listen_addr().await.unwrap();
    let b = start(2, vec![addr.clone()]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    (a, b, addr)
}

async fn client(addr: libp2p::Multiaddr, accept_vdf: bool) -> DhtClient {
    let c = DhtClient::start(DhtClientConfig {
        bootstrap: vec![addr],
        vdf: vdf(accept_vdf),
        clock: Arc::new(|| NOW),
    })
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    c
}

async fn get(c: &DhtClient, key: &[u8]) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(10), c.get(key.to_vec()))
        .await
        .expect("délai")
        .expect("get")
}

/// Le Connecteur n'écoute sur aucune adresse et sa session a un `PeerId`
/// éphémère, différent à chaque démarrage.
#[tokio::test(flavor = "multi_thread")]
async fn connector_is_client_only_with_ephemeral_identity() {
    let (_a, _b, addr) = nodes().await;
    let c1 = client(addr.clone(), true).await;
    let c2 = client(addr, true).await;
    assert_eq!(c1.listener_count().await.unwrap(), 0);
    assert_ne!(c1.peer_id(), c2.peer_id());
    assert!(matches!(
        DhtClient::start(DhtClientConfig {
            bootstrap: vec![],
            vdf: vdf(true),
            clock: Arc::new(|| NOW)
        })
        .await,
        Err(DhtClientError::NoBootstrap)
    ));
}

/// Publication par le Connecteur, lecture par un Nœud ; publication par un
/// Nœud, lecture par le Connecteur.
#[tokio::test(flavor = "multi_thread")]
async fn connector_and_nodes_exchange_entries() {
    let (a, b, addr) = nodes().await;
    let c = client(addr, true).await;
    let from_client = dispersal_envelope(&[0x51; 32]);
    c.put(key_of(EntryKind::Dispersal, &[0x51; 32]), from_client.clone())
        .await
        .expect("put client");
    let seen = tokio::time::timeout(Duration::from_secs(10), b.get(key_of(EntryKind::Dispersal, &[0x51; 32])))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(seen, Some(from_client));
    let from_node = dispersal_envelope(&[0x52; 32]);
    a.put(key_of(EntryKind::Dispersal, &[0x52; 32]), from_node.clone())
        .await
        .unwrap();
    assert_eq!(get(&c, &key_of(EntryKind::Dispersal, &[0x52; 32])).await, Some(from_node));
}

/// Le Connecteur applique la même règle que le Nœud : une entrée qu'il ne
/// peut pas vérifier n'est ni rendue ni publiée.
#[tokio::test(flavor = "multi_thread")]
async fn connector_refuses_entries_it_cannot_verify() {
    let (a, _b, addr) = nodes().await;
    let c = client(addr, false).await;
    let env = user_envelope(&[0x61; 32]);
    a.put(key_of(EntryKind::User, &[0x61; 32]), env.clone()).await.unwrap();
    assert_eq!(get(&c, &key_of(EntryKind::User, &[0x61; 32])).await, None);
    assert!(matches!(
        c.put(key_of(EntryKind::User, &[0x61; 32]), env).await,
        Err(DhtClientError::Rejected(DhtError::InvalidVdf))
    ));
}

/// Nœud d'amorçage hors ligne : les Nœuds vus auparavant (table de
/// routage gardée) servent de points d'entrée.
#[tokio::test(flavor = "multi_thread")]
async fn known_peers_reach_the_directory_when_the_bootstrap_node_is_down() {
    let (a, b, addr) = nodes().await;
    let c = client(addr.clone(), true).await;
    let known = c.known_peers().await.unwrap();
    assert!(known.contains(&addr), "{known:?}");
    let env = dispersal_envelope(&[0x53; 32]);
    a.put(key_of(EntryKind::Dispersal, &[0x53; 32]), env.clone()).await.unwrap();
    // Client amorcé sur un Nœud éteint : rien, puis les Nœuds connus.
    let dead: libp2p::Multiaddr = format!(
        "/ip4/127.0.0.1/tcp/9/p2p/{}",
        libp2p::PeerId::random()
    )
    .parse()
    .unwrap();
    let c2 = client(dead, true).await;
    assert_eq!(get(&c2, &key_of(EntryKind::Dispersal, &[0x53; 32])).await, None);
    c2.add_peers(vec![b.listen_addr().await.unwrap()]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(get(&c2, &key_of(EntryKind::Dispersal, &[0x53; 32])).await, Some(env));
}

/// Entrée remplacée depuis par un autre appareil : la copie gardée par la
/// session qui l'avait publiée ne masque pas celle du réseau ; elle ne sert
/// que si aucun Nœud ne répond.
#[tokio::test(flavor = "multi_thread")]
async fn a_newer_entry_from_another_device_is_seen_by_the_first_publisher() {
    let (_a, _b, addr) = nodes().await;
    let seed = [9u8; 32];
    // Signature ML-DSA avec aléa : chaque entrée est signée une seule fois.
    let signed = [1, 2, 3].map(|n| dispersal_at(&seed, NOW - 10 + n));
    let entry = |n: usize| signed[n - 1].clone();
    let key = key_of(EntryKind::Dispersal, &seed);
    let first = client(addr.clone(), true).await;
    let second = client(addr, true).await;
    first.put(key.to_vec(), entry(1)).await.unwrap();
    assert_eq!(get(&first, &key).await, Some(entry(1)));
    second.put(key.to_vec(), entry(2)).await.unwrap();
    assert_eq!(get(&first, &key).await, Some(entry(2)));
    // Aucun Nœud : sa propre copie, sans attendre la fin de la recherche.
    let c = DhtClientConfig { bootstrap: vec![], vdf: vdf(true), clock: Arc::new(|| NOW) };
    let alone = DhtClient::start_without_peers(c).await.unwrap();
    let _ = alone.put(key.to_vec(), entry(3)).await;
    assert_eq!(get(&alone, &key).await, Some(entry(3)));
}
