//! Auto-réparation (`securite.integrite-autoreparation`) et fichiers
//! illisibles (`protocols.integrite-lecture`), sur le chemin que suivent les
//! exécutables : lecture, signalement au Nœud, bloc renvoyé.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use s3m_connector::daemon::*;
use s3m_connector::drive::{BlockIo, Drive};
use s3m_connector::integrity::{BlockHash, RepairRequest};
use s3m_connector::repairs;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::chunk_store::Space;
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use s3m_node::service_lock::ServiceLock;
use s3m_node::{FaultKind, PhysicalStore, VolumeConfig};
use serde_json::json;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x16; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p2p-repairs-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Nœud en mémoire : blocs servis altérés, parité ou non.
#[derive(Default)]
struct Mem {
    blocks: Mutex<HashMap<BlockHash, Vec<u8>>>,
    root: Mutex<BlockHash>,
    altered: Mutex<Vec<BlockHash>>,
    parity: Mutex<bool>,
}

impl BlockIo for Mem {
    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        let b = self.blocks.lock().unwrap().get(h).cloned()?;
        Some(if self.altered.lock().unwrap().contains(h) { vec![0xAB; b.len()] } else { b })
    }
    fn reconstruct(&self, h: &BlockHash) -> Option<Vec<u8>> {
        self.parity.lock().unwrap().then(|| self.blocks.lock().unwrap().get(h).cloned()).flatten()
    }
    fn put(&self, h: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        self.blocks.lock().unwrap().insert(*h, frame);
        Ok(())
    }
    fn commit(&self, _: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String> {
        *self.root.lock().unwrap() = *new;
        Ok(None)
    }
}

/// Bloc altéré : lu quand même et mis de côté pour le Nœud. Sans parité : le
/// fichier est retenu par son nom, jusqu'à son remplacement.
#[test]
fn an_altered_block_is_queued_for_the_node_and_a_lost_one_names_its_file() {
    let dir = temp("drive");
    let node = Arc::new(Mem::default());
    let open = |ws: &str| Drive::open(node.clone(), [9; 32], dir.join(ws), Arc::new(|| 1_000)).unwrap();
    let mut d = open("a");
    for p in ["/a.txt", "/b.txt"] {
        d.create(p, false).unwrap();
        d.write(p, 0, p.as_bytes()).unwrap();
    }
    d.sync().unwrap();
    let root = d.root();

    // Autre appareil, sans cache : tout ce que sert le Nœud est altéré.
    let mut d = open("b");
    d.adopt_root(root).unwrap();
    d.list("/").unwrap();
    *node.altered.lock().unwrap() = node.blocks.lock().unwrap().keys().copied().collect();
    *node.parity.lock().unwrap() = true;
    assert_eq!(d.read("/a.txt", 0, 100).unwrap(), b"/a.txt");
    assert_eq!(d.repairs.len(), 1);
    assert_eq!(hash_sha256(&d.repairs[0].block), d.repairs[0].block_hash);
    assert!(d.damaged.is_empty());

    *node.parity.lock().unwrap() = false;
    assert!(d.read("/b.txt", 0, 100).is_err());
    assert_eq!(d.damaged.keys().collect::<Vec<_>>(), ["/b.txt"]);
    assert_eq!(d.still_damaged().len(), 1);
    d.remove("/b.txt").unwrap();
    assert!(d.still_damaged().is_empty(), "supprimé : plus rien à signaler");
    let _ = std::fs::remove_dir_all(&dir);
}

async fn device(dir: &Path, addr: &str, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Arc<Shared> {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let path = dir.join("connector.json");
    std::fs::write(
        &path,
        serde_json::to_vec(&json!({
            "seed_file": "user.seed", "identity_index": 0, "data_dir": "data",
            "node": { "addr": addr, "node_id": hex::encode(pk(&NODE)), "salt": hex::encode([7u8; 16]) },
            "api_port": 0, "q_max_bytes": DEFAULT_Q_MAX_BYTES, "watch_interval_s": 3600,
            "access": "web", "dht_bootstrap": [],
            "auto_attach": true, "emergency_write": false, "n_secours": 4,
            "free_after_days": 0, "keep_offline": []
        }))
        .unwrap(),
    )
    .unwrap();
    let mut c = Config::load(&path).unwrap();
    c.source = Some(path);
    start(c, clock).await.unwrap().0
}

/// Nœud réel, blocs sur disque : la copie altérée est constatée, comptée par
/// volume, puis remplacée par le bloc renvoyé ; un signalement infondé ne
/// compte pas ; un fichier perdu est nommé, puis oublié une fois réparé.
#[tokio::test(flavor = "multi_thread")]
async fn the_node_checks_the_report_then_replaces_its_altered_copy() {
    let dir = temp("node");
    let volume = VolumeConfig { volume_id: 3, mount_path: dir.join("vol"), max_capacity_bytes: 64 << 20 };
    let mut ns = NodeService::new(NODE);
    ns.store = Box::new(PhysicalStore::open(dir.join("node.sqlite"), vec![volume]).unwrap());
    let user = user_keys(MNEMONIC, 0).unwrap().1;
    ns.users.insert(user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &[7; 16]), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(ServiceLock::new(ns));
    let now = Arc::new(std::sync::atomic::AtomicU64::new(1_000_000));
    let t = now.clone();
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(move || t.load(std::sync::atomic::Ordering::SeqCst));
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock.clone()).await.unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();

    let a = device(&dir.join("a"), &addr, clock.clone()).await;
    let s = a.clone();
    tokio::task::spawn_blocking(move || {
        let mut d = s.drive.as_ref().unwrap().lock().unwrap();
        d.create("/photo.jpg", false).unwrap();
        d.write("/photo.jpg", 0, b"image").unwrap();
        drop(d);
        sync_drive(&s).unwrap().unwrap();
    })
    .await
    .unwrap();
    stop(a).await;

    let hashes = service.lock().unwrap().store.hashes(Space::UserBlock, &user);
    let root = service.lock().unwrap().users[&user].root;
    let photo = *hashes.iter().find(|h| **h != root).unwrap();
    let good = service.lock().unwrap().store.get(Space::UserBlock, &photo).unwrap().1;
    let alter = |h: &[u8; 32]| service.lock().unwrap().store.replace(Space::UserBlock, &user, h, &[0xAB; 65_536]).unwrap();
    let copy = |h: &[u8; 32]| service.lock().unwrap().store.get(Space::UserBlock, h).unwrap().1;

    // Autre appareil : rien en cache.
    let b = device(&dir.join("b"), &addr, clock.clone()).await;
    b.session.report_incident(&photo).await.unwrap();
    assert!(service.lock().unwrap().incidents.is_empty(), "bloc sain : signalement sans effet");
    let used = service.lock().unwrap().users[&user].used_bytes;

    // Reconstruit en lecture : signalé, constaté, remplacé.
    alter(&photo);
    for _ in 0..3 {
        b.session.report_incident(&photo).await.unwrap();
    }
    {
        let mut s = service.lock().unwrap();
        assert_eq!((s.incidents.clone(), s.corruption_events.len()), (vec![photo], 1), "compté une fois");
        let f = s.store.physical().unwrap().faults();
        assert_eq!((f[0].volume_id, f[0].kind, f[0].count), (3, FaultKind::Corrupted, 1));
    }
    b.drive.as_ref().unwrap().lock().unwrap().repairs.push(RepairRequest { block_hash: photo, block: good.clone() });
    repairs::tick(&b).await;
    assert_eq!(copy(&photo), good);
    {
        let s = service.lock().unwrap();
        assert!(s.incidents.is_empty(), "réparé");
        assert_eq!(s.users[&user].used_bytes, used, "pas compté deux fois");
    }
    assert_eq!(b.integrity.lock().unwrap().repaired, 1);
    s3m_protocol::i18n::assert_no_french(&status(&b));

    // Altéré sans parité : fichier nommé dans l'état général.
    alter(&photo);
    let read = |s: &Arc<Shared>| {
        let s = s.clone();
        tokio::task::spawn_blocking(move || s.drive.as_ref().unwrap().lock().unwrap().read("/photo.jpg", 0, 100))
    };
    assert!(read(&b).await.unwrap().is_err());
    assert!(b.integrity.lock().unwrap().alert().is_none(), "pas encore vérifié");
    repairs::tick(&b).await;
    let alert = b.integrity.lock().unwrap().alert().unwrap();
    assert!(alert.contains("/photo.jpg"), "{alert}");
    let st = status(&b);
    s3m_protocol::i18n::assert_no_french(&st);
    assert!(st.to_string().contains("/photo.jpg"));

    // Reconstruit entre-temps par le Nœud : l'alerte disparaît.
    service.lock().unwrap().store.replace(Space::UserBlock, &user, &photo, &good).unwrap();
    now.fetch_add(601, std::sync::atomic::Ordering::SeqCst);
    repairs::tick(&b).await;
    assert!(b.integrity.lock().unwrap().alert().is_none());
    assert_eq!(read(&b).await.unwrap().unwrap(), b"image");
    stop(b).await;
    let _ = std::fs::remove_dir_all(&dir);
}
