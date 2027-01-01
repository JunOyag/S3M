//! Contacts synchronisés entre deux appareils d'une même identité par
//! l'entrée User (`deploiement.contacts`) : annuaire, Nœud et Connecteurs
//! réels sur 127.0.0.1.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_connector::dht_directory::{DhtClient, DhtClientConfig};
use s3m_connector::publish::read_user_entry;
use s3m_core::vdf::VdfProof;
use s3m_node::dht_directory::{DhtConfig, DhtNode};
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use s3m_node::service_lock::ServiceLock;
use s3m_protocol::phrase_history::Status;
use s3m_protocol::entries::{ContactRec, UserPlain, MAX_CONTACTS};
use serde_json::{json, Value};

const ALICE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x16; 32];
const SALT: [u8; 16] = [7; 16];
static NOW: AtomicU64 = AtomicU64::new(1_000_000);

fn clock() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    Arc::new(|| NOW.load(SeqCst))
}

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

/// Un appareil d'Alice et son client de l'annuaire.
struct Device {
    sh: Arc<Shared>,
    dht: DhtClient,
}

impl Device {
    async fn open(dir: &Path, name: &str, node: &BlockServer, dht: &DhtNode) -> Device {
        let dir = dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("user.seed"), ALICE).unwrap();
        let c = json!({
            "seed_file": "user.seed", "identity_index": 0, "data_dir": "data",
            "node": { "addr": node.listen_addr().await.unwrap().to_string(), "node_id": hex::encode(pk(&NODE)), "salt": hex::encode(SALT) },
            "api_port": 0, "q_max_bytes": DEFAULT_Q_MAX_BYTES, "watch_interval_s": 3600,
            "access": "web", "dht_bootstrap": [], "auto_attach": true, "emergency_write": false, "n_secours": 4,
            "free_after_days": 0, "keep_offline": []
        });
        let path = dir.join("connector.json");
        std::fs::write(&path, serde_json::to_vec_pretty(&c).unwrap()).unwrap();
        let mut c = Config::load(&path).unwrap();
        c.source = Some(path);
        let sh = start(c, clock()).await.unwrap().0;
        let boot = vec![dht.listen_addr().await.unwrap()];
        let c = DhtClientConfig { bootstrap: boot, vdf: Arc::new(|_, _| Ok(true)), clock: clock() };
        Device { sh, dht: DhtClient::start(c).await.unwrap() }
    }

    /// Un tour de la tâche de publication, 30 s après le précédent.
    async fn round(&self, reread: bool) {
        NOW.fetch_add(30, SeqCst);
        let proof = VdfProof { y: vec![1; 100], pi: vec![2; 100] };
        publish_user_entry(&self.sh, &self.dht, &proof, &SALT, 5, reread).await;
        assert_eq!(self.sh.user_entry.lock().unwrap().last_error, None);
    }

    async fn act(&self, name: &'static str, v: Value) {
        let sh = self.sh.clone();
        tokio::task::spawn_blocking(move || contact_action(&sh, name, &v)).await.unwrap().unwrap();
    }

    fn names(&self) -> Vec<String> {
        self.sh.contacts.lock().unwrap().pseudos()
    }

    fn published_at(&self) -> u64 {
        self.sh.user_entry.lock().unwrap().last_timestamp
    }

    async fn entry(&self) -> UserPlain {
        read_user_entry(&self.dht, &user_keys(ALICE, 0).unwrap().0, &self.sh.pub_user).await.unwrap()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn contacts_follow_the_identity_on_all_its_devices() {
    let dir = std::env::temp_dir().join(format!("p2p-contacts-sync-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ns = NodeService::new(NODE);
    let account = UserAccount { salt: attach::attachment(&user_keys(ALICE, 0).unwrap().0, &NODE, &SALT), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] };
    ns.users.insert(user_keys(ALICE, 0).unwrap().1, account);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), Arc::new(ServiceLock::new(ns)), clock()).await.unwrap();
    let dht = DhtNode::start(DhtConfig {
        node_seed: [0x45; 32],
        listen: "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock: clock(),
    })
    .await
    .unwrap();
    let (a, b, c) = ("aa".repeat(32), "bb".repeat(32), "cc".repeat(32));

    let pc = Device::open(&dir, "pc", &node, &dht).await;
    pc.act("add_contact", json!({ "pseudo": "Alix", "identifiant": a })).await;
    pc.act("add_contact", json!({ "pseudo": "Bob", "identifiant": b })).await;
    pc.round(false).await;
    // Rien de changé : rien de publié.
    let at = pc.published_at();
    pc.round(true).await;
    pc.round(false).await;
    assert_eq!(pc.published_at(), at);

    // Second appareil, seule la phrase : mêmes contacts dès le premier tour.
    let phone = Device::open(&dir, "portable", &node, &dht).await;
    phone.round(true).await;
    assert_eq!(phone.names(), ["Alix", "Bob"]);

    // Historique de la phrase réuni (`network.PhraseEvent`) : vérifiée ici,
    // elle l'est là-bas ; les lignes de chaque appareil sont chez les deux.
    let sh = phone.sh.clone();
    tokio::task::spawn_blocking(move || phrase_action(&sh, "phrase_verify_whole", &json!({ "phrase de récupération": ALICE }))).await.unwrap().unwrap();
    phone.round(false).await;
    pc.round(true).await;
    let events = |d: &Device| d.sh.phrase_history.lock().unwrap().events().to_vec();
    assert_eq!(events(&pc), events(&phone));
    assert!(matches!(pc.sh.phrase_history.lock().unwrap().status(), Status::Verified(_)));
    assert!(events(&pc).iter().any(|e| e.device == pc.sh.device_id) && events(&pc).iter().any(|e| e.device == phone.sh.device_id));

    // Une modification suffit à republier, sans nouveau fichier ; supprimé ici,
    // le contact disparaît là-bas et n'en revient pas.
    phone.act("delete_contact", json!({ "identifiant": a })).await;
    phone.act("edit_contact", json!({ "ancien": b, "pseudo": "Bob", "identifiant": c })).await;
    phone.round(false).await;
    pc.round(true).await;
    assert_eq!(pc.names(), ["Bob"]);
    assert_eq!(pc.sh.contacts.lock().unwrap().list[0].user_id, c);
    pc.round(false).await;
    phone.round(true).await;
    assert_eq!(phone.names(), ["Bob"]);

    // Entrée écrasée par un appareil qui n'avait pas vu l'ajout : l'appareil
    // qui l'a fait le republie à sa relecture suivante.
    pc.act("add_contact", json!({ "pseudo": "Dana", "identifiant": "dd".repeat(32) })).await;
    let before = pc.entry().await;
    pc.round(false).await;
    let proof = VdfProof { y: vec![1; 100], pi: vec![2; 100] };
    let (key, env) = s3m_protocol::entries::user_entry_envelope(&user_keys(ALICE, 0).unwrap().0, &pc.sh.pub_user, NOW.fetch_add(1, SeqCst) + 1, &proof, &before, &[9; 12]).unwrap();
    phone.dht.put(key.to_vec(), env).await.unwrap();
    assert!(!pc.entry().await.contacts.iter().any(|c| c.pseudo == "Dana"));
    pc.round(false).await;
    assert!(!pc.entry().await.contacts.iter().any(|c| c.pseudo == "Dana"), "pas encore relue");
    pc.round(true).await;
    assert!(pc.entry().await.contacts.iter().any(|c| c.pseudo == "Dana"));

    // Puis tout se stabilise : plus personne ne publie.
    phone.round(true).await;
    pc.round(true).await;
    phone.round(true).await;
    let (x, y) = (pc.published_at(), phone.published_at());
    for _ in 0..3 {
        pc.round(true).await;
        phone.round(true).await;
    }
    assert_eq!((pc.published_at(), phone.published_at()), (x, y));
    assert_eq!(pc.names(), phone.names());

    // Carnet plein, pseudos les plus longs : l'annuaire l'accepte (plus de
    // 16 Kio, limite par défaut de libp2p) et le rend entier.
    let full: Vec<ContactRec> = (0..MAX_CONTACTS)
        .map(|i| ContactRec { user_id: [i as u8 + 1; 32], pseudo: format!("{i:064}"), updated_at: NOW.load(SeqCst) + 1, deleted: false })
        .collect();
    pc.sh.contacts.lock().unwrap().marks.clear();
    pc.sh.contacts.lock().unwrap().list.clear();
    pc.sh.contacts.lock().unwrap().adopt(&full, NOW.load(SeqCst));
    pc.round(false).await;
    let e = pc.entry().await;
    assert!(e.contacts.len() == MAX_CONTACTS && e.contacts.iter().all(|c| c.pseudo.len() == 64), "{}", e.contacts.len());

    s3m_connector::daemon::stop(pc.sh).await;
    s3m_connector::daemon::stop(phone.sh).await;
    let _ = std::fs::remove_dir_all(&dir);
}
