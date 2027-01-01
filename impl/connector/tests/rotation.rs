//! Rotation d'identité après compromission de la phrase
//! (`securite.incidents-compromissions#rotation-user`) : compte transféré,
//! anciens fichiers lisibles, rechiffrement, appareil neuf.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::path::Path;
use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_protocol::phrase_history::Kind;
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use serde_json::json;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x15; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

fn write_config(dir: &Path, addr: &str, salt: &str) -> std::path::PathBuf {
    let path = dir.join("connector.json");
    std::fs::write(
        &path,
        serde_json::to_vec_pretty(&json!({
            "seed_file": "user.seed", "identity_index": 0, "data_dir": "data",
            "node": { "addr": addr, "node_id": hex::encode(pk(&NODE)), "salt": salt },
            "api_port": 0, "q_max_bytes": DEFAULT_Q_MAX_BYTES, "watch_interval_s": 3600,
            "access": "web", "dht_bootstrap": [],
            "auto_attach": true, "emergency_write": false, "n_secours": 4,
            "free_after_days": 0, "keep_offline": []
        }))
        .unwrap(),
    )
    .unwrap();
    path
}

async fn open(path: &Path) -> Arc<Shared> {
    let mut c = Config::load(path).unwrap();
    c.source = Some(path.to_path_buf());
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    start(c, clock).await.unwrap().0
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn read(sh: &Arc<Shared>, p: &str) -> String {
    let r = s3m_connector::explorer::action(sh, "explorer_read", &json!({ "chemin": p, "offset": 0 }))
        .unwrap()
        .unwrap();
    String::from_utf8(hex::decode(r["données"].as_str().unwrap()).unwrap()).unwrap()
}

fn put(sh: &Arc<Shared>, p: &str, text: &str) {
    let mut d = sh.drive.as_ref().unwrap().lock().unwrap();
    d.create(p, false).unwrap();
    d.write(p, 0, text.as_bytes()).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_compromised_phrase_is_replaced_without_losing_files() {
    let dir = std::env::temp_dir().join(format!("p2p-rotation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, old_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.history_retention_s = 0;
    ns.users.insert(
        old_user,
        UserAccount {
            salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt),
            quota_bytes: 1 << 30,
            used_bytes: 0,
            root: [0; 32],
        },
    );
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock)
        .await
        .unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();
    let path = write_config(&dir, &addr, &hex::encode(salt));

    // Ancienne identité : deux fichiers.
    let sh = open(&path).await;
    let s = sh.clone();
    let words = blocking(move || {
        put(&s, "/a.txt", "contenu A");
        put(&s, "/b.txt", "contenu B");
        s.drive.as_ref().unwrap().lock().unwrap().create("/d", true).unwrap();
        put(&s, "/d/x.txt", "contenu X");
        put(&s, "/d/y.txt", "contenu Y");
        put(&s, "/vide.txt", "");
        s.drive.as_ref().unwrap().lock().unwrap().create("/dossier vide", true).unwrap();
        sync_drive(&s).unwrap().unwrap();
        // 2FA activé : la rotation est immédiate avec un code. L'activation
        // demande d'abord 4 mots de la phrase, dans sa grille
        // (`securite.incidents-compromissions#preuve-phrase`).
        assert!(security_action(&s, "prepare_2fa", &json!({})).is_err(), "sans les mots : refusé");
        assert!(s.twofa_setup.lock().unwrap().is_none());
        let st = status(&s);
        let form = st["sécurité renforcée (2FA)"]["_formulaires"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["nom"] == "prepare_2fa")
            .unwrap()
            .clone();
        assert_eq!(form["preuve_phrase"], true);
        let asked = security_action(&s, "phrase_challenge", &json!({})).unwrap()["données"].clone();
        let pos: Vec<u8> = serde_json::from_value(asked["positions"].clone()).unwrap();
        assert_eq!((pos.len(), asked["mots"].as_u64()), (4, Some(12)));
        let words: Vec<&str> = MNEMONIC.split_whitespace().collect();
        let mut proof = json!({});
        for p in &pos {
            proof[format!("mot {p}")] = json!(&words[usize::from(*p) - 1][..4]);
        }
        security_action(&s, "prepare_2fa", &proof).unwrap();
        let secret = s.twofa_setup.lock().unwrap().clone().unwrap().0;
        let code = |step: u64| format!("{:06}", s3m_node::admin::hotp(&secret, step, 6));
        security_action(&s, "confirm_2fa", &json!({ "code": code(1_000_000 / 30) })).unwrap();
        assert_eq!(s.security.lock().unwrap().as_ref().map(|x| x.active), Some(true));
        assert!(rotate_identity(&s, &json!({ "je confirme": true })).is_err(), "sans code : refusé");
        let r = rotate_identity(&s, &json!({ "je confirme": true, "code 2FA": code(1_000_000 / 30 + 1) })).unwrap();
        r["révéler"]["24 mots"].as_str().unwrap().to_string()
    })
    .await;
    stop(sh).await;
    assert_eq!(words.split_whitespace().count(), 24);
    // L'ancienne phrase, compromise, n'est pas gardée sur l'appareil.
    assert!(
        std::fs::read_dir(&dir).unwrap().flatten().all(|e| !e.file_name().to_string_lossy().contains("revoquee")),
        "aucune copie de l'ancienne phrase"
    );
    let (_, new_user) = user_keys(&words, 0).unwrap();
    {
        let s = service.lock().unwrap();
        assert!(s.users.contains_key(&new_user) && !s.users.contains_key(&old_user));
        assert!(s.revoked_users.contains(&old_user));
    }

    // Redémarrage sous la nouvelle identité : anciens fichiers lisibles,
    // rechiffrement proposé et appliqué.
    let sh = open(&path).await;
    let (s, shown) = (sh.clone(), words.clone());
    blocking(move || {
        sync_drive(&s).unwrap().unwrap();
        assert_eq!(read(&s, "/a.txt"), "contenu A");
        let listed = s3m_connector::explorer::action(&s, "explorer_list", &json!({ "chemin": "/" }))
            .unwrap()
            .unwrap();
        assert_eq!(listed["rechiffrer"], true);
        let names: Vec<&str> = listed["entrées"].as_array().unwrap().iter().map(|e| e["nom"].as_str().unwrap()).collect();
        let old = |l: &serde_json::Value, n: &str| {
            l["entrées"].as_array().unwrap().iter().find(|e| e["nom"] == n).unwrap()["ancienne clé"] == true
        };
        assert!(old(&listed, "a.txt") && old(&listed, "b.txt"), "marqués : ancienne clé");
        assert_eq!(listed["éléments à l'ancienne clé"], 5, "a.txt, b.txt, vide.txt et les dossiers");
        assert!(names.contains(&"a.txt") && !names.contains(&".s3m"), "trousseau masqué : {names:?}");
        s3m_connector::explorer::action(&s, "explorer_reencrypt", &json!({ "chemin": "/a.txt" }))
            .unwrap()
            .unwrap();
        sync_drive(&s).unwrap().unwrap();
        assert_eq!(read(&s, "/a.txt"), "contenu A");
        let listed = s3m_connector::explorer::action(&s, "explorer_list", &json!({ "chemin": "/" }))
            .unwrap()
            .unwrap();
        assert!(!old(&listed, "a.txt") && old(&listed, "b.txt"), "a.txt rechiffré, b.txt non");
        let again = s3m_connector::explorer::action(&s, "explorer_reencrypt", &json!({ "chemin": "/a.txt" }))
            .unwrap()
            .unwrap();
        assert!(again["message"].as_str().unwrap().contains("rien à rechiffrer"));
        // Un seul fichier d'un dossier rechiffré : le dossier est reconstruit
        // sous la nouvelle clé, son voisin reste lisible.
        s3m_connector::explorer::action(&s, "explorer_reencrypt", &json!({ "chemin": "/d/x.txt" }))
            .unwrap()
            .unwrap();
        sync_drive(&s).unwrap().unwrap();
        assert_eq!(read(&s, "/d/x.txt"), "contenu X");
        assert_eq!(read(&s, "/d/y.txt"), "contenu Y");
        // Nouvelle phrase, historique neuf : elle peut être revue jusqu'à sa
        // vérification, mais ses mots ne sont jamais dans l'état.
        let st = status(&s);
        s3m_protocol::i18n::assert_no_french(&st);
        let w: Vec<&str> = shown.split(' ').collect();
        assert!(!st.to_string().contains(&w[..3].join(" ")));
        assert!(st["bandeau"].to_string().contains("phrase de récupération n'est pas encore vérifiée"), "{}", st["bandeau"]);
        let kinds = || s.phrase_history.lock().unwrap().events().iter().map(|e| e.kind).collect::<Vec<_>>();
        assert_eq!(kinds(), [Kind::Created, Kind::Shown]);
        assert_eq!(phrase_action(&s, "phrase_show", &json!({})).unwrap()["révéler"]["24 mots"], shown);
        let answer = json!({ "phrase de récupération": shown, "affichages reconnus": "oui" });
        phrase_action(&s, "phrase_verify_whole", &answer).unwrap();
        assert!(phrase_action(&s, "phrase_show", &json!({})).is_err(), "plus affichée une fois vérifiée");
        assert_eq!(kinds(), [Kind::Created, Kind::Shown, Kind::Verified]);
        // Nœud qui ne connaît plus le 2FA (changement de Nœud, Nœud
        // reconstruit) : rappel de réactivation, en tête de l'accueil.
        assert!(st.get("2FA à réactiver").is_none());
        *s.security.lock().unwrap() = Some(Default::default());
        let st = status(&s);
        s3m_protocol::i18n::assert_no_french(&st);
        assert!(st.get("2FA à réactiver").is_some());
        assert_eq!(st["pages simples"][0]["sections"][0], "2FA à réactiver");
        security_action(&s, "forget_2fa", &json!({})).unwrap();
        assert!(status(&s).get("2FA à réactiver").is_none());
        // Remplaçant annoncé par le Nœud (N1) : proposé, jamais suivi seul.
        *s.migration_offer.lock().unwrap() =
            (s3m_connector::bootstrap::Migration::Proposed { to: [9; 32], chained: true }, 1_000_000);
        let st = status(&s);
        s3m_protocol::i18n::assert_no_french(&st);
        let m = &st["remplacement de mon nœud annoncé"];
        assert_eq!(m["_contenu"]["identifiant du nouveau Nœud"], hex::encode([9u8; 32]));
        assert!(m["_contenu"]["_note"].as_str().unwrap().contains("label.migration_note_chained"));
        assert_eq!(st["pages simples"][0]["sections"][0], "remplacement de mon nœud annoncé");
        security_action(&s, "ignore_migration", &json!({ "noeud": hex::encode([9u8; 32]) })).unwrap();
        assert!(status(&s).get("remplacement de mon nœud annoncé").is_none());
    })
    .await;
    stop(sh).await;
    let kept = std::fs::read_to_string(dir.join("user.seed.historique")).unwrap();
    assert!(words.split(' ').filter(|w| w.len() > 4).all(|w| !kept.contains(w)), "aucun mot dans l'historique");
    assert!(!dir.join("data").join(PENDING_PHRASE_FILE).exists() && !dir.join("data").join(PENDING_ROTATION_FILE).exists());
    assert!(!dir.join("data").join("vdf_proof.id").exists()
        || std::fs::read_to_string(dir.join("data").join("vdf_proof.id")).unwrap().trim()
            == hex::encode(s3m_protocol::entries::user_identity(&user_keys(&words, 0).unwrap().0, &new_user).unwrap()),
        "preuve d'identité de la nouvelle identité");

    // Appareil neuf avec la seule nouvelle phrase : clés retrouvées, le
    // fichier jamais rechiffré (ancienne clé) reste lisible.
    let fresh = dir.join("neuf");
    std::fs::create_dir_all(&fresh).unwrap();
    std::fs::copy(dir.join("user.seed"), fresh.join("user.seed")).unwrap();
    let cfg: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let p2 = write_config(&fresh, &addr, cfg["node"]["salt"].as_str().unwrap());
    let sh = open(&p2).await;
    let s = sh.clone();
    blocking(move || {
        assert_eq!(read(&s, "/b.txt"), "contenu B");
        assert_eq!(read(&s, "/a.txt"), "contenu A");
    })
    .await;
    stop(sh).await;

    // Trousseau : recréé s'il disparaît, tant que des éléments en dépendent.
    use s3m_connector::keychain::{Keychain, TREE_PATH};
    use s3m_connector::old_keys::{dismiss, tick, SECTION};
    let sh = open(&path).await;
    let on = |sh: &Arc<Shared>, f: fn(&Arc<Shared>)| {
        let s = sh.clone();
        blocking(move || f(&s))
    };
    let present = |sh: &Arc<Shared>| {
        let s = sh.clone();
        blocking(move || s.drive.as_ref().unwrap().lock().unwrap().stat(TREE_PATH).unwrap().is_some())
    };
    let section = |sh: &Arc<Shared>| {
        let s = sh.clone();
        blocking(move || {
            let st = status(&s);
            s3m_protocol::i18n::assert_no_french(&st);
            st[SECTION]["_contenu"]["état"].as_str().unwrap_or_default().to_string()
        })
    };
    let sync = |s: &Arc<Shared>| {
        let _ = sync_drive(s).unwrap();
    };
    on(&sh, |s| s.drive.as_ref().unwrap().lock().unwrap().remove(TREE_PATH).unwrap()).await;
    on(&sh, sync).await;
    assert!(!present(&sh).await);
    tick(&sh, true).await;
    assert!(present(&sh).await, "recréé");
    on(&sh, sync).await;
    tick(&sh, true).await;
    let counted = sh.old_items.lock().unwrap().unwrap().items;
    assert_eq!(counted, Some(4), "b.txt, y.txt, vide.txt et le dossier vide");
    assert_ne!(section(&sh).await, "");

    // Tout rechiffré, mais une version passée en dépend encore : gardé.
    on(&sh, |s| {
        s3m_connector::explorer::action(s, "explorer_reencrypt", &json!({ "chemin": "/" })).unwrap().unwrap();
    })
    .await;
    on(&sh, sync).await;
    let old = Version { root: None, hash: [1; 32], valid_from: 10, replaced_at: 999_999 };
    *sh.history_known.lock().unwrap() = Some(HistoryView { at: 0, versions: vec![old], retention_s: 1000 });
    tick(&sh, true).await;
    assert_eq!(sh.old_items.lock().unwrap().unwrap().items, Some(0));
    assert!(present(&sh).await, "une version passée en dépend");
    let kept = section(&sh).await;

    // Plus rien n'en dépend : retiré de l'espace, puis de l'appareil.
    *sh.history_known.lock().unwrap() = None;
    let _ = std::fs::remove_file(dir.join("data").join(KNOWN_HISTORY_FILE));
    tick(&sh, true).await;
    assert!(!present(&sh).await);
    assert!(!Keychain::load(&dir.join("data")).unwrap().chain.is_empty(), "pas avant la validation");
    on(&sh, sync).await;
    tick(&sh, true).await;
    let kc = Keychain::load(&dir.join("data")).unwrap();
    assert!(kc.chain.is_empty() && kc.version > 1);
    let removed = section(&sh).await;
    assert!(!removed.is_empty() && removed != kept);
    on(&sh, |s| {
        dismiss(s).unwrap();
        assert_eq!(s.drive.as_ref().unwrap().lock().unwrap().keys().len(), 1);
    })
    .await;
    assert_eq!(section(&sh).await, "");
    tick(&sh, true).await;
    assert!(!present(&sh).await, "pas recréé");
    stop(sh).await;

    // Redémarrage, puis appareil neuf : tout reste lisible sans trousseau.
    let last = dir.join("dernier");
    std::fs::create_dir_all(&last).unwrap();
    std::fs::copy(dir.join("user.seed"), last.join("user.seed")).unwrap();
    let p3 = write_config(&last, &addr, cfg["node"]["salt"].as_str().unwrap());
    for p in [&path, &p3] {
        let sh = open(p).await;
        on(&sh, |s| {
            for (p, t) in [("/a.txt", "contenu A"), ("/b.txt", "contenu B"), ("/d/x.txt", "contenu X"), ("/d/y.txt", "contenu Y")] {
                assert_eq!(read(s, p), t);
            }
        })
        .await;
        stop(sh).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Trousseau caché du lecteur, du dossier synchronisé et de l'Explorateur.
#[test]
fn the_keychain_folder_is_hidden_and_reserved() {
    use s3m_connector::keychain::{hidden, shown};
    for p in ["/.s3m", "/.S3M/cles-anciennes.json", "\\.s3m\\x", ".s3m"] {
        assert!(hidden(p), "{p}");
    }
    for p in ["/", "/.s3m2", "/docs/.s3m", "/s3m"] {
        assert!(!hidden(p), "{p}");
    }
    let l = || vec![(".s3m".to_string(), ()), ("a".to_string(), ())];
    assert_eq!(shown("/", l()).len(), 1);
    assert_eq!(shown("\\", l()).len(), 1);
    assert_eq!(shown("/docs", l()).len(), 2);
}

/// Sans 2FA : changement programmé (72 h), exécuté par le Nœud à
/// l'échéance puis appliqué par le Connecteur.
#[tokio::test(flavor = "multi_thread")]
async fn without_2fa_the_rotation_is_deferred_then_applied() {
    let dir = std::env::temp_dir().join(format!("p2p-rotation-d-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, old_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(old_user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock).await.unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();
    let path = write_config(&dir, &addr, &hex::encode(salt));
    let sh = open(&path).await;
    let s = sh.clone();
    let r = blocking(move || rotate_identity(&s, &json!({ "je confirme": true })).unwrap()).await;
    assert!(r["message"].as_str().unwrap().contains("programmé"), "{r}");
    let next = std::fs::read_to_string(dir.join("data").join(PENDING_PHRASE_FILE)).unwrap();
    assert_eq!(next, r["révéler"]["24 mots"].as_str().unwrap());
    let pending = std::fs::read_to_string(dir.join("data").join(PENDING_ROTATION_FILE)).unwrap();
    assert!(!pending.contains(next.split(' ').next().unwrap()) && !pending.contains("words"), "{pending}");
    assert!(service.lock().unwrap().users.contains_key(&old_user), "rien avant l'échéance");
    // Échéance : le Nœud exécute, le Connecteur applique.
    assert_eq!(service.lock().unwrap().run_due_ops(1_000_000 + s3m_node::user2fa::DEFER_S), 1);
    rotation_tick(&sh).await;
    assert!(!dir.join("data").join(PENDING_ROTATION_FILE).exists() && !dir.join("data").join(PENDING_PHRASE_FILE).exists());
    assert!(sh.restart_identity.load(std::sync::atomic::Ordering::SeqCst));
    let words = std::fs::read_to_string(dir.join("user.seed")).unwrap();
    let (_, new_user) = user_keys(&words, 0).unwrap();
    assert!(service.lock().unwrap().users.contains_key(&new_user));
    stop(sh).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Un appareil redémarré reste le même appareil pour son Nœud : pas
/// d'alerte « nouvel appareil » à chaque démarrage.
#[tokio::test(flavor = "multi_thread")]
async fn a_restarted_connector_is_the_same_device_for_its_node() {
    let dir = std::env::temp_dir().join(format!("p2p-device-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock).await.unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();
    let path = write_config(&dir, &addr, &hex::encode(salt));
    for _ in 0..2 {
        let sh = open(&path).await;
        watch_once(&sh).await;
        stop(sh).await;
    }
    let s = service.lock().unwrap();
    assert_eq!(s.devices[&user].len(), 1, "même appareil");
    assert!(s.channel.outbox.sent.is_empty(), "aucune alerte");
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Appareils nommés : renommage, fusion des appareils publiés par les
/// autres, oubli ; les messages du Nœud affichent le nom.
#[tokio::test(flavor = "multi_thread")]
async fn devices_are_named_merged_and_shown_in_node_messages() {
    use s3m_protocol::entries::DeviceRec;
    let dir = std::env::temp_dir().join(format!("p2p-devices-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let path = write_config(&dir, "/ip4/127.0.0.1/tcp/9/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN", "07070707070707070707070707070707");
    let sh = open(&path).await;
    let s = sh.clone();
    blocking(move || {
        device_action(&s, "rename_device", &json!({ "nom": "PC bureau" })).unwrap();
        let st = status(&s);
        s3m_protocol::i18n::assert_no_french(&st);
        let rows = st["mes appareils"]["_contenu"].as_array().unwrap().clone();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["nom"]["_texte"], "PC bureau");
        assert_eq!(rows[0]["nom"]["_badge"], "Cet appareil");
        // Ajout d'un contact : lecture du QR code de son identifiant.
        assert_eq!(st["contacts"]["_formulaires"][0]["panneau"]["formulaires"][0]["scanner"], "identifiant");
        let fp = rows[0]["empreinte"].as_str().unwrap().to_string();
        // Un autre appareil publie sa ligne.
        let other = DeviceRec { device_id: [9; 16], peer_id: vec![1, 2, 3], name: "Portable".into(), added_at: 5, updated_at: 5, deleted: false };
        adopt_devices(&s, std::slice::from_ref(&other));
        assert_eq!(status(&s)["mes appareils"]["_contenu"].as_array().unwrap().len(), 2);
        let other_fp = s3m_protocol::pseudo::fingerprint(&other.peer_id);
        let t = name_devices(&s, &format!("Sécurité : un nouvel appareil s'est connecté à votre compte (appareil {other_fp})."));
        assert!(t.contains("« Portable »"), "{t}");
        let t = name_devices(&s, "Sécurité : un nouvel appareil s'est connecté à votre compte (appareil AAAA-BBBB-CCCC).");
        assert!(t.contains("n'est connu d'aucun"), "{t}");
        assert!(name_devices(&s, &fp).contains("PC bureau"));
        device_action(&s, "forget_device", &json!({ "appareil": hex::encode([9u8; 16]) })).unwrap();
        assert_eq!(status(&s)["mes appareils"]["_contenu"].as_array().unwrap().len(), 1);
        // Cet appareil oublié ailleurs : réinscrit à la fusion.
        let me = s.devices.lock().unwrap()[0].clone();
        adopt_devices(&s, &[DeviceRec { deleted: true, updated_at: me.updated_at + 10, ..me }]);
        assert_eq!(status(&s)["mes appareils"]["_contenu"].as_array().unwrap().len(), 1);
    })
    .await;
    stop(sh).await;
    assert!(dir.join("data").join("appareils.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Autres appareils (`securite.incidents-compromissions#autres-appareils`) :
/// l'appareil coché passe seul à la nouvelle identité, l'autre demande la
/// nouvelle phrase ; leurs modifications en attente sont envoyées ensuite.
#[tokio::test(flavor = "multi_thread")]
async fn other_devices_follow_the_rotation_and_keep_their_pending_changes() {
    let dir = std::env::temp_dir().join(format!("p2p-rotation-o-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (_, old_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(old_user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock).await.unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();
    let config = |name: &str| {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("user.seed"), MNEMONIC).unwrap();
        write_config(&d, &addr, &hex::encode(salt))
    };
    let (pa, pb, pc) = (config("a"), config("b"), config("c"));
    async fn sync(sh: &Arc<Shared>) {
        let s = sh.clone();
        blocking(move || sync_drive(&s).unwrap().unwrap()).await;
    }
    async fn write(sh: &Arc<Shared>, p: &'static str, t: &'static str) {
        let s = sh.clone();
        blocking(move || put(&s, p, t)).await;
    }
    async fn content(sh: &Arc<Shared>, p: &'static str) -> String {
        let s = sh.clone();
        blocking(move || read(&s, p)).await
    }

    let a = open(&pa).await;
    // B connecté avant le premier fichier : il le voit quand même
    // (`protocols.write-queue#appareil-au-repos`).
    let b = open(&pb).await;
    watch_once(&b).await;
    write(&a, "/a.txt", "de A").await;
    sync(&a).await;
    let c = open(&pc).await;
    for x in [&a, &b, &c] {
        watch_once(x).await;
    }
    for x in [&b, &c] {
        follow_remote_root(x).await;
        assert_eq!(content(x, "/a.txt").await, "de A");
    }
    // Modifications pas encore envoyées.
    write(&b, "/b.txt", "de B").await;
    write(&c, "/c.txt", "de C").await;

    // A connaît B par son nom ; C n'est vu que par le Nœud.
    let rec = |x: &Arc<Shared>, name: &str| s3m_protocol::entries::DeviceRec {
        device_id: x.device_id,
        peer_id: x.session.client().peer_id().to_bytes(),
        name: name.into(),
        added_at: 5,
        updated_at: 5,
        deleted: false,
    };
    a.channel.lock().unwrap().received.clear();
    adopt_devices(&a, &[rec(&b, "Portable")]);
    *a.device_seen.lock().unwrap() = a.session.list_devices().await.unwrap().into_iter().map(|d| (d.peer_id.clone(), d)).collect();
    let field = |x: &Arc<Shared>| format!("appareil:{}", hex::encode(x.session.client().peer_id().to_bytes()));
    let form = |a: &Arc<Shared>| {
        let st = status(a);
        st["actions"].as_array().unwrap().iter().find(|f| f["nom"] == "rotate_identity").unwrap().clone()
    };
    let f = form(&a);
    s3m_protocol::i18n::assert_no_french(&f);
    assert_eq!(f["valeurs"][field(&b)], true, "nommé, jamais annoncé : coché");
    assert_eq!(f["valeurs"][field(&c)], false, "inconnu : décoché");
    assert!(f["valeurs"].get(field(&a)).is_none(), "pas cet appareil");
    // Annoncé par le Nœud : décoché, même nommé.
    let fp = s3m_protocol::pseudo::fingerprint(&b.session.client().peer_id().to_bytes());
    a.channel.lock().unwrap().received.push(serde_json::from_value(json!({ "kind": "Info", "seq": 1, "timestamp": 1, "text": format!("nouvel appareil {fp}"), "successor": null, "personal": true })).unwrap());
    assert_eq!(form(&a)["valeurs"][field(&b)], false);

    // Changement d'identité, B coché, C non ; exécuté à l'échéance.
    let s = a.clone();
    let values = json!({ "je confirme": true, field(&b): true, field(&c): false });
    let words = blocking(move || rotate_identity(&s, &values).unwrap()["révéler"]["24 mots"].as_str().unwrap().to_string()).await;
    watch_once(&b).await;
    assert!(!b.restart_identity.load(std::sync::atomic::Ordering::SeqCst), "rien avant l'échéance");
    assert_eq!(service.lock().unwrap().run_due_ops(1_000_000 + s3m_node::user2fa::DEFER_S), 1);
    rotation_tick(&a).await;
    stop(a).await;
    let a = open(&pa).await;
    sync(&a).await;
    s3m_connector::old_keys::tick(&a, true).await;
    sync(&a).await;
    let (_, new_user) = user_keys(&words, 0).unwrap();

    // B : rien à saisir, pas de phrase à noter.
    watch_once(&b).await;
    assert!(b.restart_identity.load(std::sync::atomic::Ordering::SeqCst));
    stop(b).await;
    let b = open(&pb).await;
    assert_eq!(b.pub_user, new_user);
    let st = status(&b);
    s3m_protocol::i18n::assert_no_french(&st);
    assert!(st.get("identité renouvelée").is_some());
    assert!(b.phrase_history.lock().unwrap().can_show(), "pas encore vérifiée");
    sync(&b).await;
    s3m_connector::old_keys::tick(&b, true).await;
    assert_eq!(content(&b, "/a.txt").await, "de A");
    assert_eq!(content(&b, "/b.txt").await, "de B");

    // C : la phrase est demandée, une seule fois comprise.
    watch_once(&c).await;
    assert!(!c.restart_identity.load(std::sync::atomic::Ordering::SeqCst));
    let st = status(&c);
    s3m_protocol::i18n::assert_no_french(&st);
    assert!(st.get("identité remplacée").is_some());
    let s = c.clone();
    let w = words.clone();
    blocking(move || {
        let enter = |t: &str| s3m_connector::rotation::action(&s, "enter_new_phrase", &json!({ "phrase de récupération": t }));
        assert!(enter("abandon abandon").unwrap_err().contains("invalide"));
        assert!(enter(MNEMONIC).unwrap_err().contains("ancienne phrase"));
        let other = generate_mnemonic().unwrap();
        assert!(enter(&other).unwrap_err().contains("ne connaît pas"));
        enter(&w).unwrap();
    })
    .await;
    stop(c).await;
    let c = open(&pc).await;
    assert_eq!(c.pub_user, new_user);
    assert!(status(&c).get("identité remplacée").is_none());
    sync(&c).await;
    s3m_connector::old_keys::tick(&c, true).await;
    follow_remote_root(&a).await;
    for x in [&a, &c] {
        for (p, t) in [("/a.txt", "de A"), ("/b.txt", "de B"), ("/c.txt", "de C")] {
            assert_eq!(content(x, p).await, t, "{p}");
        }
    }
    // Aucune copie de conflit, trousseau compris.
    let s = c.clone();
    let names = |dir: &'static str| {
        let s = s.clone();
        blocking(move || {
            let mut n: Vec<String> = s.drive.as_ref().unwrap().lock().unwrap().list(dir).unwrap().into_iter().map(|(n, _)| n).collect();
            n.sort();
            n
        })
    };
    assert_eq!(names("/").await, [".s3m", ".shared", "a.txt", "b.txt", "c.txt"]);
    assert_eq!(names("/.s3m").await, ["cles-anciennes.json"]);
    drop(s);
    for x in [a, b, c] {
        stop(x).await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Un autre appareil valide une version juste avant l'échéance, l'appareil
/// d'origine éteint : la nouvelle identité ouvre quand même cette version,
/// sans attendre le retour de l'autre appareil
/// (`securite.incidents-compromissions#rotation-user`).
#[tokio::test(flavor = "multi_thread")]
async fn a_version_written_just_before_the_rotation_stays_readable() {
    let dir = std::env::temp_dir().join(format!("p2p-rotation-l-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (_, old_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(old_user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock).await.unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();
    let config = |name: &str| {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("user.seed"), MNEMONIC).unwrap();
        write_config(&d, &addr, &hex::encode(salt))
    };
    let (pa, pb) = (config("a"), config("b"));
    async fn send(sh: &Arc<Shared>, p: &'static str, t: &'static str) {
        let s = sh.clone();
        blocking(move || {
            put(&s, p, t);
            sync_drive(&s).unwrap().unwrap()
        })
        .await;
    }
    let a = open(&pa).await;
    send(&a, "/a.txt", "de A").await;
    let s = a.clone();
    blocking(move || rotate_identity(&s, &json!({ "je confirme": true })).unwrap()).await;
    stop(a).await;
    let b = open(&pb).await;
    watch_once(&b).await;
    follow_remote_root(&b).await;
    send(&b, "/b.txt", "de B").await;
    stop(b).await;
    assert_eq!(service.lock().unwrap().run_due_ops(1_000_000 + s3m_node::user2fa::DEFER_S), 1);

    let a = open(&pa).await;
    rotation_tick(&a).await;
    assert!(a.restart_identity.load(std::sync::atomic::Ordering::SeqCst));
    stop(a).await;
    let a = open(&pa).await;
    assert_ne!(a.pub_user, old_user);
    send(&a, "/c.txt", "encore A").await;
    let s = a.clone();
    blocking(move || {
        for (p, t) in [("/a.txt", "de A"), ("/b.txt", "de B"), ("/c.txt", "encore A")] {
            assert_eq!(read(&s, p), t, "{p}");
        }
    })
    .await;
    stop(a).await;
    let _ = std::fs::remove_dir_all(&dir);
}
