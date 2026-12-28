//! Modification massive (`protocols.historique-versions#modification-massive`) :
//! deux appareils de la même identité sur un vrai Nœud. Le poste d'origine
//! écrit une modification massive que son propre garde-fou laisse passer
//! (bug) ; l'autre appareil refuse de l'adopter, bloque l'espace et nomme
//! le poste d'origine ; l'Utilisateur restaure l'espace, qui converge sur le
//! poste d'origine, puis lève le blocage. Une seconde modification massive
//! est validée depuis le poste d'origine et adoptée par l'autre.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use serde_json::{json, Value};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x17; 32];
const FILES: usize = 12;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

fn config(dir: &std::path::Path, device: &str, addr: &str, salt: &[u8; 16]) -> Config {
    Config {
        seed_file: dir.join("user.seed"),
        identity_index: 0,
        data_dir: dir.join(device),
        node: NodeLink { addr: addr.into(), node_id: hex::encode(pk(&NODE)), salt: hex::encode(salt) },
        api_port: 0,
        q_max_bytes: DEFAULT_Q_MAX_BYTES,
        watch_interval_s: 3600,
        // Accès web : espace ouvert sans lecteur monté (un vrai montage
        // entrerait en collision entre tests parallèles, 0xD0000035).
        mount_point: None,
        access: Some("web".into()),
        folder: None,
        dht_bootstrap: vec![],
        auto_attach: true,
        emergency_write: true,
        n_secours: 4,
        free_after_days: 0,
        always_free: false,
        free_dispersed_only: false,
        keep_offline: vec![],
        cache_dir: None,
        cache_max_bytes: s3m_connector::block_cache::DEFAULT_MAX_BYTES,
        audit: Default::default(),
        source: None,
    }
}

/// Écrit `tag` dans les `FILES` fichiers de `/f` (création au besoin).
fn write_all(sh: &Shared, tag: &str) {
    let mut d = sh.drive.as_ref().unwrap().lock().unwrap();
    if d.stat("/f").unwrap().is_none() {
        d.create("/f", true).unwrap();
    }
    for i in 0..FILES {
        let p = format!("/f/{i}.txt");
        if d.stat(&p).unwrap().is_none() {
            d.create(&p, false).unwrap();
        }
        d.set_size(&p, 0).unwrap();
        d.write(&p, 0, format!("{tag} {i}").as_bytes()).unwrap();
    }
}

fn read(sh: &Shared, i: usize) -> String {
    let mut d = sh.drive.as_ref().unwrap().lock().unwrap();
    String::from_utf8(d.read(&format!("/f/{i}.txt"), 0, 100).unwrap()).unwrap()
}

fn root(sh: &Shared) -> [u8; 32] {
    sh.drive.as_ref().unwrap().lock().unwrap().root_hash()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mass_change_is_held_by_the_other_devices_restored_then_approved() {
    let dir = std::env::temp_dir().join(format!("p2p-mass-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, pub_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(pub_user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock.clone())
        .await
        .unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();
    // Poste d'origine (A) et autre appareil (B).
    let (a, _) = start(config(&dir, "a", &addr, &salt), clock.clone()).await.unwrap();
    let (b, _) = start(config(&dir, "b", &addr, &salt), clock.clone()).await.unwrap();
    let peer_a = a.session.client().peer_id().to_bytes();
    assert_ne!(peer_a, b.session.client().peer_id().to_bytes());
    // Seuil réglé par l'Utilisateur sur B : 10 ; A ne l'a pas encore reçu
    // et garde 100 (son garde-fou laisse passer : c'est le « bug »).
    let set = |sh: &Arc<Shared>, n: &str| mass_change_action(sh, "set_mass_change_threshold", &json!({ "seuil": n }));
    let (a2, b2) = (a.clone(), b.clone());
    tokio::task::spawn_blocking(move || {
        assert!(set(&b2, "5").unwrap_err().contains("10"));
        set(&b2, "10").unwrap();
        assert_eq!(mass_threshold(&b2), 10);
        assert_eq!(mass_threshold(&a2), MASS_CHANGE);
        // Version d'origine, écrite par A et adoptée par B (ajouts : jamais
        // massifs).
        write_all(&a2, "original");
        sync_drive(&a2).unwrap().unwrap();
    })
    .await
    .unwrap();
    let r1 = root(&a);
    // B, appareil neuf, reprend la version du Nœud.
    adopt_known_root(&b).await;
    assert_eq!(root(&b), r1);

    // A modifie les 12 fichiers d'un coup : son garde-fou (100) ne réagit pas.
    let a2 = a.clone();
    tokio::task::spawn_blocking(move || {
        write_all(&a2, "abîmé");
        sync_drive(&a2).unwrap().unwrap();
        assert!(!a2.paused.load(Relaxed));
    })
    .await
    .unwrap();
    let suspect = root(&a);
    assert_ne!(suspect, r1);

    // B relève la racine : modification massive, non adoptée, espace bloqué
    // en nommant A.
    assert!(!follow_remote_root(&b).await);
    assert_eq!(root(&b), r1, "B garde la version saine");
    let alert = b.session.space_guard().alert.expect("espace bloqué");
    assert_eq!(alert.origin_peer_id, peer_a);
    assert_eq!(alert.suspect_root, suspect.to_vec());
    assert_eq!(alert.changed as usize, FILES);
    let fp = s3m_protocol::pseudo::fingerprint(&peer_a);
    let tray_b = tray_view(&b).text;
    assert!(tray_b.contains(&fp) && tray_b.contains("par l'appareil"), "{tray_b}");
    // A l'apprend à sa relève suivante (~30 s), comme « cet appareil ».
    assert!(!follow_remote_root(&a).await);
    let tray_a = tray_view(&a).text;
    assert!(tray_a.contains("par cet appareil"), "{tray_a}");
    // Décisions proposées sur chaque appareil, sans texte français en transit.
    let st: Value = status(&a);
    s3m_protocol::i18n::assert_no_french(&st);
    let forms = st["historique des versions"]["_formulaires"].as_array().unwrap().clone();
    let names: Vec<&str> = forms.iter().filter_map(|f| f["nom"].as_str()).collect();
    // Un seul bloc ; version déjà chez le Nœud : rien à annuler ici.
    assert_eq!(names[0], "mass_change");
    assert_eq!(choices(&st), ["approve_mass_change", "lift_space_freeze"]);
    // Le seuil se règle sur la ligne qui l'affiche, pas dans un formulaire à part.
    assert!(!names.contains(&"set_mass_change_threshold"));
    let seuil = st["actions"].as_array().unwrap().iter().find(|f| f["nom"] == "set_mass_change_threshold").unwrap();
    assert_eq!(seuil["section"], "historique des versions");
    assert_eq!(seuil["remplace"]["seuil"], "seuil de modification massive");
    // L'Utilisateur garde le blocage : A ne peut plus rien écrire.
    let a2 = a.clone();
    let refused = tokio::task::spawn_blocking(move || {
        let mut d = a2.drive.as_ref().unwrap().lock().unwrap();
        d.create("/nouveau.txt", false).unwrap();
        d.write("/nouveau.txt", 0, b"x").unwrap();
        d.sync().map(|_| ()).map_err(|e| e.to_string())
    })
    .await
    .unwrap();
    assert!(refused.unwrap_err().contains("bloqué"));
    // ... et restaure tout l'espace depuis B à la version d'origine.
    let b2 = b.clone();
    tokio::task::spawn_blocking(move || {
        let act = |name: &str, v: Value| s3m_connector::explorer::action(&b2, name, &v).unwrap();
        let all = act("explorer_versions", json!({ "chemin": "/" })).unwrap();
        let id = all["versions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["version"].as_str() == Some(&hex::encode(r1)))
            .map(|v| v["version"].as_str().unwrap().to_string())
            .expect("version d'origine dans l'historique");
        act("explorer_restore_all", json!({ "version": id })).unwrap();
    })
    .await
    .unwrap();
    assert_eq!(root(&b), r1, "restauration instantanée sur l'appareil qui restaure");
    assert_eq!(service.lock().unwrap().users[&pub_user].root, r1);
    assert!(b.session.space_guard().alert.is_some(), "le blocage reste");
    // A (son ajout écarté) converge à sa relève suivante, sans contrôle.
    let a2 = a.clone();
    tokio::task::spawn_blocking(move || {
        let mut d = a2.drive.as_ref().unwrap().lock().unwrap();
        d.remove("/nouveau.txt").unwrap();
    })
    .await
    .unwrap();
    assert_eq!(a.drive.as_ref().unwrap().lock().unwrap().pending(), 0);
    assert!(follow_remote_root(&a).await);
    assert_eq!(root(&a), r1);
    assert_eq!(read(&a, 3), "original 3");
    // A nettoyé : levée du blocage (sans valider la modification).
    let b2 = b.clone();
    tokio::task::spawn_blocking(move || mass_change_action(&b2, "lift_space_freeze", &json!({})).unwrap())
        .await
        .unwrap();
    assert!(b.session.space_guard().alert.is_none());

    // Seconde modification massive, voulue cette fois : validée depuis le
    // poste d'origine, adoptée par B sans nouveau blocage.
    let a2 = a.clone();
    tokio::task::spawn_blocking(move || {
        write_all(&a2, "réorganisé");
        sync_drive(&a2).unwrap().unwrap();
    })
    .await
    .unwrap();
    let wanted = root(&a);
    assert!(!follow_remote_root(&b).await);
    assert!(b.session.space_guard().alert.is_some());
    assert!(!follow_remote_root(&a).await);
    let a2 = a.clone();
    tokio::task::spawn_blocking(move || mass_change_action(&a2, "approve_mass_change", &json!({})).unwrap())
        .await
        .unwrap();
    assert!(follow_remote_root(&b).await, "version validée adoptée");
    assert_eq!(root(&b), wanted);
    assert_eq!(read(&b, 0), "réorganisé 0");
    assert!(b.session.space_guard().alert.is_none());

    stop(a).await;
    stop(b).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Choix proposés dans le bloc de décision.
fn choices(st: &Value) -> Vec<String> {
    let forms = st["historique des versions"]["_formulaires"].as_array().unwrap();
    let blocks: Vec<&Value> = forms.iter().filter(|f| f["nom"] == "mass_change").collect();
    assert!(blocks.len() <= 1, "un seul bloc");
    blocks
        .iter()
        .flat_map(|f| f["décisions"].as_array().unwrap())
        .map(|d| d["nom"].as_str().unwrap().to_string())
        .collect()
}

/// Nœud d'essai et deux appareils de la même identité, seuil de 10.
async fn two_devices(dir: &std::path::Path) -> (Arc<Shared>, Arc<Shared>, BlockServer) {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, pub_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(pub_user, UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service, clock.clone()).await.unwrap();
    let addr = node.listen_addr().await.unwrap().to_string();
    let (a, _) = start(config(dir, "a", &addr, &salt), clock.clone()).await.unwrap();
    let (b, _) = start(config(dir, "b", &addr, &salt), clock).await.unwrap();
    for sh in [&a, &b] {
        *sh.mass_threshold.lock().unwrap() = (10, 1);
    }
    (a, b, node)
}

/// Exécute `f` hors des fils du runtime.
async fn off<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

fn left(sh: &Shared, dir: &str) -> usize {
    sh.drive.as_ref().unwrap().lock().unwrap().list(dir).map(|l| l.len()).unwrap_or(0)
}

/// `protocols.historique-versions#seuil` : un dossier supprimé compte avec
/// son contenu ; un dossier renommé ou déplacé ne compte pas, ni sur le poste
/// qui écrit ni sur les autres ; la retenue tient jusqu'à la décision.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_folder_counts_with_its_content_and_a_moved_one_does_not() {
    let dir = std::env::temp_dir().join(format!("p2p-mass-dir-{}", std::process::id()));
    let (a, b, _node) = two_devices(&dir).await;
    let a2 = a.clone();
    off(move || {
        write_all(&a2, "original");
        sync_drive(&a2).unwrap().unwrap();
        a2.drive.as_ref().unwrap().lock().unwrap().create("/rangé", true).unwrap();
        sync_drive(&a2).unwrap().unwrap();
    })
    .await;
    adopt_known_root(&b).await;
    let a2 = a.clone();
    off(move || {
        a2.drive.as_ref().unwrap().lock().unwrap().rename("/f", "/rangé/g", false).unwrap();
        assert!(sync_drive(&a2).unwrap().unwrap() > 0);
        assert!(!a2.mass_change.load(Relaxed), "déplacement : rien n'est perdu");
    })
    .await;
    assert!(follow_remote_root(&b).await, "déplacement adopté par l'autre appareil");
    let moved = root(&a);
    let a2 = a.clone();
    off(move || {
        s3m_connector::explorer::action(&a2, "explorer_delete", &json!({ "chemin": "/rangé/g" })).unwrap().unwrap();
        // Retenue : aucune synchronisation suivante ne passe sans accord.
        for _ in 0..3 {
            assert_eq!(sync_drive(&a2).unwrap().unwrap(), 0);
        }
        assert!(a2.mass_change.load(Relaxed) && a2.paused.load(Relaxed));
    })
    .await;
    assert_eq!(root(&a), moved, "rien n'est parti");
    let alert = a.session.space_guard().alert.expect("espace bloqué");
    assert_eq!(alert.changed as usize, FILES + 1, "le dossier et ses fichiers");
    let st: Value = status(&a);
    assert!(st["bandeau"][0]["texte"].as_str().unwrap().contains("synchronisation bloquée"), "{}", st["bandeau"]);
    s3m_protocol::i18n::assert_no_french(&st);
    let a2 = a.clone();
    off(move || {
        mass_change_action(&a2, "approve_mass_change", &json!({})).unwrap();
        for _ in 0..200 {
            let _ = sync_drive(&a2);
            if !a2.mass_change.load(Relaxed) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!a2.mass_change.load(Relaxed), "validée");
    })
    .await;
    assert_ne!(root(&a), moved);
    assert_eq!(left(&a, "/rangé"), 0);
    stop(a).await;
    stop(b).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// `protocols.historique-versions#decision` : blocage levé depuis un autre
/// appareil sans valider, la modification retenue ne part pas ; annulée sur
/// son appareil, les fichiers reviennent et les nouveaux restent. Validée
/// depuis un autre appareil, elle part.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_change_is_not_sent_when_the_lock_is_only_lifted_and_can_be_undone() {
    let dir = std::env::temp_dir().join(format!("p2p-mass-lift-{}", std::process::id()));
    let (a, b, _node) = two_devices(&dir).await;
    let a2 = a.clone();
    off(move || {
        write_all(&a2, "original");
        sync_drive(&a2).unwrap().unwrap();
    })
    .await;
    adopt_known_root(&b).await;
    let sane = root(&a);
    let hold = |tag: &'static str| {
        let a = a.clone();
        off(move || {
            write_all(&a, tag);
            assert_eq!(sync_drive(&a).unwrap().unwrap(), 0);
            assert!(a.mass_change.load(Relaxed) && a.held_freeze.load(Relaxed));
        })
    };
    hold("abîmé").await;
    let st = status(&a);
    s3m_protocol::i18n::assert_no_french(&st);
    assert_eq!(choices(&st), ["approve_mass_change", "discard_mass_change", "lift_space_freeze"]);
    // B l'apprend et lève le blocage sans valider.
    follow_remote_root(&b).await;
    assert!(b.session.space_guard().alert.is_some());
    assert_eq!(choices(&status(&b)), ["approve_mass_change", "lift_space_freeze"], "rien à annuler sur B");
    let b2 = b.clone();
    off(move || mass_change_action(&b2, "lift_space_freeze", &json!({})).unwrap()).await;
    watch_held_freeze(&a).await;
    let a2 = a.clone();
    off(move || {
        for _ in 0..3 {
            assert_eq!(sync_drive(&a2).unwrap().unwrap(), 0, "toujours retenue");
        }
    })
    .await;
    assert!(a.mass_change.load(Relaxed));
    assert!(a.session.space_guard().alert.is_none(), "pas de nouveau blocage");
    assert_eq!(root(&a), sane);
    assert_eq!(choices(&status(&a)), ["resume_after_mass_change", "discard_mass_change"]);
    // Annulée sur A : fichiers d'avant, nouveau fichier gardé.
    let a2 = a.clone();
    off(move || {
        let mut d = a2.drive.as_ref().unwrap().lock().unwrap();
        d.create("/nouveau.txt", false).unwrap();
        d.write("/nouveau.txt", 0, b"neuf").unwrap();
        drop(d);
        let r = mass_change_action(&a2, "discard_mass_change", &json!({})).unwrap();
        assert!(r["message"].as_str().unwrap().starts_with("12 changement"), "{r}");
        assert!(mass_change_action(&a2, "discard_mass_change", &json!({})).is_err(), "plus rien à annuler");
        sync_drive(&a2).unwrap().unwrap();
        assert_eq!(a2.drive.as_ref().unwrap().lock().unwrap().read("/nouveau.txt", 0, 10).unwrap(), b"neuf");
    })
    .await;
    assert!(!a.mass_change.load(Relaxed) && !a.paused.load(Relaxed));
    let a2 = a.clone();
    assert_eq!(off(move || read(&a2, 3)).await, "original 3");
    assert!(follow_remote_root(&b).await, "B suit, sans alerte");
    assert!(choices(&status(&a)).is_empty());
    // Nouvelle modification retenue, validée depuis B : elle part.
    hold("voulu").await;
    follow_remote_root(&b).await;
    let b2 = b.clone();
    off(move || mass_change_action(&b2, "approve_mass_change", &json!({})).unwrap()).await;
    watch_held_freeze(&a).await;
    assert!(!a.mass_change.load(Relaxed));
    let a2 = a.clone();
    off(move || {
        let _ = sync_drive(&a2);
        assert_eq!(a2.drive.as_ref().unwrap().lock().unwrap().pending(), 0, "envoyée");
    })
    .await;
    assert!(follow_remote_root(&b).await);
    let b2 = b.clone();
    assert_eq!(off(move || read(&b2, 3)).await, "voulu 3");
    stop(a).await;
    stop(b).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Suppressions une par une, chacune synchronisée (Explorateur) : elles
/// s'additionnent, sur le poste qui écrit comme sur les autres.
#[tokio::test(flavor = "multi_thread")]
async fn small_batches_add_up_to_a_mass_change() {
    let dir = std::env::temp_dir().join(format!("p2p-mass-batch-{}", std::process::id()));
    let (a, b, _node) = two_devices(&dir).await;
    let a2 = a.clone();
    off(move || {
        write_all(&a2, "original");
        sync_drive(&a2).unwrap().unwrap();
    })
    .await;
    adopt_known_root(&b).await;
    // A n'a pas encore reçu le seuil de B : son garde-fou laisse passer.
    *a.mass_threshold.lock().unwrap() = (100, 1);
    let delete = |sh: &Arc<Shared>, from: usize, to: usize| {
        let sh = sh.clone();
        off(move || {
            for i in from..to {
                sh.drive.as_ref().unwrap().lock().unwrap().remove(&format!("/f/{i}.txt")).unwrap();
                sync_drive(&sh).unwrap().unwrap();
            }
        })
    };
    delete(&a, 0, 6).await;
    assert!(follow_remote_root(&b).await, "6 éléments : sous le seuil");
    delete(&a, 6, 9).await;
    assert!(follow_remote_root(&b).await, "9 éléments : sous le seuil");
    *a.mass_threshold.lock().unwrap() = (10, 1);
    // Dixième suppression : A la retient.
    delete(&a, 9, 12).await;
    assert!(a.mass_change.load(Relaxed));
    assert_eq!(a.session.space_guard().alert.expect("espace bloqué").changed, 10);
    assert_eq!(left(&b, "/f"), 3);
    // Même suite de paquets, garde-fou de A muet : B la retient.
    let a2 = a.clone();
    off(move || mass_change_action(&a2, "lift_space_freeze", &json!({})).unwrap()).await;
    *a.mass_threshold.lock().unwrap() = (100, 1);
    a.mass_change.store(false, Relaxed);
    let recent: Vec<String> = (0..9).map(|i| format!("/f/{i}.txt")).collect();
    b.mass_recent_remote.lock().unwrap().add(recent, 1_000_000);
    let a2 = a.clone();
    off(move || sync_drive(&a2).unwrap().unwrap()).await;
    assert!(!follow_remote_root(&b).await, "12 éléments en plusieurs versions");
    assert_eq!(b.session.space_guard().alert.expect("espace bloqué").changed, 12);
    assert_eq!(left(&b, "/f"), 3, "B garde ses fichiers");
    stop(a).await;
    stop(b).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// `protocols.historique-versions#detection` : le seuil est contrôlé dès
/// quelques secondes de calme, sans attendre l'échéance de l'envoi ; sous le
/// seuil, rien n'est retenu et rien ne part.
#[tokio::test(flavor = "multi_thread")]
async fn a_mass_deletion_is_held_within_seconds_without_waiting_for_the_sync() {
    let dir = std::env::temp_dir().join(format!("p2p-mass-fast-{}", std::process::id()));
    let (a, b, _node) = two_devices(&dir).await;
    let a2 = a.clone();
    off(move || {
        write_all(&a2, "original");
        sync_drive(&a2).unwrap().unwrap();
    })
    .await;
    stop(b).await;
    let sent = root(&a);
    let remove = |p: &'static str| {
        let a = a.clone();
        off(move || a.drive.as_ref().unwrap().lock().unwrap().remove_tree(p).unwrap())
    };
    remove("/f/0.txt").await;
    tokio::time::sleep(MASS_CHECK_QUIET + std::time::Duration::from_secs(3)).await;
    assert!(!a.mass_change.load(Relaxed), "un seul fichier : rien n'est retenu");
    // Dossier entier : une seule modification en attente, tout son contenu.
    remove("/f").await;
    let t = std::time::Instant::now();
    while a.session.space_guard().alert.is_none() {
        assert!(t.elapsed().as_secs() < 20, "espace bloqué sans synchronisation");
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert!(t.elapsed() >= MASS_CHECK_QUIET, "après le calme seulement");
    assert!(a.mass_change.load(Relaxed) && a.paused.load(Relaxed));
    assert_eq!(a.session.space_guard().alert.unwrap().changed, FILES as u32 + 1);
    assert_eq!(root(&a), sent, "rien n'est parti");
    // Validée : elle part, sans être retenue de nouveau.
    let a2 = a.clone();
    off(move || {
        mass_change_action(&a2, "approve_mass_change", &json!({})).unwrap();
        sync_drive(&a2).unwrap().unwrap();
    })
    .await;
    tokio::time::sleep(MASS_CHECK_QUIET + std::time::Duration::from_secs(2)).await;
    assert!(!a.mass_change.load(Relaxed) && a.session.space_guard().alert.is_none());
    assert_ne!(root(&a), sent);
    stop(a).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Nœud hôte absent (`protocols.historique-versions#detection`) : la
/// suppression massive est retenue et signalée sans attendre son retour, et
/// rien ne part chez les Nœuds de secours.
#[tokio::test(flavor = "multi_thread")]
async fn a_mass_change_is_held_while_the_node_is_away() {
    let dir = std::env::temp_dir().join(format!("p2p-mass-away-{}", std::process::id()));
    let (a, b, node) = two_devices(&dir).await;
    let a2 = a.clone();
    off(move || {
        write_all(&a2, "original");
        sync_drive(&a2).unwrap().unwrap();
    })
    .await;
    stop(b).await;
    drop(node);
    let a2 = a.clone();
    let t = std::time::Instant::now();
    off(move || {
        // Comme l'Explorateur de Windows : le contenu, puis le dossier.
        let mut d = a2.drive.as_ref().unwrap().lock().unwrap();
        for i in 0..FILES {
            d.remove(&format!("/f/{i}.txt")).unwrap();
        }
        d.remove("/f").unwrap();
    })
    .await;
    eprintln!("supprimé en {:?}", t.elapsed());
    s3m_connector::daemon::sync_now(&a);
    while !a.mass_change.load(Relaxed) && t.elapsed().as_secs() < 90 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    eprintln!("retenu en {:?}", t.elapsed());
    assert!(a.mass_change.load(Relaxed), "retenue sans le Nœud");
    let a2 = a.clone();
    let v = off(move || tray_view(&a2)).await;
    eprintln!("icône en {:?}", t.elapsed());
    assert_eq!(v.text, MASS_CHANGE_TEXT);
    assert!(t.elapsed().as_secs() < 10, "alerte immédiate : {:?}", t.elapsed());
    // Nœud absent depuis plus de 5 min : pas de dépôt de secours avant la
    // décision, dépôt tenté ensuite (annuaire absent ici).
    {
        let mut h = a.health.lock().unwrap();
        h.reachable = Some(false);
        h.inactivity_detected_at = Some(1_000_000 - EMERGENCY_DELAY_S);
    }
    emergency_tick(&a).await;
    assert_eq!(a.emergency.lock().unwrap().last_attempt, None, "rien de déposé");
    // Tableau de bord : bandeau et bouton disparaissent dès l'accord, même
    // quand la page affiche un état gardé (synchronisation en cours).
    let button = |v: &Value| v["historique des versions"]["_formulaires"].to_string().contains("resume_after_mass_change");
    let banner = |v: &Value| v["bandeau"].to_string().contains("synchronisation bloquée");
    let a2 = a.clone();
    let (before, r, after) = off(move || {
        let before = page_status(&a2);
        let r = mass_change_action(&a2, "resume_after_mass_change", &json!({})).unwrap();
        a2.drive_held.store(true, Relaxed);
        let after = page_status(&a2);
        a2.drive_held.store(false, Relaxed);
        (before, r, after)
    })
    .await;
    assert!(banner(&before) && button(&before), "{}", before["bandeau"]);
    assert!(!banner(&after) && !button(&after), "{}", after["bandeau"]);
    assert!(r["message"].as_str().unwrap().contains("au retour de votre Nœud"), "{r}");
    emergency_tick(&a).await;
    assert!(!a.mass_change.load(Relaxed), "accord pris en compte sans le Nœud");
    assert!(a.emergency.lock().unwrap().last_attempt.is_some(), "dépôt tenté");
    // L'accord vaut pour ces éléments, pas pour les suivants.
    let a2 = a.clone();
    off(move || assert!(sync_drive(&a2).unwrap().is_err())).await;
    assert!(!a.mass_change.load(Relaxed), "déjà validés");
    stop(a).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Nœud hôte absent (`protocols.historique-versions#cote-connecteur`) : les
/// versions restent listées, parcourables et restaurables, même après un
/// redémarrage du Connecteur ; la purge attend le Nœud.
#[tokio::test(flavor = "multi_thread")]
async fn the_version_history_stays_readable_while_the_node_is_away() {
    let dir = std::env::temp_dir().join(format!("p2p-history-away-{}", std::process::id()));
    let (a, b, node) = two_devices(&dir).await;
    stop(b).await;
    let a2 = a.clone();
    off(move || {
        let put = |text: &str| {
            let mut d = a2.drive.as_ref().unwrap().lock().unwrap();
            if d.stat("/a.txt").unwrap().is_none() {
                d.create("/a.txt", false).unwrap();
            }
            d.set_size("/a.txt", 0).unwrap();
            d.write("/a.txt", 0, text.as_bytes()).unwrap();
            drop(d);
            sync_drive(&a2).unwrap().unwrap();
        };
        put("version 1");
        put("version 2");
    })
    .await;
    // Sans rien avoir consulté : relevée à chaque synchronisation.
    let file = dir.join("a").join(KNOWN_HISTORY_FILE);
    assert!(std::fs::read_to_string(&file).unwrap().contains("versions"));
    let config = a.config.clone();
    stop(a).await;
    drop(node);
    let (a, _) = start(config, Arc::new(|| 1_000_100)).await.unwrap();
    a.health.lock().unwrap().reachable = Some(false);
    let a2 = a.clone();
    off(move || {
        let act = |n: &str, v: Value| s3m_connector::explorer::action(&a2, n, &v).unwrap();
        let t = std::time::Instant::now();
        let st = status(&a2);
        s3m_protocol::i18n::assert_no_french(&st);
        let h = &st["historique des versions"];
        let rows = h["_contenu"]["versions"].as_array().unwrap();
        assert!(!rows.is_empty(), "{h}");
        assert!(rows.iter().all(|r| r.get("_actions").is_none()), "{h}");
        assert!(h["_contenu"]["liste relevée"].is_string(), "{h}");
        assert!(h["_formulaires"].as_array().unwrap().iter().any(|f| f["nom"] == "purge_versions" && f["désactivé"].is_string()), "{h}");
        let r = act("explorer_versions", json!({ "chemin": "/a.txt" })).unwrap();
        assert_eq!(r["hors ligne"], true);
        let old = r["versions"].as_array().unwrap().iter().find(|v| v["taille"] == 9).expect("version 1").clone();
        let id = old["version"].as_str().unwrap();
        let listed = act("explorer_list", json!({ "chemin": "/", "version": id })).unwrap();
        assert_eq!(listed["entrées"][0]["nom"], "a.txt");
        assert!(t.elapsed().as_secs() < 10, "sans attente : {:?}", t.elapsed());
        // Liste expirée selon la conservation du Nœud : retirée.
        a2.history_known.lock().unwrap().as_mut().unwrap().retention_s = 10;
        assert!(known_versions(&a2).unwrap().versions.is_empty());
        // Jamais relevée : message clair.
        *a2.history_known.lock().unwrap() = None;
        std::fs::remove_file(&file).unwrap();
        assert_eq!(act("explorer_versions", json!({ "chemin": "/" })).unwrap_err(), HISTORY_OFFLINE);
        assert_eq!(status(&a2)["historique des versions"]["_contenu"]["_note"], HISTORY_OFFLINE);
    })
    .await;
    stop(a).await;
    let _ = std::fs::remove_dir_all(&dir);
}
