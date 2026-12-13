//! Modification massive (`protocols.historique-versions#modification-massive`) :
//! deux appareils de la même identité sur un vrai Nœud. Le poste d'origine
//! écrit une modification massive que son propre garde-fou laisse passer
//! (bug) ; l'autre appareil refuse de l'adopter, bloque l'espace et nomme
//! le poste d'origine ; l'Utilisateur restaure l'espace, qui converge sur le
//! poste d'origine, puis lève le blocage. Une seconde modification massive
//! est validée depuis le poste d'origine et adoptée par l'autre.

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
        mount_point: Some("Z:".into()),
        access: Some("lecteur".into()),
        folder: None,
        dht_bootstrap: vec![],
        auto_attach: true,
        emergency_write: false,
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
    ns.users.insert(pub_user, UserAccount { salt: salt.to_vec(), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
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
    assert_eq!(&names[..2], &["approve_mass_change", "lift_space_freeze"], "{names:?}");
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
