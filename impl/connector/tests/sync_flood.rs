//! Import d'un dossier (`deploiement.packaging#explorateur`) : une
//! synchronisation demandée par fichier ne doit jamais bloquer le Connecteur
//! (threads du runtime occupés à attendre l'espace pendant qu'une
//! synchronisation attend le réseau).

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::sync::Arc;
use std::time::{Duration, Instant};

use s3m_connector::daemon::*;
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x15; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

/// 40 fichiers écrits coup sur coup, chacun suivi de sa demande de
/// synchronisation (comme l'Explorateur) : tout part chez le Nœud et
/// l'espace reste lisible, avec seulement 2 threads de travail.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn importing_many_files_never_deadlocks_the_connector() {
    let dir = std::env::temp_dir().join(format!("p2p-sync-flood-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, pub_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(
        pub_user,
        UserAccount { salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] },
    );
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_000_000);
    let node = BlockServer::start(NODE, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), clock.clone())
        .await
        .unwrap();
    let addr = node.listen_addr().await.unwrap();
    let config = Config {
        seed_file: dir.join("user.seed"),
        identity_index: 0,
        data_dir: dir.join("data"),
        node: NodeLink { addr: addr.to_string(), node_id: hex::encode(pk(&NODE)), salt: hex::encode(salt) },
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
    };
    let (sh, _) = start(config, clock).await.unwrap();

    let sh2 = sh.clone();
    let writer = tokio::task::spawn_blocking(move || {
        sh2.drive.as_ref().unwrap().lock().unwrap().create("/import", true).unwrap();
        sync_now(&sh2);
        for i in 0..40 {
            let p = format!("/import/f{i}.bin");
            {
                let mut d = sh2.drive.as_ref().unwrap().lock().unwrap();
                d.create(&p, false).unwrap();
                d.write(&p, 0, &vec![i as u8; 200_000]).unwrap();
            }
            sync_now(&sh2);
        }
    });
    tokio::time::timeout(Duration::from_secs(60), writer)
        .await
        .expect("écritures bloquées : Connecteur interbloqué")
        .unwrap();

    // Tout finit par partir, et l'espace reste lisible pendant ce temps.
    let start_wait = Instant::now();
    loop {
        let d = sh.drive.clone().unwrap();
        let (pending, listed) = tokio::time::timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                let mut g = d.lock().unwrap();
                (g.pending(), g.list("/import").map(|l| l.len()).unwrap_or(0))
            }),
        )
        .await
        .expect("espace illisible : Connecteur interbloqué")
        .unwrap();
        if pending == 0 {
            assert_eq!(listed, 40);
            break;
        }
        assert!(start_wait.elapsed() < Duration::from_secs(120), "toujours {pending} modification(s) en attente");
        sync_now(&sh);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let s = service.lock().unwrap();
    assert!(s.users[&pub_user].used_bytes >= 40 * 200_000, "contenu reçu par le Nœud");
    drop(s);
    // Chaque fichier ne part qu'une fois : des synchronisations simultanées
    // renvoyaient chacune les mêmes fichiers (~600 Mo pour 8 Mo).
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let sent: u64 = sh.session.client().meter().lock().unwrap().links.values().map(|l| l.flow.up.total(now)).sum();
    assert!(sent > 0, "envois mesurés");
    assert!(sent < 2 * 40 * 200_000, "{sent} octets envoyés pour 8 Mo de fichiers");
    // « Nettoyer les blocs inutilisés » : en tâche de fond, résultat affiché.
    for _ in 0..600 {
        if sync_since(&sh).is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    start_cleanup(&sh).unwrap();
    assert!(start_cleanup(&sh).is_err(), "un seul nettoyage à la fois");
    for _ in 0..600 {
        if sh.cleanup.lock().unwrap().started_at.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let s2 = sh.clone();
    let st = tokio::task::spawn_blocking(move || page_status(&s2)).await.unwrap();
    let text = st["dernier nettoyage"]["résultat"].as_str().unwrap_or_default().to_string();
    assert!(text.contains("libéré(s)"), "{text}");
    let a = st["actions"].as_array().unwrap().iter().find(|a| a["nom"] == "release_old_versions").unwrap();
    assert!(a.get("désactivé").is_none(), "{a}");
    let _ = std::fs::remove_dir_all(&dir);
}
