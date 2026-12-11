//! « Libérer l'espace uniquement après dispersion totale »
//! (`deploiement.packaging`, Accès aux fichiers) : un fichier ne quitte
//! l'appareil qu'une fois tous ses blocs reçus par le Nœud et dispersés.

use s3m_connector::daemon::{all_dispersed, Config};

#[test]
fn a_file_is_freed_only_once_every_block_is_held_and_dispersed() {
    let blocks: Vec<[u8; 32]> = (0..3u8).map(|i| [i; 32]).collect();
    // Tout détenu et dispersé.
    assert!(all_dispersed(&blocks, |c| Some(vec![(true, false); c.len()])));
    // Un bloc encore en attente de dispersion, ou absent du Nœud : gardé.
    assert!(!all_dispersed(&blocks, |c| Some(c.iter().map(|h| (true, h[0] == 1)).collect())));
    assert!(!all_dispersed(&blocks, |c| Some(c.iter().map(|h| (h[0] != 2, false)).collect())));
    // Nœud injoignable ou réponse incomplète : gardé.
    assert!(!all_dispersed(&blocks, |_| None));
    assert!(!all_dispersed(&blocks, |_| Some(vec![(true, false)])));
    // Plus de blocs qu'une requête n'en porte : demandés par lots.
    let many: Vec<[u8; 32]> = (0..5000u32)
        .map(|i| {
            let mut h = [0u8; 32];
            h[..4].copy_from_slice(&i.to_le_bytes());
            h
        })
        .collect();
    let calls = std::cell::Cell::new(0);
    assert!(all_dispersed(&many, |c| {
        calls.set(calls.get() + 1);
        assert!(c.len() <= s3m_protocol::exchange::MAX_RELEASE_BLOCKS);
        Some(vec![(true, false); c.len()])
    }));
    assert_eq!(calls.get(), 3);
}

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x15; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn freeing_keeps_a_file_until_the_node_has_dispersed_it() {
    use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
    use std::sync::atomic::Ordering::Relaxed;
    use std::sync::Arc;
    let dir = std::env::temp_dir().join(format!("p2p-free-dispersed-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, pub_user) = s3m_connector::daemon::user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(
        pub_user,
        UserAccount { salt: salt.to_vec(), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] },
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
        node: s3m_connector::daemon::NodeLink {
            addr: addr.to_string(),
            node_id: hex::encode(pk(&NODE)),
            salt: hex::encode(salt),
        },
        api_port: 0,
        q_max_bytes: s3m_connector::daemon::DEFAULT_Q_MAX_BYTES,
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
        free_dispersed_only: true,
        keep_offline: vec![],
        cache_dir: None,
        cache_max_bytes: s3m_connector::block_cache::DEFAULT_MAX_BYTES,
        audit: Default::default(),
        source: None,
    };
    let (sh, _) = s3m_connector::daemon::start(config, clock).await.unwrap();
    let s2 = sh.clone();
    tokio::task::spawn_blocking(move || {
        let mut d = s2.drive.as_ref().unwrap().lock().unwrap();
        d.create("/a.txt", false).unwrap();
        d.write("/a.txt", 0, b"contenu").unwrap();
        drop(d);
        s3m_connector::daemon::sync_drive(&s2).unwrap().unwrap();
        // Lu : contenu dans le cache de l'appareil.
        let mut d = s2.drive.as_ref().unwrap().lock().unwrap();
        assert_eq!(d.read("/a.txt", 0, 100).unwrap(), b"contenu");
        assert!(d.is_local("/a.txt"));
    })
    .await
    .unwrap();
    assert!(!service.lock().unwrap().dispersal_queue.is_empty(), "pas encore dispersé");

    let free = |sh: Arc<s3m_connector::daemon::Shared>| async move {
        tokio::task::spawn_blocking(move || {
            let ok = s3m_connector::daemon::may_free(&sh, "/a.txt");
            let r = s3m_connector::daemon::drive_free(&sh, &serde_json::json!({ "élément": "/" })).unwrap();
            let local = sh.drive.as_ref().unwrap().lock().unwrap().is_local("/a.txt");
            (ok, r["en attente de dispersion"].as_u64().unwrap(), local)
        })
        .await
        .unwrap()
    };
    // Reçu mais pas encore dispersé : gardé sur l'appareil.
    let (ok, waiting, local) = free(sh.clone()).await;
    assert!(!ok && waiting == 1 && local, "{ok} {waiting} {local}");
    // Option décochée : libérable aussitôt.
    sh.free_dispersed_only.store(false, Relaxed);
    let s2 = sh.clone();
    assert!(tokio::task::spawn_blocking(move || s3m_connector::daemon::may_free(&s2, "/a.txt")).await.unwrap());
    sh.free_dispersed_only.store(true, Relaxed);
    // Dispersé : libéré.
    service.lock().unwrap().dispersal_queue.clear();
    let (ok, waiting, local) = free(sh.clone()).await;
    assert!(ok && waiting == 0 && !local, "{ok} {waiting} {local}");
    s3m_connector::daemon::stop(sh).await;
    let _ = std::fs::remove_dir_all(&dir);
}
