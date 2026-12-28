//! `agilite.migration-vehicule#information` : le Nœud, plus récent, n'accepte
//! plus cette version de S3m. L'application le dit clairement, garde les
//! modifications, et repart une fois acceptée.

#[path = "../../core/tests/support/attach.rs"]
mod attach;
#[path = "../../core/tests/support/future_node.rs"]
mod future_node;

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_node::exchange::{NodeService, UserAccount};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x27; 32];
const NOW: u64 = 1_000_000;
const TITLE: &str = "Mise à jour de S3m nécessaire";

fn banner(sh: &Shared) -> Option<serde_json::Value> {
    let v = status(sh);
    v["bandeau"].as_array().and_then(|a| a.iter().find(|b| fr(&b["texte"]) == TITLE).cloned())
}

fn fr(v: &serde_json::Value) -> String {
    s3m_protocol::i18n::render_fr(v.as_str().unwrap_or_default())
}

/// Écrit `/a.txt`, puis tente l'envoi au Nœud.
async fn edit(sh: &Arc<Shared>, text: &'static str) -> bool {
    let sh = sh.clone();
    tokio::task::spawn_blocking(move || {
        {
            let mut d = sh.drive.as_ref().unwrap().lock().unwrap();
            if d.stat("/a.txt").unwrap().is_none() {
                d.create("/a.txt", false).unwrap();
            }
            d.write("/a.txt", 0, text.as_bytes()).unwrap();
        }
        matches!(sync_drive(&sh), Some(Ok(_)))
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_refuses_this_version_is_explained_and_changes_are_kept() {
    let dir = std::env::temp_dir().join(format!("p2p-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (priv_user, pub_user) = user_keys(MNEMONIC, 0).unwrap();
    let pub_node = ed25519_dalek::SigningKey::from_bytes(&NODE).verifying_key().to_bytes();
    let salt = [7u8; 16];
    let mut ns = NodeService::new(NODE);
    ns.users.insert(pub_user, UserAccount { salt: attach::attachment(&priv_user, &NODE, &salt), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    let too_old = Arc::new(AtomicBool::new(false));
    let noise = s3m_connector::exchange::noise_upgrade(s3m_protocol::network::current());
    let handler: future_node::Handler = Box::new(move |peer, me, req| ns.handle(peer, None, me, req, NOW));
    let addr = future_node::start(NODE, noise, handler, too_old.clone()).await;
    let config: Config = serde_json::from_value(serde_json::json!({
        "seed_file": dir.join("user.seed"), "data_dir": dir.join("data"),
        "node": { "addr": addr.to_string(), "node_id": hex::encode(pub_node), "salt": hex::encode(salt) },
        "api_port": 0, "watch_interval_s": 3600, "access": "web", "dht_bootstrap": [],
    }))
    .unwrap();
    let (sh, _) = start(config, Arc::new(|| NOW)).await.unwrap();
    watch_once(&sh).await;
    assert!(!sh.session.update_required() && banner(&sh).is_none());

    // Le Nœud passe à un algorithme que ce logiciel ne connaît pas.
    too_old.store(true, Relaxed);
    watch_once(&sh).await;
    assert!(sh.session.update_required());
    let st = status(&sh);
    assert_eq!(fr(&st["bandeau"][0]["texte"]), TITLE, "premier bandeau");
    s3m_protocol::i18n::assert_no_french(&st);
    assert!(tray_view(&sh).text.contains("modifications conservées localement"));
    // Une modification faite pendant ce temps reste en attente.
    let pending = |sh: &Shared| sh.drive.as_ref().unwrap().lock().unwrap().pending();
    assert!(!edit(&sh, "texte").await);
    assert!(pending(&sh) > 0, "modification perdue");

    // Accepté de nouveau (logiciel à jour) : tout repart.
    too_old.store(false, Relaxed);
    watch_once(&sh).await;
    assert!(!sh.session.update_required() && banner(&sh).is_none());
    assert!(edit(&sh, "texte 2").await);
    assert_eq!(pending(&sh), 0, "modification envoyée");
    let _ = std::fs::remove_dir_all(&dir);
}
