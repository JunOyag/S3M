//! `deploiement.packaging#sauvegarde-phrase` : phrase du Nœud affichée,
//! vérifiée et suivie depuis son tableau de bord.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use s3m_node::daemon::*;
use s3m_protocol::phrase_backup::SECTIONS_NODE;
use s3m_protocol::phrase_history::Kind;
use serde_json::{json, Value};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dir(name: &str) -> Dir {
    let d = std::env::temp_dir().join(format!("s3m-phrase-noeud-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("node.seed"), MNEMONIC).unwrap();
    Dir(d)
}

fn config(dir: &Path) -> Config {
    serde_json::from_value(json!({
        "seed_file": dir.join("node.seed"), "data_dir": dir.join("data"), "identity_index": 0, "bootstrap": [],
        "volumes": [{ "volume_id": 1, "mount_path": dir.join("vol"), "max_capacity_bytes": 100u64 << 30 }],
        "listen": "/ip4/127.0.0.1/tcp/0", "admin_listen": "/ip4/127.0.0.1/tcp/0",
        "api_port": 0, "upnp": false, "mdns": false, "remote_admin": false,
    }))
    .unwrap()
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

fn shown(sh: &Shared) -> Value {
    let v = status(sh, now());
    s3m_protocol::i18n::assert_no_french(&v);
    v
}

fn kinds(sh: &Shared) -> Vec<Kind> {
    sh.phrase_history.lock().unwrap().events().iter().map(|e| e.kind).collect()
}

/// Reçoit une requête HTTP et rend son corps.
fn webhook() -> (String, std::sync::mpsc::Receiver<String>) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/", l.local_addr().unwrap());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (mut all, mut b) = (Vec::new(), [0u8; 4096]);
        loop {
            let n = s.read(&mut b).unwrap_or(0);
            all.extend_from_slice(&b[..n]);
            let t = String::from_utf8_lossy(&all).to_string();
            let want = t.split("\r\n\r\n").next().unwrap().lines().find_map(|l| l.to_lowercase().strip_prefix("content-length: ").map(|n| n.parse::<usize>().unwrap()));
            let got = t.find("\r\n\r\n").map(|i| all.len() - i - 4);
            if n == 0 || matches!((want, got), (Some(w), Some(g)) if g >= w) {
                break;
            }
        }
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        tx.send(String::from_utf8_lossy(&all).to_string()).unwrap();
    });
    (url, rx)
}

async fn run(cfg: Config) -> Arc<Shared> {
    start(cfg).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread")]
async fn each_display_is_recorded_and_alerts_the_operator_until_verified() {
    let d = dir("affichage");
    let cfg = config(&d.0);
    start_phrase_history(&cfg, MNEMONIC, Kind::Created).unwrap();
    let sh = run(cfg).await;
    let st = shown(&sh);
    assert!(st["bandeau"].to_string().contains("phrase de récupération n'est pas encore vérifiée"), "{}", st["bandeau"]);
    assert!(!st.to_string().contains("abandon abandon"), "jamais dans l'état");
    assert!(st[SECTIONS_NODE.1][0].get("appareil").is_none(), "un seul appareil : pas nommé");

    let (url, alert) = webhook();
    sh.alert_cfg.lock().unwrap().webhook = Some(url);
    let r = act(&sh, "phrase_show", json!({})).unwrap();
    assert_eq!(r["révéler"]["24 mots"], MNEMONIC);
    let alert = alert.recv_timeout(Duration::from_secs(10)).expect("alerte envoyée");
    assert!(!alert.contains("abandon"), "l'alerte ne porte pas les mots");
    assert_eq!(kinds(&sh), [Kind::Created, Kind::Shown]);
    assert!(sh.journal.lock().unwrap().iter().any(|(_, l)| l.contains("recovery phrase shown")));

    // Vérifiée avec 4 mots : plus affichée, plus de bandeau.
    let asked = act(&sh, "phrase_challenge", json!({})).unwrap();
    let words: Vec<&str> = MNEMONIC.split(' ').collect();
    let mut v = json!({});
    for p in asked["données"]["positions"].as_array().unwrap() {
        let p = p.as_u64().unwrap() as usize;
        v[format!("mot {p}")] = words[p - 1].into();
    }
    assert!(act(&sh, "phrase_verify", v.clone()).is_err(), "question sur les affichages sans réponse");
    v["affichages reconnus"] = "oui".into();
    act(&sh, "phrase_verify", v).unwrap();
    assert!(act(&sh, "phrase_show", json!({})).is_err());
    assert_eq!(kinds(&sh), [Kind::Created, Kind::Shown, Kind::Verified]);
    assert!(!shown(&sh)["bandeau"].to_string().contains("phrase de récupération"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_its_history_does_not_show_its_phrase() {
    let d = dir("absent");
    let sh = run(config(&d.0)).await;
    assert!(act(&sh, "phrase_show", json!({})).is_err());
    assert_eq!(kinds(&sh), [Kind::Lost]);
    assert!(shown(&sh)["bandeau"].to_string().contains("absent ou modifié"));
    act(&sh, "phrase_verify_whole", json!({ "phrase de récupération": MNEMONIC })).unwrap();
    assert_eq!(kinds(&sh), [Kind::Lost, Kind::Verified]);
}
