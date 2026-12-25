//! Arrêt du serveur local d'une identité (changement d'accès aux fichiers,
//! `deploiement.packaging#plusieurs-identites`) : les pages déjà ouvertes se
//! rebranchent sur la nouvelle instance au lieu de rester sur l'ancienne.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use s3m_connector::local_http::{serve_with_map, ServerStop};
use serde_json::json;

async fn instance(dir: &std::path::Path, folder: &'static str) -> (u16, String, ServerStop) {
    let (url, stop) = serve_with_map(
        0,
        Arc::new(move || json!({ "folder": folder })),
        Arc::new(|_, _| Ok(json!({}))),
        None,
        &[],
        Some(dir),
    )
    .await
    .unwrap();
    let kept: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("dashboard.json")).unwrap()).unwrap();
    assert!(url.contains(&format!(":{}/", kept["port"])));
    (kept["port"].as_u64().unwrap() as u16, kept["token"].as_str().unwrap().to_string(), stop)
}

/// Lit jusqu'à trouver `want`.
fn read_until(s: &mut TcpStream, want: &str) {
    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
    while !String::from_utf8_lossy(&got).contains(want) {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "connexion fermée avant « {want} »");
        got.extend_from_slice(&buf[..n]);
    }
}

fn open(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    s
}

fn page(port: u16, token: &str) -> TcpStream {
    let mut s = open(port);
    write!(s, "GET /api/ws HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").unwrap();
    read_until(&mut s, "\r\n\r\n");
    // Trame texte masquée (masque nul) : le jeton.
    let mut f = vec![0x81, 0x80 | token.len() as u8, 0, 0, 0, 0];
    f.extend_from_slice(token.as_bytes());
    s.write_all(&f).unwrap();
    s
}

fn get_status(s: &mut TcpStream, port: u16, token: &str) {
    write!(s, "GET /api/status HTTP/1.1\r\nHost: localhost:{port}\r\nOrigin: http://localhost:{port}\r\nAuthorization: Bearer {token}\r\n\r\n").unwrap();
}

/// La connexion se ferme sans plus rien servir de l'ancien état.
fn closed(s: &mut TcpStream, what: &str) {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => assert!(!String::from_utf8_lossy(&buf[..n]).contains("old"), "{what} : encore l'ancienne instance"),
            Err(e) if matches!(e.kind(), ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted) => return,
            Err(e) => panic!("{what} : toujours ouverte ({e})"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn open_pages_leave_a_stopped_instance_and_find_the_new_one() {
    let dir = std::env::temp_dir().join(format!("s3m-server-stop-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (port, token, stop) = instance(&dir, "old").await;
    let t = token.clone();
    let (mut ws, mut http) = tokio::task::spawn_blocking(move || {
        let mut ws = page(port, &t);
        read_until(&mut ws, "old");
        let mut http = open(port);
        get_status(&mut http, port, &t);
        read_until(&mut http, "old");
        (ws, http)
    })
    .await
    .unwrap();

    stop.stop();
    tokio::task::spawn_blocking(move || {
        closed(&mut ws, "état poussé");
        closed(&mut http, "connexion gardée");
    })
    .await
    .unwrap();

    // Même adresse, même jeton : la page se rebranche et voit le nouvel état.
    let (port2, token2, _stop) = instance(&dir, "new").await;
    assert_eq!((port2, &token2), (port, &token));
    tokio::task::spawn_blocking(move || read_until(&mut page(port2, &token2), "new")).await.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}

/// Adresse donnée au navigateur en argument : un code qui ne sert qu'une
/// fois, jamais le jeton (`deploiement.packaging#api-locale`).
#[tokio::test(flavor = "multi_thread")]
async fn an_opening_address_works_once_and_hides_the_token() {
    let dir = std::env::temp_dir().join(format!("s3m-server-open-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (port, token, stop) = instance(&dir, "x").await;
    let opener = stop.opener();
    tokio::task::spawn_blocking(move || {
        let follow = |url: &str| {
            assert!(!url.contains(&token), "{url}");
            let path = url.strip_prefix(&format!("http://localhost:{port}")).unwrap();
            let mut s = open(port);
            write!(s, "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n").unwrap();
            let mut r = String::new();
            s.read_to_string(&mut r).unwrap();
            r.contains(&token)
        };
        let (old, new) = (opener.url().unwrap(), opener.url().unwrap());
        assert!(!follow(&old), "remplacée");
        assert!(follow(&new));
        assert!(!follow(&new), "une seule fois");
    })
    .await
    .unwrap();
}
