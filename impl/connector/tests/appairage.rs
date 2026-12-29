//! `deploiement.appairage-admin` de bout en bout sur libp2p : un Nœud sous
//! identité temporaire est configuré depuis un Connecteur par appairage, puis
//! administré à distance avec le code 2FA.

use std::sync::Arc;
use std::time::Duration;

use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use s3m_connector::admin_client::AdminClient;
use s3m_node::admin::{hotp, serve, Mode, SecretFn, TOTP_STEP};
use s3m_node::daemon::Config;
use s3m_node::local_http::{ActionFn, StatusFn, Switch};
use serde_json::json;

fn admin_addr(listen: &[Multiaddr], peer: libp2p::PeerId) -> Multiaddr {
    listen[0].clone().with(Protocol::P2p(peer))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_temporary_node_is_configured_remotely_with_its_pairing_code() {
    let dir = std::env::temp_dir().join(format!("s3m-pair-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let config: Config = serde_json::from_value(json!({
        "seed_file": dir.join("node.seed"), "data_dir": dir.join("data"), "volumes": [],
        "listen": "/ip4/127.0.0.1/tcp/0",
        "admin_listen": "/ip4/127.0.0.1/tcp/0", "mdns": false,
    }))
    .unwrap();
    let switch = Switch::new();
    // L'assistant écrit son code d'appairage dans son statut local.
    let (sw, cfg) = (switch.clone(), config.clone());
    let setup = tokio::spawn(async move {
        let mut cfg = cfg;
        s3m_node::setup::run(&mut cfg, &sw).await
    });
    let mut code = String::new();
    for _ in 0..100 {
        let st = switch.status_fn()();
        // Le code s'affiche avant l'ouverture de l'écoute : attendre les deux.
        let ready = st
            .pointer("/identité/adresses d'administration/0")
            .is_some();
        if let (true, Some(c)) = (
            ready,
            st.pointer("/identité/code d'appairage")
                .and_then(|c| c.as_str()),
        ) {
            code = c.to_string();
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(code.len(), 9);
    let addr: Multiaddr = switch.status_fn()()["identité"]["adresses d'administration"][0]
        .as_str()
        .expect("adresse d'administration affichée")
        .parse()
        .unwrap();
    // Magasin du système simulé.
    s3m_protocol::vault::memory::enable();
    let client = AdminClient::start().unwrap();
    assert_eq!(client.hello(&addr).await.unwrap(), "setup");
    assert!(
        client.pair(&addr, "AAAA-AAAA").await.is_err(),
        "mauvais code refusé"
    );
    let session = client.pair(&addr, &code.to_lowercase()).await.unwrap();
    let st = session.status().await.unwrap();
    assert!(st["actions"].to_string().contains("new_identity"));
    session.action("new_identity", json!({})).await.unwrap();
    let st = session.status().await.unwrap();
    let words =
        st.pointer("/1. phrase de récupération (à noter sur papier, ne pas photographier)/24 mots");
    assert_eq!(
        words.and_then(|w| w.as_str()).unwrap().split(' ').count(),
        24
    );
    assert!(st.to_string().contains("<svg"), "QR code 2FA fourni");
    assert!(
        !config.seed_file.exists(),
        "rien n'est écrit avant confirmation"
    );
    session.action("confirm", json!({})).await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), setup)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // Identité définitive enregistrée, directement au coffre.
    assert_eq!(s3m_protocol::vault::storage(&config.seed_file), s3m_protocol::vault::Storage::System);
    assert!(!config.seed_file.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configured_node_is_administered_with_the_totp_code_only() {
    let key = libp2p::identity::Keypair::generate_ed25519();
    let peer = key.public().to_peer_id();
    let secret: SecretFn = Arc::new(|| Some([5u8; 20]));
    let st: StatusFn = Arc::new(|| json!({ "titre": "Nœud", "carte": true }));
    let act: ActionFn = Arc::new(|n, _| Ok(json!({ "fait": n })));
    let server = serve(
        key,
        "/ip4/127.0.0.1/tcp/0",
        false,
        false,
        Mode::Node { secret, keys: None, unlock: None },
        st,
        act,
        Some(Arc::new(|| json!({ "points": [{ "kind": "partenaire" }] }))),
    )
    .await
    .unwrap();
    let addr = admin_addr(&server.listen.lock().unwrap().clone(), peer);
    let client = AdminClient::start().unwrap();
    assert_eq!(client.hello(&addr).await.unwrap(), "node");
    assert!(
        client.pair(&addr, "AAAA-AAAA").await.is_err(),
        "plus d'appairage"
    );
    assert!(client.login(&addr, "000000").await.is_err() || hotp(&[5u8; 20], 0, 6) == 0);
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = format!("{:06}", hotp(&[5u8; 20], unix / TOTP_STEP, 6));
    let session = client.login(&addr, &code).await.unwrap();
    let v = session.status().await.unwrap();
    assert_eq!(v["carte"], true, "carte exposée à distance");
    assert_eq!(
        session.map().await.unwrap()["points"][0]["kind"],
        "partenaire"
    );
    assert_eq!(
        session.action("set_quota", json!({})).await.unwrap()["fait"],
        "set_quota"
    );
    assert!(
        session.action("regenerate_totp", json!({})).await.is_err(),
        "réservée au local"
    );
    // Le dashboard distant relaie statut et actions.
    let url = s3m_connector::remote::serve_remote(session).await.unwrap();
    assert!(url.starts_with("http://localhost:"));
    server.stop().await;
}

#[test]
fn the_admin_address_is_short_and_always_targets_the_known_node() {
    use s3m_connector::admin_client::*;
    let (me, other) = (libp2p::PeerId::random(), libp2p::PeerId::random());
    let node = format!("/ip4/192.168.0.5/tcp/4001/p2p/{me}");
    let ok = |t: &str| typed_admin_addr(&node, t).unwrap().to_string();
    let full = |a: &str| format!("{a}/p2p/{me}");
    assert_eq!(ok(""), full("/ip4/192.168.0.5/tcp/4003"));
    assert_eq!(ok(" 5101 "), full("/ip4/192.168.0.5/tcp/5101"));
    assert_eq!(ok("10.0.0.2"), full("/ip4/10.0.0.2/tcp/4003"));
    assert_eq!(ok("10.0.0.2:5101"), full("/ip4/10.0.0.2/tcp/5101"));
    assert_eq!(ok("[fd00::1]:5101"), full("/ip6/fd00::1/tcp/5101"));
    assert_eq!(ok("/ip4/10.0.0.2/tcp/5101"), full("/ip4/10.0.0.2/tcp/5101"));
    assert_eq!(ok(&full("/ip4/10.0.0.2/tcp/5101")), full("/ip4/10.0.0.2/tcp/5101"));
    for bad in ["abc", "10.0.0.2:0", "0", "10.0.0.2:99999", "/ip4/10.0.0.2", "/ip4/10.0.0.2/udp/5101"] {
        assert!(typed_admin_addr(&node, bad).is_err(), "{bad}");
    }
    let e = typed_admin_addr(&node, &format!("/ip4/10.0.0.2/tcp/5101/p2p/{other}")).unwrap_err();
    assert!(e.contains("autre Nœud"), "{e}");
    let relayed = format!("/ip4/9.9.9.9/tcp/4001/p2p/{other}/p2p-circuit/p2p/{me}");
    assert!(typed_admin_addr(&relayed, "").is_err(), "l'IP du relais n'est pas celle du Nœud");

    // Mémoire de la dernière adresse : port seul si l'IP est celle du Nœud.
    let f = std::env::temp_dir().join(format!("s3m-admin-addr-{me}"));
    assert_eq!(suggested_admin_addr(&f, &relayed), "");
    assert_eq!(suggested_admin_addr(&f, &node), "192.168.0.5:4003");
    remember_admin_addr(&f, &node, &typed_admin_addr(&node, "5101").unwrap());
    assert_eq!(suggested_admin_addr(&f, &node), "192.168.0.5:5101");
    assert_eq!(suggested_admin_addr(&f, &node.replace("0.5", "0.77")), "192.168.0.77:5101", "IP du Nœud changée");
    remember_admin_addr(&f, &node, &typed_admin_addr(&node, "8.8.4.4:5101").unwrap());
    assert_eq!(suggested_admin_addr(&f, &node), "8.8.4.4:5101");
    let replaced = format!("/ip4/192.168.0.6/tcp/4001/p2p/{other}");
    assert_eq!(suggested_admin_addr(&f, &replaced), "192.168.0.6:4003", "autre Nœud : oubliée");
    std::fs::remove_file(&f).unwrap();
}

/// Administration en IPv6 (`network.traversee-nat#ipv6`), avec l'adresse
/// telle qu'on la saisit.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_is_administered_over_ipv6() {
    use s3m_connector::admin_client::{admin_addr_text, typed_admin_addr};
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        return; // machine sans IPv6
    }
    let key = libp2p::identity::Keypair::generate_ed25519();
    let peer = key.public().to_peer_id();
    let secret: SecretFn = Arc::new(|| Some([5u8; 20]));
    let st: StatusFn = Arc::new(|| json!({ "titre": "Nœud" }));
    let act: ActionFn = Arc::new(|_, _| Ok(json!({})));
    let mode = Mode::Node { secret, keys: None, unlock: None };
    let server = serve(key, "/ip6/::1/tcp/0", true, false, mode, st, act, None).await.unwrap();
    let listen = server.listen.lock().unwrap().clone();
    let typed = admin_addr_text(&listen[0]).unwrap();
    assert!(typed.starts_with("[::1]:"), "{typed}");
    let node = format!("/ip6/::1/tcp/4001/p2p/{peer}");
    let addr = typed_admin_addr(&node, &typed).unwrap();
    assert_eq!(addr, admin_addr(&listen, peer));
    assert_eq!(typed_admin_addr(&node, "").unwrap().to_string(), format!("/ip6/::1/tcp/4003/p2p/{peer}"));
    let unix = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let code = format!("{:06}", hotp(&[5u8; 20], unix / TOTP_STEP, 6));
    assert!(AdminClient::start().unwrap().login(&addr, &code).await.is_ok());
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_remote_dashboard_keeps_the_world_map() {
    let key = libp2p::identity::Keypair::generate_ed25519();
    let peer = key.public().to_peer_id();
    let secret: SecretFn = Arc::new(|| Some([6u8; 20]));
    let st: StatusFn = Arc::new(|| json!({ "titre": "Nœud", "carte": true }));
    let act: ActionFn = Arc::new(|_, _| Ok(json!({})));
    let map: StatusFn = Arc::new(|| json!({ "points": [] }));
    let server = serve(
        key,
        "/ip4/127.0.0.1/tcp/0",
        false,
        false,
        Mode::Node { secret, keys: None, unlock: None },
        st,
        act,
        Some(map),
    )
    .await
    .unwrap();
    let addr = admin_addr(&server.listen.lock().unwrap().clone(), peer);
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let code = format!("{:06}", hotp(&[6u8; 20], unix / TOTP_STEP, 6));
    let session = AdminClient::start()
        .unwrap()
        .login(&addr, &code)
        .await
        .unwrap();
    let url = s3m_connector::remote::serve_remote(session).await.unwrap();
    // Statut servi par le dashboard distant : la carte y figure.
    let port: u16 = url
        .trim_start_matches("http://localhost:")
        .split('/')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let token = url.split("token=").nth(1).unwrap().to_string();
    let body = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        for path in ["/api/status", "/api/map"] {
            write!(s, "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\nConnection: {}\r\n\r\n",
                if path == "/api/map" { "close" } else { "keep-alive" }).unwrap();
        }
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    })
    .await
    .unwrap();
    assert!(body.contains("\"carte\":true"), "{body}");
    assert!(body.contains("\"points\":[]"), "{body}");
    server.stop().await;
}
