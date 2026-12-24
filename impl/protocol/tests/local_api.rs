//! `deploiement.packaging` § API locale.

use s3m_protocol::local_api::*;

const TOKEN: [u8; 32] = [0xAB; 32];

fn guard() -> LocalApiGuard {
    LocalApiGuard::new(TOKEN, "127.0.0.1:8765".parse().unwrap()).unwrap()
}

fn bearer() -> String {
    format!("Bearer {}", "ab".repeat(32))
}

#[test]
fn binding_must_be_loopback() {
    assert!(LocalApiGuard::new(TOKEN, "[::1]:8765".parse().unwrap()).is_ok());
    for addr in ["0.0.0.0:8765", "192.168.1.2:8765", "127.0.0.2:8765", "[::]:8765"] {
        assert!(matches!(
            LocalApiGuard::new(TOKEN, addr.parse().unwrap()),
            Err(ApiRejection::NotLoopback)
        ));
    }
}

/// Le jeton n'apparaît que dans le fragment de l'URL d'ouverture.
#[test]
fn token_is_handed_over_in_the_url_fragment() {
    let url = guard().dashboard_url();
    let (base, fragment) = url.split_once('#').unwrap();
    assert_eq!(base, "http://localhost:8765/");
    assert_eq!(fragment, format!("token={}", "ab".repeat(32)));
}

#[test]
fn http_requests_require_bearer_token_host_and_matching_origin() {
    let g = guard();
    let host = Some("localhost:8765");
    assert!(g.check_http(None, host, Some(&bearer())).is_ok());
    assert!(g
        .check_http(Some("http://localhost:8765"), host, Some(&bearer()))
        .is_ok());
    assert_eq!(g.check_http(None, host, None), Err(ApiRejection::BadToken));
    assert_eq!(
        g.check_http(None, host, Some("Bearer abab")),
        Err(ApiRejection::BadToken)
    );
    assert_eq!(
        g.check_http(Some("http://evil.example"), host, Some(&bearer())),
        Err(ApiRejection::BadOrigin)
    );
    // Rebond DNS : Host d'un autre nom résolu vers 127.0.0.1.
    assert_eq!(
        g.check_http(None, Some("evil.example:8765"), Some(&bearer())),
        Err(ApiRejection::BadHost)
    );
}

#[test]
fn websocket_checks_handshake_then_first_message_token() {
    let g = guard();
    assert!(g
        .check_ws_handshake(Some("http://localhost:8765"), Some("localhost:8765"))
        .is_ok());
    assert_eq!(
        g.check_ws_handshake(Some("http://evil.example"), Some("localhost:8765")),
        Err(ApiRejection::BadOrigin)
    );
    assert!(g.check_ws_first_message(&"ab".repeat(32)).is_ok());
    assert_eq!(
        g.check_ws_first_message("bonjour"),
        Err(ApiRejection::BadToken)
    );
}

/// L'ancienne adresse ne sert plus qu'à rediriger les pages.
#[test]
fn the_former_address_only_redirects() {
    let g = guard();
    assert_eq!(g.check_http(None, Some("127.0.0.1:8765"), Some(&bearer())), Err(ApiRejection::BadHost));
    assert_eq!(g.check_ws_handshake(None, Some("127.0.0.1:8765")), Err(ApiRejection::BadHost));
    assert_eq!(g.moved(Some("127.0.0.1:8765"), "/app.js").as_deref(), Some("http://localhost:8765/app.js"));
    // Toujours vers le tableau de bord, jamais vers un autre site.
    assert_eq!(g.moved(Some("127.0.0.1:8765"), "//evil.example").as_deref(), Some("http://localhost:8765/evil.example"));
    for host in [None, Some("localhost:8765"), Some("evil.example:8765"), Some("127.0.0.1:1")] {
        assert_eq!(g.moved(host, ""), None);
    }
}

/// Même port sur `127.0.0.1` et `::1` ; pris sur l'une, il est pris.
#[test]
fn both_loopback_addresses_are_bound_on_one_port() {
    use std::net::TcpListener;
    let all = bind_loopback(0).unwrap();
    let port = all[0].local_addr().unwrap().port();
    assert!(all.iter().all(|l| l.local_addr().unwrap().port() == port && l.local_addr().unwrap().ip().is_loopback()));
    assert!(bind_loopback(port).is_err());
    let v6 = TcpListener::bind("[::1]:0");
    assert_eq!(all.len(), if v6.is_ok() { 2 } else { 1 });
    drop(all);
    if let Ok(l) = v6 {
        assert!(bind_loopback(l.local_addr().unwrap().port()).is_err(), "pris sur ::1 seulement");
    }
}
