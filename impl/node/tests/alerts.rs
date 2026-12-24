//! Alertes hors tableau de bord (`deploiement.packaging#alertes`).

use std::collections::BTreeMap;
use std::io::{Read, Write};

use s3m_node::alerts::*;

fn a(k: &str) -> Alert {
    (k.into(), format!("titre {k}"), format!("texte {k}"))
}

#[test]
fn an_alert_is_sent_when_it_appears_and_again_if_it_comes_back() {
    let mut sent = BTreeMap::new();
    assert_eq!(new_alerts(&[a("disque")], &mut sent, 1).len(), 1);
    assert!(new_alerts(&[a("disque")], &mut sent, 2).is_empty(), "déjà envoyée");
    assert_eq!(new_alerts(&[a("disque"), a("horloge")], &mut sent, 3), vec![a("horloge")]);
    assert!(new_alerts(&[], &mut sent, 4).is_empty());
    assert_eq!(new_alerts(&[a("disque")], &mut sent, 5).len(), 1, "revenue");
}

#[test]
fn the_webhook_receives_the_alert_as_json() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        loop {
            let n = s.read(&mut buf).unwrap();
            got.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&got);
            if let Some(i) = text.find("\r\n\r\n") {
                let len: usize = text
                    .lines()
                    .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                    .unwrap_or(0);
                if got.len() >= i + 4 + len {
                    break;
                }
            }
        }
        s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").unwrap();
        String::from_utf8(got).unwrap()
    });
    let cfg = AlertConfig {
        popup: false,
        webhook: Some(format!("http://127.0.0.1:{port}/hook")),
        ..Default::default()
    };
    // JSON lu par des logiciels tiers : toujours en anglais, même si le Nœud
    // est dans une autre langue — `deploiement.packaging#alertes`.
    s3m_protocol::i18n::set_ui_lang(s3m_protocol::i18n::Lang::Ko);
    assert!(dispatch(&cfg, "nœud-1", "Alerte d'essai", "Les alertes de ce Nœud vous parviennent.").is_empty());
    let req = server.join().unwrap();
    assert!(req.starts_with("POST /hook"), "{req}");
    let body: serde_json::Value = serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    // Clés en anglais, et aucune autre.
    let keys: std::collections::BTreeSet<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(keys, ["alert", "detail", "node"].into());
    assert_eq!(body["alert"], "Test alert");
    assert_eq!(body["node"], "nœud-1");
    assert_eq!(body["detail"], "This Node's alerts reach you.");
}

/// Toutes les alertes du Nœud sortent dans la langue demandée : aucun texte
/// français en anglais ni en coréen, texte d'origine en français.
#[test]
fn every_alert_is_sent_in_the_language_of_the_node() {
    use s3m_node::{FaultKind::*, VolumeFault};
    use s3m_protocol::i18n::{french_leftovers, Lang};
    let label = s3m_node::node2fa::label("volume_apply");
    let mut all: Vec<(String, String)> = [
        ("Alerte d'essai", "Les alertes de ce Nœud vous parviennent.".to_string()),
        ("Maintenance du stockage", "Une partie du stockage a été perdue ou altérée : le Nœud reconstruit les fichiers depuis le réseau (tableau de bord, vue d'ensemble).".into()),
        ("Sauvegarde de l'état impossible", "Depuis 12 min, l'état de dispersion ne peut plus être enregistré dans la base du stockage : disk full\nUne copie de secours est écrite dans dispersal.json : le Nœud repartira de son état exact.\nVérifiez la place libre et l'état du disque du Nœud.".into()),
        ("Base du stockage corrompue", "Le contrôle quotidien a trouvé la base du stockage corrompue : malformed\nL'état de dispersion est gardé dans dispersal.json ; au redémarrage, la base est mise de côté et l'index reconstruit depuis les volumes.\nLe Nœud redémarre automatiquement.".into()),
        ("Action critique en attente", format!("Une action critique a été demandée sur le tableau de bord de votre Nœud sans code 2FA : {label}. Elle sera exécutée dans 72 h. Si ce n'est pas vous, annulez-la (tableau de bord, « Opérations critiques en attente ») et activez le 2FA du Nœud.")),
    ]
    .map(|(t, x)| (t.to_string(), x))
    .to_vec();
    for kind in [Unreachable, Read, Write, Corrupted, Permission, Full] {
        let f = VolumeFault { volume_id: 3, mount_path: "/mnt/x".into(), kind, error: "os error 5".into(), count: 1, first_at: 1, last_at: 1 };
        all.push((f.title(), format!("{}\n{}", f.error, f.advice())));
    }
    for reason in ["heure antérieure au dernier arrêt", "Nœud arrêté longtemps", "heure avancée brusquement", "heure reculée brusquement"] {
        let f = s3m_node::clock_guard::Freeze { at: 1, jump_s: 200_000, reason: reason.into() };
        all.push(("Horloge à vérifier".into(), s3m_node::clock_guard::describe(&f)));
    }
    for (title, text) in &all {
        let body = webhook_body("n", title, text);
        assert!(french_leftovers(&body).is_empty(), "{body}");
        assert!(!body["detail"].as_str().unwrap().contains('\n'));
        assert_eq!(localized(title, text, Lang::Fr), (title.clone(), text.clone()));
        for lang in [Lang::En, Lang::Ko] {
            let (t, x) = localized(title, text, lang);
            assert_ne!(&t, title, "{lang:?}");
            let left = french_leftovers(&serde_json::json!([t, x]));
            assert!(left.is_empty(), "{lang:?} : {left:?}");
        }
    }
}

#[test]
fn mail_failures_say_what_to_fix() {
    use s3m_protocol::i18n::{french_leftovers, localize, Lang};
    let send = |server: &str| {
        let cfg = AlertConfig {
            popup: false,
            smtp_server: Some(server.into()),
            email_to: Some("a@exemple.fr".into()),
            smtp_user: Some("moi@exemple.fr".into()),
            ..Default::default()
        };
        let t = std::time::Instant::now();
        let e = dispatch(&cfg, "n", "t", "x").remove(0);
        assert!(t.elapsed().as_secs() < 12, "{server} : trop long");
        e
    };
    let closed = send("127.0.0.1:1");
    assert!(closed.contains("127.0.0.1 ne répond pas sur le port 1 :"), "{closed}");
    let unknown = send("smtp.exemple.invalid:587");
    assert!(unknown.contains("introuvable"), "{unknown}");
    // Port 1 : aucune réponse, avec ou sans accès à Internet.
    let google = send("smtp.google.com:1");
    assert!(google.contains("smtp.gmail.com:587"), "{google}");
    let gmail = mail_refusal("smtp.gmail.com", Some(535), "brut".into());
    assert!(gmail.contains("mot de passe d'application"), "{gmail}");
    let other = mail_refusal("smtp.exemple.fr", Some(535), "brut".into());
    assert!(other.contains("smtp.exemple.fr refuse"), "{other}");
    assert_eq!(mail_refusal("smtp.gmail.com", Some(550), "brut".into()), "brut");
    for m in [closed, unknown, google, format!("courriel : {gmail}"), format!("courriel : {other}")] {
        for lang in [Lang::En, Lang::Ko] {
            let t = localize(&m, lang);
            assert!(!t.contains("courriel") && !t.contains("ne répond") && !t.contains("refuse ") && !t.contains("introuvable"), "{t}");
        }
        let v = serde_json::json!({ "e": s3m_protocol::i18n::keyed(&m) });
        assert!(french_leftovers(&v).is_empty(), "{v}");
    }
}

#[test]
fn a_bad_smtp_configuration_is_reported() {
    let cfg = AlertConfig {
        popup: false,
        smtp_server: Some("127.0.0.1:1".into()),
        email_to: Some("pas-une-adresse".into()),
        smtp_user: Some("moi@exemple.fr".into()),
        ..Default::default()
    };
    let e = dispatch(&cfg, "n", "t", "x");
    assert_eq!(e.len(), 1);
    assert!(e[0].starts_with("courriel"), "{e:?}");
}
