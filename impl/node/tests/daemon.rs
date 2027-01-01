//! `deploiement.packaging` (partie node) : exécutable, API locale, état.

use std::path::PathBuf;

use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::daemon::*;
use s3m_node::exchange::{NodeService, PartnerState};
use s3m_protocol::exchange::{Body, Request, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p2p-node-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn config(dir: &std::path::Path) -> Config {
    std::fs::write(dir.join("node.seed"), MNEMONIC).unwrap();
    Config {
        seed_file: dir.join("node.seed"),
        identity_index: 0,
        data_dir: dir.join("data"),
        volumes: vec![VolumeSpec {
            volume_id: 1,
            mount_path: dir.join("vol"),
            max_capacity_bytes: 100 << 30,
            draining: false,
        }],
        listen: "/ip4/127.0.0.1/tcp/0".into(),
        dht_listen: None,
        blocks_listen: None,
        bootstrap: vec![],
        trusted_bootstrap: false,
        api_port: 0,
        dispersal: Default::default(),
        upkeep: Default::default(),
        public_ip: None,
        public_port: None,
        public_ip6: None,
        ipv6: true,
        partnering: Default::default(),
        partner_policy: Default::default(),
        attach: Default::default(),
        record_user_ips: true,
        history_days: 30,
        alerts: Default::default(),
        store_check: Default::default(),
        monitoring: Default::default(),
        disk_thresholds: Default::default(),
        journal_days: 90,
        upnp: false,
        relay_server: true,
        relay_limits: Default::default(),
        relays: vec![],
        force_relay: false,
        mdns: false,
        remote_admin: false,
        admin_listen: "/ip4/127.0.0.1/tcp/0".into(),
        admin_totp_serial: 0,
        source: None,
    }
}

async fn http(port: u16, req: String) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

fn get(port: u16, path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\n{extra}Connection: close\r\n\r\n")
}

/// Réglages sur place (`deploiement.packaging#organisation`) : chaque
/// réglage appartient à une section citée par un écran, la ligne qu'il
/// remplace existe, et aucun écran ne rassemble les réglages.
fn assert_settings_in_place(st: &serde_json::Value, optional: &[&str]) {
    let pages = st["pages"].as_array().unwrap();
    let cited: Vec<&str> = pages.iter().flat_map(|p| p["sections"].as_array().unwrap()).filter_map(|s| s.as_str()).collect();
    for p in pages.iter().chain(st["pages simples"].as_array().unwrap()) {
        assert!(p["id"] != "configuration" && p["id"] != "parametres", "écran de réglages : {p}");
        assert!(["accueil", "securite"].contains(&p["id"].as_str().unwrap()) || p["groupe"].is_string(), "écran hors du menu : {p}");
    }
    let mut groups: Vec<&str> = pages.iter().filter_map(|p| p["groupe"].as_str()).collect();
    groups.dedup();
    let mut unique = groups.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(groups.len(), unique.len(), "écrans d'un groupe à la suite : {groups:?}");
    assert!(groups.len() <= 5, "menu court : {groups:?}");
    let mut n = 0;
    for a in st["actions"].as_array().unwrap() {
        let name = a["nom"].as_str().unwrap();
        let Some(section) = a["section"].as_str() else {
            assert!(!name.starts_with("set_"), "réglage sans section : {a}");
            continue;
        };
        n += 1;
        assert!(cited.contains(&section), "{name} : section « {section} » citée par aucun écran");
        let v = st.get(section).unwrap_or_else(|| panic!("{name} : section « {section} » absente"));
        let rows = v.get("_contenu").unwrap_or(v);
        for (field, row) in a["remplace"].as_object().into_iter().flatten() {
            let row = row.as_str().unwrap();
            assert!(rows.get(row).is_some() || optional.contains(&row), "{name} : « {field} » remplace « {row} », absente");
        }
    }
    assert!(n >= 5, "{n} réglage(s) seulement");
}

#[test]
fn mnemonic_is_validated_and_generated_phrases_are_usable() {
    assert!(node_seed_from_mnemonic(MNEMONIC, 0).is_ok());
    assert!(node_seed_from_mnemonic("abandon abandon", 0).is_err());
    let m = generate_mnemonic().unwrap();
    assert_eq!(m.split_whitespace().count(), 24);
    assert_ne!(
        node_seed_from_mnemonic(&m, 0).unwrap(),
        node_seed_from_mnemonic(MNEMONIC, 0).unwrap()
    );
}

#[test]
fn saved_state_roundtrips_users_partners_and_addresses() {
    let mut s = NodeService::new([1; 32]);
    s.users.insert(
        [2; 32],
        s3m_node::exchange::UserAccount {
            salt: vec![3; 16],
            quota_bytes: 10,
            used_bytes: 4,
            root: [5; 32],
        },
    );
    s.partners.insert(
        [6; 32],
        PartnerState {
            last_seen: 8,
            ..Default::default()
        },
    );
    s.previous_node_ids = vec![[9; 32]];
    s.last_silent_purge = 42;
    s.last_store_check = 43;
    let addrs = [([6; 32], "/ip4/1.2.3.4/tcp/4002".to_string())].into();
    let saved = SavedState::capture(&s, &addrs);
    let mut back = NodeService::new([1; 32]);
    assert_eq!(saved.restore(&mut back).unwrap(), addrs);
    assert_eq!(SavedState::capture(&back, &addrs), saved);
    assert_eq!(back.last_silent_purge, 42);
    assert_eq!(back.last_store_check, 43);
}

/// Démarrage réel : stockage disque, API protégée, état restauré au
/// redémarrage.
#[tokio::test(flavor = "multi_thread")]
async fn node_starts_serves_a_guarded_dashboard_and_persists_its_state() {
    let dir = temp_dir("daemon");
    let (shared, url) = start(config(&dir)).await.unwrap();
    let (base, frag) = url.split_once("/#token=").unwrap();
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();

    let page = http(port, get(port, "/", "")).await;
    assert!(page.starts_with("HTTP/1.1 200"), "{page}");
    assert!(page.contains("app.js"));
    let anonymous = http(port, get(port, "/api/status", "")).await;
    assert!(anonymous.starts_with("HTTP/1.1 403"));
    let auth = format!("Authorization: Bearer {frag}\r\n");
    let ok = http(port, get(port, "/api/status", &auth)).await;
    assert!(
        ok.starts_with("HTTP/1.1 200") && ok.contains("partenaires"),
        "{ok}"
    );
    let rebound = format!(
        "GET /api/status HTTP/1.1\r\nHost: evil.example:{port}\r\n{auth}Connection: close\r\n\r\n"
    );
    assert!(http(port, rebound).await.starts_with("HTTP/1.1 403"));
    // Ancienne adresse : pages redirigées, API muette.
    let old = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{auth}Connection: close\r\n\r\n");
    let moved = http(port, old("/")).await;
    assert!(moved.starts_with("HTTP/1.1 307") && moved.contains(&format!("http://localhost:{port}/")), "{moved}");
    assert!(http(port, old("/api/status")).await.starts_with("HTTP/1.1 403"));
    // Machine avec IPv6 : même port sur `::1`.
    if tokio::net::TcpListener::bind("[::1]:0").await.is_ok() {
        assert!(tokio::net::TcpStream::connect(("::1", port)).await.is_ok());
    }

    // Action du dashboard : rattachement d'un utilisateur.
    let body = format!(
        r#"{{"user_id":"{}","quota_bytes":"200000"}}"#,
        "11".repeat(32)
    );
    let post = format!(
        "POST /api/action/attach_user HTTP/1.1\r\nHost: localhost:{port}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    assert!(http(port, post).await.starts_with("HTTP/1.1 200"));
    // Rattachement automatique actif : l'équilibre compte l'autorisé.
    shared.service.lock().unwrap().attach_policy.enabled = true;
    // Ligne d'utilisateur : bouton « Éditer » et panneau (quota, étiquette).
    let st = http(port, get(port, "/api/status", &auth)).await;
    assert!(
        st.contains("edit_user") && st.contains("panneau") && st.contains("set_user_label"),
        "{st}"
    );
    assert!(
        !st.contains("Changer le quota d'un utilisateur"),
        "formulaire en doublon retiré"
    );
    // Mode simple : les écrans du mode expert, moins ceux qu'il masque.
    let body: serde_json::Value = serde_json::from_str(st.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let simple = body["pages simples"].as_array().unwrap();
    let pages = body["pages"].as_array().unwrap();
    let hidden: Vec<&str> = pages.iter().filter(|p| !simple.contains(p)).map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(hidden, ["stockage", "reseau", "planification", "monitoring", "journal", "diagnostic"]);
    assert_eq!(simple.len() + hidden.len(), pages.len());
    let tabs = |g: &str| -> Vec<&str> { pages.iter().filter(|p| p["groupe"] == g).map(|p| p["titre"].as_str().unwrap()).collect() };
    assert_eq!(tabs("Stockage"), ["Disques", "Espace de secours", "Protection"]);
    assert_eq!(tabs("Réseau"), ["Partenaires", "Flux et espace", "Carte du monde", "Géolocalisation", "Connexion"]);
    // Version et date de build : bas du menu et écran Diagnostic
    // (`deploiement.packaging#version`).
    assert_eq!(body["logiciel"], serde_json::json!({ "version": s3m_node::BUILD.version, "date de build": s3m_node::BUILD.unix }));
    assert_eq!(body["processus"]["date de build"], s3m_node::BUILD.unix);
    assert!(pages.last().unwrap()["sections"].to_string().contains("processus"));
    // Page « Sécurité », entre l'accueil et les utilisateurs.
    let ids: Vec<&str> = pages.iter().take(3).map(|p| p["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["accueil", "securite", "utilisateurs"]);
    assert_eq!(pages[1]["sections"], serde_json::json!(["opérations critiques en attente", "phrase de récupération du Nœud", "historique de la phrase du Nœud", "2FA du nœud", "clés de sécurité du nœud", "phrase secrète du Nœud", "remplacement de ce nœud"]));
    let shown = pages.iter().filter(|p| p["sections"].as_array().unwrap().iter().any(|s| s == "2FA du nœud" || s == "clés de sécurité du nœud" || s == "phrase secrète du Nœud"));
    assert_eq!(shown.count(), 1, "sur cette page seulement");
    // Réglages de `node.json` compris (ce test n'a pas de fichier source).
    {
        let cfg = serde_json::to_value(&shared.config).unwrap();
        let mut all = body.clone();
        all["actions"].as_array_mut().unwrap().extend(s3m_node::settings::forms(&cfg, &cfg).0);
        assert_settings_in_place(&all, &[]);
    }
    assert_eq!(body["santé du nœud"].as_array().unwrap().len(), 5);
    // Aucun texte français en transit (`s3m_protocol::i18n`).
    {
        let mut k = body.clone();
        s3m_protocol::i18n::keyify(&mut k);
        let left = s3m_protocol::i18n::french_leftovers(&k);
        for l in &left {
            eprintln!("RESTE {l}");
        }
        assert!(left.is_empty(), "{} texte(s) français en transit", left.len());
    }
    // Équilibre (100 Gio ; 10 × 10 Gio autorisés ; 1 % de secours ; 2 % de
    // système) : il manque 3 Gio aux partenaires, alerte et solutions.
    // (`protocols.espace-secours#dimensionnement`)
    let bal = &body["équilibre du stockage"];
    assert_eq!(bal["espace restant pour les partenaires"], "−3.0 Gio", "{bal}");
    assert!(bal["espace des utilisateurs"].as_str().unwrap().ends_with("/ 100.0 Gio"));
    assert!(bal["à corriger"].as_array().unwrap().len() >= 4);
    let names: Vec<&str> = body["actions"].as_array().unwrap().iter().filter_map(|a| a["nom"].as_str()).collect();
    for p in simple {
        for a in p["actions"].as_array().unwrap() {
            // Actions présentes seulement en situation (liste de volumes en
            // cours, messages non lus).
            let conditional = ["volume_apply", "volume_draft_clear", "mark_all_user_messages_read", "set_config"];
            let n = a.as_str().unwrap();
            assert!(names.contains(&n) || conditional.contains(&n), "action {a} absente");
        }
    }

    // Le service écrit sur disque (blocs de 64 Kio exactement).
    {
        let mut s = shared.service.lock().unwrap();
        s.partners.insert([0x33; 32], PartnerState::default());
        let data = vec![7u8; 65_536];
        let r = s.handle(
            b"x",
            Some([0x33; 32]),
            b"me",
            Request {
                credential: None,
                body: Body::StoreFragment { data: data.clone() },
            },
            1,
        );
        assert!(matches!(r, Response::FragmentReceipt { .. }), "{r:?}");
        let small = Request {
            credential: None,
            body: Body::StoreFragment { data: vec![1; 10] },
        };
        assert!(matches!(
            s.handle(b"x", Some([0x33; 32]), b"me", small, 1),
            Response::Failure(_)
        ));
        let fetch = Request {
            credential: None,
            body: Body::FetchFragment {
                hash: hash_sha256(&data).to_vec(),
            },
        };
        assert_eq!(
            s.handle(b"x", Some([0x33; 32]), b"me", fetch, 1),
            Response::BlockData(data)
        );
    }
    save(&shared).unwrap();
    let saved = load_state(&dir.join("data/state.json")).unwrap();
    assert_eq!(saved.users.len(), 1);
    assert_eq!(saved.users[0].quota_bytes, 200_000);
    assert_eq!(saved.partners[0].hosted_by_partner, 1);
}

/// Configuration modifiée depuis le dashboard : seuls les champs changés sont
/// écrits, la validation refuse une valeur invalide, les réglages non
/// applicables à chaud sont signalés.
#[test]
fn settings_apply_edits_file() {
    use s3m_node::settings::forms;
    let apply = |p: &std::path::Path, v: &serde_json::Value| s3m_node::settings::apply(p, &Default::default(), v);
    let dir = temp_dir("settings");
    let path = dir.join("node.json");
    let running = config(&dir);
    std::fs::write(&path, serde_json::to_string_pretty(&running).unwrap()).unwrap();
    let a = apply(
        &path,
        &serde_json::json!({ "partenaires au plus": "7", "ouverture de port UPnP": true,
                             "nœuds d'amorçage": "/ip4/1.2.3.4/tcp/1, /ip4/5.6.7.8/tcp/2" }),
    )
    .unwrap();
    assert_eq!(a.live, vec!["partenaires au plus"]);
    assert_eq!(a.restart.len(), 2);
    assert_eq!(a.config.partner_policy.max_partners, 7);
    assert!(a.config.upnp);
    assert_eq!(a.config.bootstrap.len(), 2);
    // Relecture : plus rien à changer ; réglages en attente de redémarrage.
    let again = apply(&path, &serde_json::json!({ "partenaires au plus": "7" })).unwrap();
    assert!(again.live.is_empty() && again.restart.is_empty());
    let file = serde_json::to_value(Config::load(&path).unwrap()).unwrap();
    let (f, pending) = forms(&file, &serde_json::to_value(&running).unwrap());
    assert!(!f.is_empty());
    assert!(pending.contains(&"ouverture de port UPnP".to_string()));
    assert!(apply(
        &path,
        &serde_json::json!({ "partenaires au plus": "beaucoup" })
    )
    .is_err());
    assert_eq!(Config::load(&path).unwrap().partner_policy.max_partners, 7);
    // Nœud d'amorçage désigné par un nom (`network.bootstrap#noms`) : admis
    // avec un PeerId, refusé sans, configuration inchangée.
    let named = "/dns4/boot.example.org/tcp/1/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d";
    let boot = |v: &str| apply(&path, &serde_json::json!({ "nœuds d'amorçage": v }));
    assert_eq!(boot(named).unwrap().config.bootstrap, [named]);
    assert!(boot("/dns4/boot.example.org/tcp/1").err().unwrap().contains("sans PeerId"));
    assert_eq!(Config::load(&path).unwrap().bootstrap, [named]);
    // Adresse IPv6 publique : refusée si elle ne peut pas être publiée.
    let v6 = |v: &str| apply(&path, &serde_json::json!({ "adresse IPv6 publique": v }));
    assert_eq!(v6(" 2001:DB8::5 ").unwrap().config.public_ip6.as_deref(), Some("2001:db8::5"));
    for bad in ["fe80::1", "fd00::1", "203.0.113.5", "2001:db8::5/64", "box"] {
        assert!(v6(bad).err().unwrap().contains("valeur invalide"), "{bad}");
    }
    assert_eq!(v6("").unwrap().config.public_ip6, None);
    // Ports d'écoute réglables (plusieurs Nœuds sur une machine).
    let a = apply(
        &path,
        &serde_json::json!({ "adresse d'écoute (blocs et annuaire)": "/ip4/0.0.0.0/tcp/4011",
                             "adresse d'écoute": "/ip4/0.0.0.0/tcp/4013" }),
    )
    .unwrap();
    assert_eq!(
        a.config.listen_addrs(),
        vec!["/ip4/0.0.0.0/tcp/4011".to_string()]
    );
    assert_eq!(a.config.admin_listen, "/ip4/0.0.0.0/tcp/4013");
    assert!(apply(
        &path,
        &serde_json::json!({ "adresse d'écoute (blocs et annuaire)": "4011" })
    )
    .is_err());
    assert!(apply(
        &path,
        &serde_json::json!({ "adresse d'écoute": "/ip4/0.0.0.0/udp/4013" })
    )
    .is_err());
}

#[test]
fn listen_setting_is_single_and_old_files_still_load() {
    let mut c = config(&temp_dir("listen"));
    c.listen = "/ip4/0.0.0.0/tcp/4001".into();
    assert_eq!(c.listen_addrs(), vec!["/ip4/0.0.0.0/tcp/4001".to_string()]);
    let v = serde_json::to_value(&c).unwrap();
    assert!(v.get("dht_listen").is_none() && v.get("blocks_listen").is_none());
    // Fichier d'avant la pile unique : ses deux ports restent ceux écoutés.
    let mut old = v.clone();
    old["dht_listen"] = "/ip4/0.0.0.0/tcp/4001".into();
    old["blocks_listen"] = "/ip4/0.0.0.0/tcp/4002".into();
    old.as_object_mut().unwrap().remove("listen");
    let old: Config = serde_json::from_value(old).unwrap();
    assert_eq!(
        old.listen_addrs(),
        vec![
            "/ip4/0.0.0.0/tcp/4002".to_string(),
            "/ip4/0.0.0.0/tcp/4001".to_string()
        ]
    );
}

/// Heure réelle, relue à chaque code 2FA : un code calculé trop tôt est
/// périmé si la période de 30 s change pendant le test.
fn clock() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// 2FA du Nœud (`deploiement.packaging#2fa-noeud`) : bandeau tant qu'il n'est
/// pas activé ; une action critique sans code est différée de 72 h,
/// annulable, puis exécutée à échéance ; avec un code valide, aussitôt.
#[tokio::test(flavor = "multi_thread")]
async fn critical_actions_need_the_node_2fa_or_wait_72_hours() {
    let dir = temp_dir("node2fa");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let st = status(&sh, now);

    s3m_protocol::i18n::assert_no_french(&st);
    assert!(st["bandeau"][0]["texte"].as_str().unwrap().contains("2FA"), "{}", st["bandeau"]);
    // Le formulaire d'une action critique porte le champ « code 2FA ».
    assert!(st.to_string().contains("code 2FA"));
    // Sans code : différée, puis annulée.
    let r = act(&sh, "regenerate_totp", with_proof(&sh, now, serde_json::json!({}))).unwrap();
    assert!(r["message"].as_str().unwrap().contains("72 h"), "{r}");
    let secret = sh.node2fa.lock().unwrap().secret();
    assert_eq!(secret, None, "rien d'exécuté");
    let id = sh.node2fa.lock().unwrap().pending[0].id;
    act(&sh, "cancel_node_op", serde_json::json!({ "id": id.to_string() })).unwrap();
    assert!(sh.node2fa.lock().unwrap().pending.is_empty());
    // Activation par un code, puis code exigé et vérifié.
    act(&sh, "show_totp", with_proof(&sh, now, serde_json::json!({}))).unwrap();
    let secret = admin_secret(&sh).unwrap();
    let code = |t: u64| format!("{:06}", s3m_node::admin::hotp(&secret, t / 30, 6));
    act(&sh, "enable_node_2fa", serde_json::json!({ "code": code(clock()) })).unwrap();
    assert!(!status(&sh, now)["bandeau"].to_string().contains("double authentification"), "bandeau retiré");
    // Secret confirmé : QR code plus jamais réaffiché, même avec la phrase.
    assert!(act(&sh, "show_totp", with_proof(&sh, now, serde_json::json!({}))).unwrap_err().contains("plus affiché"));
    assert!(!status(&sh, now).to_string().contains("<svg"));
    assert!(act(&sh, "regenerate_totp", with_proof(&sh, now, serde_json::json!({ "code 2FA": "000000" }))).is_err());
    // Saisies qui ne peuvent pas être un code : refusées sans compter.
    for bad in ["12345", "abcdef", "1234567"] {
        let e = act(&sh, "disable_node_2fa", serde_json::json!({ "code 2FA": bad })).unwrap_err();
        assert!(e.contains("6 chiffres"), "{e}");
    }
    for _ in 0..6 {
        assert!(act(&sh, "enable_node_2fa", serde_json::json!({ "code": "" })).unwrap_err().contains("6 chiffres"));
    }
    assert_eq!(sh.node2fa.lock().unwrap().code_failures, 1, "seul le code 000000 a compté");
    // 5 codes faux de suite : codes refusés 15 min, même justes ; le champ
    // laisse place à une explication, l'action différée reste possible.
    for left in (1..4).rev() {
        let e = act(&sh, "disable_node_2fa", serde_json::json!({ "code 2FA": "000000" })).unwrap_err();
        assert!(e.contains(&format!("{left} essai")), "{e}");
    }
    assert!(act(&sh, "disable_node_2fa", serde_json::json!({ "code 2FA": "000000" })).unwrap_err().contains("15 min"));
    assert!(act(&sh, "disable_node_2fa", serde_json::json!({ "code 2FA": code(now) })).unwrap_err().contains("min"));
    assert!(sh.secrets.lock().unwrap().get().operator.code_locked_until > now, "gardé sur le disque");
    let st = status(&sh, now);
    s3m_protocol::i18n::assert_no_french(&st);
    let f = &st["2FA du nœud"]["_formulaires"][1];
    assert!(!f.to_string().contains("code 2FA") && f["texte"][0].as_str().unwrap().contains("bloqué"), "{f}");
    sh.node2fa.lock().unwrap().code_locked_until = now - 1;
    assert!(status(&sh, now)["2FA du nœud"]["_formulaires"][1].to_string().contains("code 2FA"));
    // Différée puis exécutée à échéance : nouveau secret, 2FA à réactiver.
    act(&sh, "regenerate_totp", with_proof(&sh, now, serde_json::json!({}))).unwrap();
    run_due_node_ops(&sh, now + 71 * 3600);
    assert_eq!(admin_secret(&sh), Some(secret));
    run_due_node_ops(&sh, now + 73 * 3600);
    assert!(admin_secret(&sh).is_some_and(|s| s != secret), "exécutée à échéance");
    assert!(status(&sh, now)["bandeau"].to_string().contains("2FA"), "2FA à réactiver");
    // État conservé sur disque, chiffré ; retrait : secret oublié.
    let stored = sh.secrets.lock().unwrap().get().operator.clone();
    assert!(!stored.totp_on && stored.secret() == admin_secret(&sh));
    let raw = std::fs::read(dir.join("data/secrets.bin")).unwrap();
    assert!(!raw.windows(11).any(|w| w == b"totp_secret"));
    assert!(!dir.join("data/operations-noeud.json").exists());
    act(&sh, "disable_node_2fa", serde_json::json!({})).unwrap();
    run_due_node_ops(&sh, now + 80 * 3600);
    assert_eq!(admin_secret(&sh), None);
}

/// Annonce d'un Nœud de remplacement (`securite.incidents-compromissions
/// #annonce-remplacement`) : action critique, différée sans 2FA ; pointeur
/// signé par la clé de secours de la phrase du Nœud ; retrait.
#[tokio::test(flavor = "multi_thread")]
async fn the_operator_announces_then_withdraws_a_replacement_node() {
    use s3m_node::incidents::Replacement;
    use serde_json::json;
    let dir = temp_dir("remplacement");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let now = clock();
    let me = sh.service.lock().unwrap().node_id();
    let new = [9u8; 32];
    let shown = |k: &str| status(&sh, now)["remplacement de ce nœud"]["_contenu"].get(k).cloned();
    let ask = |v| act(&sh, "announce_replacement", v).unwrap();
    // Sans code : rien avant 72 h.
    assert!(ask(json!({ "nœud de remplacement": hex::encode(new) }))["message"].as_str().unwrap().contains("72 h"));
    assert_eq!(Replacement::load(&sh.config.data_dir), Replacement::default());
    run_due_node_ops(&sh, now + 73 * 3600);
    let r = Replacement::load(&sh.config.data_dir);
    assert_eq!((r.seq, r.to.clone()), (1, hex::encode(new)));
    let recovery = node_recovery_pub(&sh.phrase, sh.config.identity_index).unwrap();
    let bytes = r.bytes().unwrap();
    let p = flatbuffers::root::<s3m_protocol::fb::dht::SignedMigrationPointer>(&bytes).unwrap();
    assert_eq!(s3m_protocol::dht::verify_migration_pointer(p, &recovery, &me, None).unwrap(), new);
    assert_eq!(shown("nœud de remplacement annoncé").unwrap(), s3m_protocol::pseudo::fingerprint(&new));
    s3m_protocol::i18n::assert_no_french(&status(&sh, now)["remplacement de ce nœud"]);
    // Son propre identifiant, ou une saisie illisible : refusés.
    for bad in [hex::encode(me), "abc".into()] {
        ask(json!({ "nœud de remplacement": bad }));
        run_due_node_ops(&sh, now + 73 * 3600);
        assert_eq!(Replacement::load(&sh.config.data_dir), r);
    }
    act(&sh, "withdraw_replacement", json!({})).unwrap();
    run_due_node_ops(&sh, now + 73 * 3600);
    let w = Replacement::load(&sh.config.data_dir);
    assert_eq!((w.seq, w.bytes()), (2, None));
    assert!(shown("nœud de remplacement annoncé").is_none());
}

/// Mots demandés par la preuve de la phrase, ajoutés à `v`.
fn with_proof(sh: &s3m_node::daemon::Shared, now: u64, mut v: serde_json::Value) -> serde_json::Value {
    let _ = status(sh, now);
    let words: Vec<&str> = MNEMONIC.split_whitespace().collect();
    // Bloqué : pas de grille.
    let Ok(r) = act(sh, "phrase_challenge", serde_json::json!({})) else { return v };
    for p in r["données"]["positions"].as_array().unwrap() {
        let p = p.as_u64().unwrap() as usize;
        v[format!("mot {p}")] = words[p - 1].into();
    }
    v
}

/// Preuve de la phrase (`securite.incidents-compromissions#preuve-phrase`) :
/// le QR code 2FA ne s'affiche qu'avec 4 mots justes de la phrase du Nœud,
/// demandés en grille ; 5 échecs bloquent 15 min, même après redémarrage.
#[tokio::test(flavor = "multi_thread")]
async fn the_2fa_qr_code_needs_four_words_of_the_node_phrase() {
    let dir = temp_dir("preuve");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let st = status(&sh, now);
    s3m_protocol::i18n::assert_no_french(&st);
    // Deux ouvertures de suite demandent d'autres mots (même tirage par
    // hasard : 1 chance sur 10 626, 3 fois de suite exclue).
    let open = || act(&sh, "phrase_challenge", serde_json::json!({})).unwrap()["données"]["positions"].clone();
    let first = open();
    assert_eq!(first.as_array().unwrap().len(), 4);
    assert!((0..3).any(|_| open() != first));
    assert!(st.to_string().contains("\"preuve_phrase\""), "grille demandée dans le formulaire");
    assert!(act(&sh, "show_totp", serde_json::json!({})).is_err(), "sans les mots : refusé");
    assert!(sh.admin_reveal_until.lock().unwrap().is_none());
    // Juste : QR code affiché.
    act(&sh, "show_totp", with_proof(&sh, now, serde_json::json!({}))).unwrap();
    assert!(sh.admin_reveal_until.lock().unwrap().is_some());
    // 5 échecs (le premier ci-dessus compte déjà… puis remis à zéro par la réussite).
    for _ in 0..5 {
        let mut wrong = with_proof(&sh, now, serde_json::json!({}));
        wrong.as_object_mut().unwrap().values_mut().for_each(|w| *w = "zoo".into());
        assert!(act(&sh, "show_totp", wrong).is_err());
    }
    let locked = s3m_node::node2fa::load_proof(&dir.join("data"));
    assert!(locked.locked_until > now, "blocage gardé sur le disque");
    assert!(act(&sh, "show_totp", with_proof(&sh, now, serde_json::json!({}))).is_err(), "bloqué même avec les bons mots");
    // Le bouton est grisé, sans demande de mots, jusqu'à la fin du blocage.
    let form = |st: &serde_json::Value| st["2FA du nœud"]["_formulaires"][0].clone();
    let st = status(&sh, now);
    s3m_protocol::i18n::assert_no_french(&st);
    let f = form(&st);
    assert_eq!(f["nom"], "show_totp");
    assert!(f.get("désactivé").is_some() && f.get("preuve_phrase").is_none(), "{f}");
    sh.phrase_proof.lock().unwrap().locked_until = now - 1;
    let f = form(&status(&sh, now));
    assert!(f.get("désactivé").is_none() && f.get("preuve_phrase").is_some(), "{f}");
}

/// Équilibre du stockage (`node.PartnerAccount#dimensionnement`) :
/// rattachement automatique désactivé, l'autorisé = les quotas accordés ;
/// espace offert réglé à la main : il compte pour les partenaires, avec un
/// bandeau s'il dépasse l'espace restant, l'espace inexploité sinon.
#[tokio::test(flavor = "multi_thread")]
async fn storage_balance_follows_attach_and_manual_offer_settings() {
    const G: u64 = 1 << 30;
    let dir = temp_dir("balance");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let now = 2_000_000_000;
    {
        let mut s = sh.service.lock().unwrap();
        s.attach_policy.enabled = false;
        s.partner_policy.offer_auto = false;
        s.partner_policy.offer_bytes = 10 * G;
    }
    let st = status(&sh, now);

    s3m_protocol::i18n::assert_no_french(&st);
    let b = &st["équilibre du stockage"];
    assert_eq!(b["espace des utilisateurs"], "0.0 Gio / 0.0 Gio", "{b}");
    // 100 − 0 − 1 (secours, 1 %) − 2 = 97 Gio restants, 10 offerts : 87 inexploités.
    assert!(b["espace vide inexploité"].as_str().unwrap().starts_with("87.0 Gio"), "{b}");
    let banners = |st: &serde_json::Value| -> Vec<String> {
        let v = st["bandeau"].clone();
        let list = if v.is_array() { v.as_array().unwrap().clone() } else { vec![v] };
        list.iter().filter_map(|x| x["texte"].as_str().map(str::to_string)).collect()
    };
    assert!(!banners(&st).iter().any(|t| t.contains("espace offert")));
    sh.service.lock().unwrap().partner_policy.offer_bytes = 99 * G;
    let st = status(&sh, now);

    s3m_protocol::i18n::assert_no_french(&st);
    assert!(banners(&st).iter().any(|t| t.contains("espace offert")), "bandeau d'alerte");
    assert!(banners(&st).iter().any(|t| t.contains("2FA")), "le bandeau 2FA reste");
    assert!(st["équilibre du stockage"].get("espace vide inexploité").is_none());
}

/// Identité fixée par l'assistant (`deploiement.appairage-admin#temporaire`) :
/// UPnP activé, mDNS gardé (`network.bootstrap#reseau-local`), dans `node.json`.
#[test]
fn fixing_the_identity_enables_upnp_and_keeps_mdns() {
    let dir = temp_dir("identity-fixed");
    let path = dir.join("node.json");
    let mut init = config(&dir);
    init.upnp = false;
    init.mdns = true;
    std::fs::write(&path, serde_json::to_string_pretty(&init).unwrap()).unwrap();
    let mut c = Config::load(&path).unwrap();
    s3m_node::setup::on_identity_fixed(&mut c).unwrap();
    assert!(c.upnp && c.mdns);
    let saved = Config::load(&path).unwrap();
    assert!(saved.upnp && saved.mdns);
}

/// Adresse directe publiée (`network.traversee-nat#annonce`) : adresse et
/// port publics paramétrés, sinon box ouverte par UPnP, sinon rien ; jamais
/// une adresse de réseau local ni une adresse observée par un pair.
#[test]
fn only_configured_or_upnp_public_addresses_are_published() {
    use s3m_node::net::NatState;
    let mut c = config(&temp_dir("announce"));
    c.listen = "/ip4/192.168.1.20/tcp/4001".into();
    let observed = NatState {
        external: vec!["/ip4/203.0.113.50/tcp/51000".into()],
        lan: vec!["/ip4/192.168.1.20/tcp/4001".into()],
        ..Default::default()
    };
    // Ni public_ip, ni UPnP : aucune adresse (ni l'écoute, ni l'observée).
    assert_eq!(announced_direct(&c, &observed), None);
    // Box ouverte par UPnP.
    let upnp = NatState {
        published: vec!["/ip4/203.0.113.9/tcp/24001".into()],
        ..Default::default()
    };
    assert_eq!(announced_direct(&c, &upnp), Some(("203.0.113.9".into(), 24001)));
    // Adresse paramétrée : prioritaire, port d'écoute à défaut de port public.
    c.public_ip = Some("198.51.100.4".into());
    assert_eq!(announced_direct(&c, &upnp), Some(("198.51.100.4".into(), 4001)));
    c.public_port = Some(14001);
    assert_eq!(announced_addr(&c), Some(("198.51.100.4".into(), 14001)));
    assert_eq!(declared_external(&c).len(), 2);
    // Adresse paramétrée de réseau local : jamais publiée (UPnP à défaut).
    for ip in ["192.168.1.20", "10.0.0.1", "127.0.0.1", "100.64.1.1", "fe80::1"] {
        c.public_ip = Some(ip.into());
        assert!(declared_external(&c).is_empty(), "{ip}");
        assert_eq!(announced_direct(&c, &observed), None, "{ip}");
        assert_eq!(announced_direct(&c, &upnp), Some(("203.0.113.9".into(), 24001)), "{ip}");
    }
}

/// IPv6 paramétrée (`network.traversee-nat#ipv6`) : port d'écoute, après
/// l'IPv4 ; et une clé d'index par famille (`network.decouverte-noeuds`).
#[test]
fn a_configured_ipv6_address_is_published_next_to_the_ipv4_one() {
    let mut c = config(&temp_dir("announce6"));
    c.listen = "/ip4/0.0.0.0/tcp/4001".into();
    c.public_ip = Some("198.51.100.4".into());
    c.public_port = Some(14001);
    c.public_ip6 = Some(" 2001:DB8::5 ".into());
    let a: Vec<String> = declared_external(&c).iter().map(|a| a.to_string()).collect();
    assert_eq!(a, [
        "/ip4/198.51.100.4/tcp/14001",
        "/ip4/198.51.100.4/udp/14001/quic-v1",
        "/ip6/2001:db8::5/tcp/4001",
        "/ip6/2001:db8::5/udp/4001/quic-v1",
    ]);
    let ips = s3m_node::daemon::published_ips(announced_addr(&c).as_ref(), &a);
    assert_eq!(ips.iter().map(|i| i.to_string()).collect::<Vec<_>>(), ["198.51.100.4", "2001:db8::5"]);
    for bad in ["fe80::1", "fd00::1", "::ffff:198.51.100.4", "198.51.100.4", ""] {
        c.public_ip6 = Some(bad.into());
        assert_eq!(declared_external(&c).len(), 2, "{bad}");
    }
    c.public_ip6 = Some("2001:db8::5".into());
    c.ipv6 = false;
    assert_eq!(declared_external(&c).len(), 2, "IPv6 désactivé");
    // Ancien fichier sans ces réglages : IPv6 active, rien de déclaré.
    let mut v = serde_json::to_value(&c).unwrap();
    v.as_object_mut().unwrap().retain(|k, _| k != "ipv6" && k != "public_ip6");
    let old: Config = serde_json::from_value(v).unwrap();
    assert!(old.ipv6 && old.public_ip6.is_none());
}

/// Pendant un cycle (état de dispersion verrouillé), la page Partenaires
/// garde le dernier état lu : un partenaire sondé reste « en ligne », pas
/// « ? », et la carte garde ses candidats (`deploiement.packaging`).
#[tokio::test(flavor = "multi_thread")]
async fn partners_stay_online_in_the_dashboard_during_a_cycle() {
    let dir = temp_dir("partners-view");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let now = 2_000_000_000;
    let id = [0x42u8; 32];
    sh.service.lock().unwrap().partners.insert(id, PartnerState::default());
    {
        let mut d = sh.dispersal.lock().await;
        let p = d.partnering.peers.entry(hex::encode(id)).or_default();
        p.status = "partenaire".into();
        p.last_probe = now - 10;
        p.last_answer = now - 10;
        let c = d.partnering.peers.entry(hex::encode([0x43u8; 32])).or_default();
        c.status = "candidat".into();
        c.ip = "8.8.8.8".into();
    }
    let online = |v: &serde_json::Value| v.to_string().contains('✔');
    let candidates = |v: &serde_json::Value| {
        v["points"].as_array().unwrap().iter().filter(|p| p["kind"] == "candidat").count() as u64
            + v["non_localises"]["candidat"].as_u64().unwrap_or(0)
    };
    assert!(online(&status(&sh, now)), "partenaire sondé : en ligne");
    assert_eq!(candidates(&map_points(&sh)), 1);
    let cycle = sh.dispersal.lock().await;
    let during = status(&sh, now);
    assert!(online(&during), "pendant un cycle : dernier état gardé");
    assert!(during.to_string().contains("dispersion-utilisateurs"), "panneau de la dispersion gardé");
    assert!(!during.to_string().contains("cycle en cours"), "aucune section vidée");
    assert_eq!(candidates(&map_points(&sh)), 1, "carte : candidats gardés pendant un cycle");
    // Cycle signalé, avec son avancement.
    *sh.cycle_since.lock().unwrap() = Some(now - 60);
    sh.service.lock().unwrap().cycle_stripes = 7;
    let marked = status(&sh, now);
    assert_eq!(marked["dispersion"]["cycle en cours depuis"], now - 60);
    assert_eq!(marked["dispersion"]["groupes de blocs dispersés pendant le cycle"], 7);
    assert_eq!(marked["contrôles et réparation"]["cycle en cours depuis"], now - 60);
    *sh.cycle_since.lock().unwrap() = None;
    drop(cycle);
    assert!(status(&sh, now)["dispersion"].get("cycle en cours depuis").is_none(), "fin du cycle : plus signalé");
}

/// Planification (`deploiement.packaging#planification`) : l'écran répond et
/// montre l'étape en cours pendant qu'un tour garde l'état de dispersion.
#[tokio::test(flavor = "multi_thread")]
async fn the_schedule_answers_during_a_turn() {
    use s3m_node::schedule::{enter, scope, Job, Why};
    let dir = temp_dir("schedule");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let now = 2_000_000_000;
    let full = act(&sh, "planification", serde_json::json!({ "span": 3600 })).unwrap();
    assert_eq!(full["jobs"].as_array().unwrap().len(), Job::ALL.len());
    assert!(full["turn"]["next_at"].is_u64(), "premier tour annoncé dès le démarrage");
    let held = sh.dispersal.lock().await;
    sh.schedule.begin_turn(now);
    scope(sh.schedule.clone(), async {
        let _span = enter(Job::Challenges, now, Why::Work);
        let t0 = std::time::Instant::now();
        let v = act(&sh, "planification", serde_json::json!({ "live": true })).unwrap();
        assert!(t0.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(v["turn"]["step"], "checks");
        assert_eq!(v["turn"]["job"], "challenges");
        assert!(v["jobs"][0].get("runs").is_none(), "en direct : sans l'historique");
        s3m_protocol::i18n::assert_no_french(&v);
    })
    .await;
    drop(held);
    assert!(act(&sh, "planification", serde_json::json!({ "span": 5 })).is_err());
    assert!(act(&sh, "planification", serde_json::json!({})).is_err());
    assert!(sh.config.data_dir.join(s3m_node::schedule::FILE).exists());
}

/// `deploiement.packaging#planification` : écran du mode expert seulement,
/// servi avec son script.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_schedule_page_is_expert_only() {
    let dir = temp_dir("schedule-page");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let st = s3m_node::daemon::status(&sh, 2_000_000_000);
    s3m_protocol::i18n::assert_no_french(&st);
    let pages = st["pages"].as_array().unwrap();
    let i = pages.iter().position(|p| p["id"] == "planification").expect("écran");
    assert_eq!(pages[i]["cadre"], "planification.html");
    assert_eq!(pages[i]["groupe"], pages[i + 1]["groupe"]);
    assert_eq!(pages[i + 1]["id"], "monitoring");
    assert!(!st["pages simples"].as_array().unwrap().iter().any(|p| p["id"] == "planification"));
    for f in ["planification.html", "planification.js"] {
        assert!(s3m_node::daemon::ASSETS.iter().any(|a| a.0 == f), "{f}");
    }
}

/// Une opération différée refusée est un échec, pas un passage réussi.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_delayed_operation_is_reported() {
    let dir = temp_dir("delayed-failed");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let op = serde_json::json!({ "id": 1, "name": "inconnue", "label": "test", "values": {}, "created_at": 1, "due_at": 2 });
    sh.node2fa.lock().unwrap().pending.push(serde_json::from_value(op).unwrap());
    let r = run_due_node_ops(&sh, 10);
    assert_eq!((r.ok, r.failed), (0, 1));
    assert!(r.error.is_some());
}

/// Un partenaire en retrait n'est plus réconcilié : il ne crée aucun retard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_partner_makes_no_reconcile_due() {
    use s3m_node::schedule::Job;
    let dir = temp_dir("withdrawn");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let p = [7u8; 32];
    sh.service.lock().unwrap().partners.insert(p, Default::default());
    sh.addrs.lock().unwrap().insert(p, Default::default());
    let mut d = sh.dispersal.lock().await;
    d.snapshot.stripe = Some(Default::default());
    d.upkeep.reconciled.insert(hex::encode(p), 1);
    schedule_due(&sh, &d, 1, 2_000_000_000);
    assert!(sh.schedule.due(Job::Reconcile).is_some());
    sh.excluded.lock().unwrap().insert(p);
    schedule_due(&sh, &d, 1, 2_000_000_000);
    assert_eq!(sh.schedule.due(Job::Reconcile), None);
}

/// Monitoring (`deploiement.monitoring`) : seuils enregistrés, appliqués sans
/// redémarrage, et alerte envoyée par les canaux existants.
#[tokio::test(flavor = "multi_thread")]
async fn alert_limits_apply_at_once_and_reach_the_alerts() {
    use s3m_node::monitoring::{DiskInfo, DiskSample, Sample};
    let dir = temp_dir("monitoring");
    let file = dir.join("node.json");
    std::fs::write(&file, serde_json::to_string(&config(&dir)).unwrap()).unwrap();
    let (sh, _url) = start(Config::load(&file).unwrap()).await.unwrap();
    let v = act(&sh, "monitoring", serde_json::json!({})).unwrap();
    assert_eq!(v["thresholds"]["disk"], serde_json::json!({ "on": true, "pct": 90 }));
    s3m_protocol::i18n::assert_no_french(&v);

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let full = |at: u64| Sample {
        at, ms: 5_000, cpu: 10.0, cpu_s3m: 1.0, temp: None, mem_used: 1, mem_total: 2, mem_s3m: 1, received: 0, sent: 0,
        disks: vec![DiskSample { id: "essai".into(), used: 95, total: 100, read: 0, written: 0 }],
    };
    let push = |at: u64| {
        let mut m = sh.monitor.lock().unwrap();
        m.disks = [("essai".to_string(), DiskInfo { paths: vec![], volumes: vec![1] })].into();
        m.push(full(at));
    };
    let alerts = || s3m_node::daemon::critical_alerts(&sh).into_iter().filter(|a| a.0.starts_with("seuil:")).collect::<Vec<_>>();
    push(now + 60);
    let a = alerts();
    assert_eq!((a.len(), a[0].0.as_str()), (1, "seuil:disque:essai"));
    assert!(a[0].2.contains("95 %") && a[0].2.contains("Part de S3m"), "{}", a[0].2);

    // Seuil propre à ce disque : appliqué aussitôt, gardé dans le fichier.
    let mut t = v["thresholds"].clone();
    t["memory"] = serde_json::json!({ "on": true, "pct": 40, "minutes": 1 });
    act(&sh, "set_monitoring", serde_json::json!({ "thresholds": t, "disks": { "essai": { "on": false, "pct": 97 } } })).unwrap();
    assert!(alerts().is_empty());
    let kept = Config::load(&file).unwrap();
    assert_eq!((kept.monitoring.memory.pct, kept.disk_thresholds["essai"].pct), (40, 97));
    // Hors bornes : refusé, rien ne change.
    t["disk"]["pct"] = serde_json::json!(100);
    assert!(act(&sh, "set_monitoring", serde_json::json!({ "thresholds": t, "disks": {} })).is_err());
    assert!(act(&sh, "set_monitoring", serde_json::json!({})).is_err());
    assert_eq!(Config::load(&file).unwrap().monitoring, kept.monitoring);
}

#[test]
fn the_admin_address_to_type_prefers_the_lan() {
    use s3m_node::daemon::admin_addr_to_type;
    let l = |v: &[&str]| -> Vec<libp2p::Multiaddr> { v.iter().map(|a| a.parse().unwrap()).collect() };
    let all = l(&["/ip4/127.0.0.1/tcp/5101", "/ip4/172.20.0.1/tcp/5101", "/ip4/192.168.0.5/tcp/5101"]);
    let lan = Some("192.168.0.5".parse().unwrap());
    assert_eq!(admin_addr_to_type(&all, lan).as_deref(), Some("192.168.0.5:5101"));
    assert_eq!(admin_addr_to_type(&all, None).as_deref(), Some("172.20.0.1:5101"));
    assert_eq!(admin_addr_to_type(&all[..1], lan).as_deref(), Some("127.0.0.1:5101"));
    assert_eq!(admin_addr_to_type(&[], lan), None);
}

/// `agilite.migration-vehicule#information` : des Nœuds refusent ce logiciel,
/// l'opérateur est prévenu.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_refusing_this_version_raise_a_banner() {
    let dir = temp_dir("update-required");
    let (sh, _url) = start(config(&dir)).await.unwrap();
    let banner = || {
        let v = status(&sh, 1_000);
        s3m_protocol::i18n::assert_no_french(&v);
        v["bandeau"].as_array().into_iter().flatten().any(|b| s3m_protocol::i18n::render_fr(b["texte"].as_str().unwrap_or_default()) == "Mise à jour de S3m nécessaire" && b["détail"].to_string().contains("n'échangent plus"))
    };
    assert!(!banner());
    let book = sh.service.lock().unwrap().usage.clone();
    book.lock().unwrap().set_update_required(&[7; 32], true);
    assert!(banner());
    book.lock().unwrap().set_update_required(&[7; 32], false);
    assert!(!banner());
}
