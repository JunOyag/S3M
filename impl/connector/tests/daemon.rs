//! `deploiement.packaging` (partie connector) : exécutable relié à un vrai
//! Nœud sur TCP local.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x10; 32];
const NOW: u64 = 1_000_000;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

async fn http_get(port: u16, path: &str, token: &str) -> String {
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

/// Réglages sur place (`deploiement.packaging#organisation`) : chaque
/// réglage appartient à une section citée par un écran, la ligne qu'il
/// remplace existe, et aucun écran ne rassemble les réglages.
fn assert_settings_in_place(st: &serde_json::Value, optional: &[&str]) {
    let pages = st["pages"].as_array().unwrap();
    let cited: Vec<&str> = pages.iter().flat_map(|p| p["sections"].as_array().unwrap()).filter_map(|s| s.as_str()).collect();
    for p in pages.iter().chain(st["pages simples"].as_array().unwrap()) {
        assert!(p["id"] != "configuration" && p["id"] != "parametres", "écran de réglages : {p}");
        assert!(p["id"] == "accueil" || p["groupe"].is_string(), "écran hors du menu : {p}");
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
fn user_identity_comes_from_the_recovery_phrase() {
    let (a, pa) = user_keys(MNEMONIC, 0).unwrap();
    let (b, _) = user_keys(MNEMONIC, 1).unwrap();
    assert_ne!(a, b);
    assert_eq!(pa, pk(&a));
    assert!(user_keys("not a phrase", 0).is_err());
    assert_eq!(generate_mnemonic().unwrap().split_whitespace().count(), 24);
}

#[tokio::test(flavor = "multi_thread")]
async fn connector_watches_its_node_keeps_a_rescue_grant_and_serves_its_dashboard() {
    let dir = std::env::temp_dir().join(format!("p2p-conn-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let (_, pub_user) = user_keys(MNEMONIC, 0).unwrap();
    let salt = [7u8; 16];

    let mut ns = NodeService::new(NODE);
    ns.users.insert(
        pub_user,
        UserAccount {
            salt: attach::attachment(&user_keys(MNEMONIC, 0).unwrap().0, &NODE, &salt),
            quota_bytes: 1 << 20,
            used_bytes: 0,
            root: [0; 32],
        },
    );
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let node = BlockServer::start(
        NODE,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        Arc::new(s3m_node::service_lock::ServiceLock::new(ns)),
        clock.clone(),
    )
    .await
    .unwrap();
    let addr = node.listen_addr().await.unwrap();

    let config = Config {
        seed_file: dir.join("user.seed"),
        identity_index: 0,
        data_dir: dir.join("data"),
        node: NodeLink {
            addr: addr.to_string(),
            node_id: hex::encode(pk(&NODE)),
            salt: hex::encode(salt),
        },
        api_port: 0,
        q_max_bytes: DEFAULT_Q_MAX_BYTES,
        watch_interval_s: 3600,
        mount_point: None,
        access: None,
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
    let (shared, url) = start(config, clock).await.unwrap();
    // Vue de la barre des tâches : calculée sans se bloquer (un seul verrou
    // du canal à la fois).
    let sh2 = shared.clone();
    let view = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(move || s3m_connector::daemon::tray_view(&sh2)),
    )
    .await
    .expect("tray_view ne doit pas se bloquer")
    .unwrap();
    assert_eq!(view.unread_messages, 0);
    watch_once(&shared).await;
    {
        let h = shared.health.lock().unwrap();
        assert_eq!(h.reachable, Some(true), "{:?}", h.last_error);
    }
    // Rattachée : plus de mise en route, même Nœud arrêté ensuite.
    assert!(status(&shared).get("mise en route").is_none());
    assert_eq!(*shared.grant_expiry.lock().unwrap(), Some(NOW + 15_552_000));
    assert!(dir.join("data/grant.bin").exists());
    assert!(dir.join("data/device.key").exists());

    let (base, token) = url.split_once("/#token=").unwrap();
    let port: u16 = base.rsplit(':').next().unwrap().parse().unwrap();
    let ok = http_get(port, "/api/status", token).await;
    // `protocols.partage#qr-anime` : 12 petits QR codes (41 points et la marge).
    let qr: Vec<&str> = ok.split("viewBox=\\\"0 0 49 49\\\"").collect();
    assert_eq!(qr.len() - 1, 12, "QR code de contact animé");
    assert!(
        // Titre envoyé sous sa clé (aucun texte français en transit).
        ok.starts_with("HTTP/1.1 200") && ok.contains("label.s3m_connector"),
        "{ok}"
    );
    // Données en mémoire (`blob:`) : seulement dans l'Explorateur, et jamais
    // comme script (`#affichage-fichier`).
    let csp = |r: String| r.lines().find(|l| l.to_lowercase().starts_with("content-security-policy")).unwrap().to_string();
    let page = csp(http_get(port, "/index.html", token).await);
    assert!(!page.contains("blob:"));
    // Page jamais affichée dans celle d'un autre site, ni détournée.
    for rule in ["frame-ancestors 'self'", "base-uri 'none'", "form-action 'self'"] {
        assert!(page.contains(rule), "{page}");
    }
    let c = csp(http_get(port, "/explorer.html", token).await);
    assert!(c.contains("default-src 'self';") && c.contains("frame-src blob:;") && !c.contains("script-src"), "{c}");
    assert!(http_get(port, "/api/status", "00")
        .await
        .starts_with("HTTP/1.1 403"));

    // Nœud arrêté : indisponibilité détectée, autorisation conservée.
    drop(node);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    watch_once(&shared).await;
    {
        let h = shared.health.lock().unwrap();
        assert_eq!(h.reachable, Some(false));
        assert_eq!(h.inactivity_detected_at, Some(NOW));
    }
    assert!(status(&shared).get("mise en route").is_none());

    // Arrêt de l'identité sans quitter le processus (changement de Nœud) :
    // plus aucune référence, port du tableau de bord libéré, configuration
    // et données déplaçables.
    std::fs::write(dir.join("connector.json"), "{}").unwrap();
    let weak = Arc::downgrade(&shared);
    s3m_connector::daemon::stop(shared).await;
    assert!(weak.upgrade().is_none(), "identité encore retenue");
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_err(),
        "port du tableau de bord libéré"
    );
    s3m_connector::setup::set_aside_config(&dir, 42).unwrap();
    assert!(dir.join("data.42").exists() && dir.join("connector.42.json").exists());
}

#[test]
fn drive_letter_is_normalised_and_system_disk_refused() {
    use s3m_connector::daemon::parse_drive_letter;
    for s in ["s", "S:", " s:\\ ", "S:/"] {
        assert_eq!(parse_drive_letter(s).unwrap(), "S:");
    }
    assert!(parse_drive_letter("C").is_err());
    assert!(parse_drive_letter("SS").is_err());
    assert!(parse_drive_letter("1").is_err());
    assert!(parse_drive_letter("").is_err());
}

#[test]
fn stale_folders_spares_folders_in_use() {
    use s3m_connector::daemon::{stale_folders, LAST_FOLDER_FILE};
    use std::path::PathBuf;
    let dir = std::env::temp_dir().join(format!("s3m-stale-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(LAST_FOLDER_FILE), r"D:\Cloud\Titi").unwrap();
    let cfg = |name: &str, folder: &str| {
        std::fs::write(
            dir.join(name),
            serde_json::json!({ "folder": folder }).to_string(),
        )
        .unwrap()
    };
    cfg("connector.17.json", r"D:\Cloud\Toto");
    // Parent d'un dossier en usage, dossier en usage (casse, barre finale).
    cfg("connector.18.json", r"D:\Cloud");
    cfg("connector.19.json", r"D:\Cloud\2\");
    // Configuration active : pas un ancien dossier.
    cfg("connector.json", r"D:\Cloud\Zut");
    let mut got = stale_folders(
        &dir,
        &[PathBuf::from(r"D:\Cloud\1"), PathBuf::from(r"d:\cloud\2")],
    );
    got.sort();
    assert_eq!(
        got,
        vec![
            PathBuf::from(r"D:\Cloud\Titi"),
            PathBuf::from(r"D:\Cloud\Toto")
        ]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Identité nouvelle, Nœud pas encore joint : étapes de mise en route.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_identity_explains_its_setup_steps() {
    let dir = std::env::temp_dir().join(format!("p2p-onboard-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    let config = Config {
        seed_file: dir.join("user.seed"),
        identity_index: 0,
        data_dir: dir.join("data"),
        node: NodeLink {
            addr: format!("/ip4/127.0.0.1/tcp/9/p2p/{}", libp2p::PeerId::from(libp2p::identity::PublicKey::from(
                libp2p::identity::ed25519::PublicKey::try_from_bytes(&pk(&NODE)).unwrap()))),
            node_id: hex::encode(pk(&NODE)),
            salt: hex::encode([7u8; 16]),
        },
        api_port: 0,
        q_max_bytes: DEFAULT_Q_MAX_BYTES,
        watch_interval_s: 3600,
        mount_point: None,
        access: None,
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
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let (shared, _) = start(config, clock).await.unwrap();
    watch_once(&shared).await;
    let st = status(&shared);
    let steps = &st["mise en route"]["étapes"];
    assert_eq!(steps[0]["état"], "fait");
    assert_eq!(steps[1]["état"], "à faire");
    assert_eq!(steps[2]["état"], "en attente");
    assert_eq!(st["nœud en ligne"], false, "ni preuve en cours, ni réponse : hors ligne");
    // Preuve en cours de calcul : connexion en attente, Nœud pas « hors ligne ».
    shared.proof_computing.store(true, std::sync::atomic::Ordering::SeqCst);
    watch_once(&shared).await;
    let wait = status(&shared);
    let steps = &wait["mise en route"]["étapes"];
    assert_eq!(steps[1]["état"], "en cours");
    assert_eq!(steps[2]["état"], "en attente");
    assert!(steps[2]["détail"].as_str().unwrap().contains("authentifier"), "{steps}");
    assert!(wait["nœud en ligne"].is_null() && wait["connexion au nœud en attente"] == true);
    assert_eq!(wait["nœud rattaché"]["état"], AWAITING_PROOF);
    assert!(wait["nœud rattaché"]["indisponible depuis (s)"].is_null());
    let shown = wait.to_string();
    for wrong in ["Nœud est hors ligne", "Nœud hors ligne", "Nœud injoignable", "ne répond pas"] {
        assert!(!shown.contains(wrong), "« {wrong} » affiché : {shown}");
    }
    assert_eq!(tray_view(&shared).state, TrayState::Starting);
    {
        let mut k = wait.clone();
        s3m_protocol::i18n::keyify(&mut k);
        assert_eq!(s3m_protocol::i18n::french_leftovers(&k), Vec::<String>::new());
    }
    shared.proof_computing.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(st["résumé"][0]["libellé"], "Mise en route");
    assert_eq!(st["résumé"][0]["valeur"], "1 étape(s) sur 4");
    assert_eq!(st["pages"][0]["sections"][0], "mise en route");
    // Nouvelle clé d'alerte proposée : panneau en tête de l'accueil simple,
    // décision dans sa fenêtre (`protocols.canal-noeud`).
    shared.channel.lock().unwrap().pending_announce = Some(([9; 32], 3));
    // Aucun texte français en transit (`s3m_protocol::i18n`).
    {
        let mut k = st.clone();
        s3m_protocol::i18n::keyify(&mut k);
        let left = s3m_protocol::i18n::french_leftovers(&k);
        for l in &left {
            eprintln!("RESTE {l}");
        }
        assert!(left.is_empty(), "{} texte(s) français en transit", left.len());
    }
    let st2 = status(&shared);
    assert_eq!(st2["pages simples"][0]["sections"][0], "nouvelle clé d'alerte à vérifier");
    let panel = &st2["nouvelle clé d'alerte à vérifier"]["_formulaires"][0]["panneau"];
    let names: Vec<&str> = panel["formulaires"].as_array().unwrap().iter().map(|f| f["nom"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["accept_announce_replacement", "refuse_announce_replacement"]);
    assert!(panel["texte"].as_array().unwrap().len() >= 3, "explication pour un public non averti");
    shared.channel.lock().unwrap().pending_announce = None;
    // « Renouveler la clé d'attachement » est dans sa section, pas dans les actions.
    assert_eq!(st["clé d'attachement"]["_formulaires"][0]["nom"], "renew_attachment_key");
    assert!(!st["actions"].as_array().unwrap().iter().any(|a| a["nom"] == "renew_attachment_key"));
    // Audit demandé : bouton grisé avec l'heure du lancement ; pas de second
    // audit tant qu'il dure. Nœud hors ligne : pas d'audit.
    let audit = |st: &serde_json::Value| st["audit de la dispersion"]["_formulaires"][0].clone();
    let ask = || s3m_connector::audit::action(&shared, "audit_now", &serde_json::json!({})).unwrap();
    shared.health.lock().unwrap().reachable = None;
    ask().unwrap();
    let f = audit(&status(&shared));
    assert!(f["désactivé"].is_string() && f["depuis"].is_u64(), "{f}");
    assert!(ask().is_err(), "déjà en cours");
    shared.audit.lock().unwrap().started_at = None;
    shared.health.lock().unwrap().reachable = Some(false);
    assert!(ask().is_err(), "Nœud hors ligne");
    assert!(audit(&status(&shared)).get("depuis").is_none());
    // Synchronisation et nettoyage en cours : boutons grisés, avec la date du
    // lancement ; l'état reste servi pendant que l'espace local est gardé.
    use std::sync::atomic::Ordering::SeqCst;
    let action = |st: &serde_json::Value, n: &str| st["actions"].as_array().unwrap().iter().find(|a| a["nom"] == n).cloned();
    shared.health.lock().unwrap().reachable = None;
    for _ in 0..200 {
        if sync_since(&shared).is_none() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(action(&page_status(&shared), "sync_now").unwrap().get("désactivé").is_none());
    {
        let guard = shared.drive.as_ref().map(|d| d.lock().unwrap());
        shared.drive_held.store(true, SeqCst);
        shared.sync_running.store(true, SeqCst);
        *shared.sync_started_at.lock().unwrap() = 42;
        let a = action(&page_status(&shared), "sync_now").unwrap();
        assert_eq!((&a["désactivé"], &a["depuis"]), (&"Synchronisation en cours".into(), &42.into()), "{a}");
        assert!(start_cleanup(&shared).is_err(), "pas de nettoyage pendant une synchronisation");
        shared.sync_running.store(false, SeqCst);
        shared.cleanup.lock().unwrap().started_at = Some(43);
        let a = action(&page_status(&shared), "sync_now").unwrap();
        assert_eq!(a["désactivé"], "Indisponible pendant le nettoyage en cours");
        assert!(a.get("depuis").is_none(), "durée du nettoyage, pas de la synchronisation : {a}");
        assert!(start_cleanup(&shared).is_err(), "un seul nettoyage à la fois");
        shared.cleanup.lock().unwrap().started_at = None;
        shared.drive_held.store(false, SeqCst);
        drop(guard);
    }
    assert!(action(&page_status(&shared), "sync_now").unwrap().get("depuis").is_none());
    // 5 preuves fausses de la phrase : « Activer le 2FA » grisé, sans
    // demande de mots, jusqu'à la fin du blocage.
    let form = |st: &serde_json::Value| st["sécurité renforcée (2FA)"]["_formulaires"][0].clone();
    for _ in 0..5 {
        assert!(form(&status(&shared)).get("preuve_phrase").is_some());
        let act = |n: &str, v: serde_json::Value| s3m_connector::daemon::security_action(&shared, n, &v);
        let r = act("phrase_challenge", serde_json::json!({})).unwrap();
        let wrong: serde_json::Map<String, serde_json::Value> =
            r["données"]["positions"].as_array().unwrap().iter().map(|p| (format!("mot {p}"), "zoo".into())).collect();
        assert!(act("prepare_2fa", wrong.into()).is_err());
    }
    let f = form(&status(&shared));
    assert_eq!(f["nom"], "prepare_2fa");
    assert!(f.get("désactivé").is_some() && f.get("preuve_phrase").is_none(), "{f}");
    shared.phrase_proof.lock().unwrap().locked_until = 0;
    assert!(form(&status(&shared)).get("désactivé").is_none());
    // Messages du Nœud non lus : bandeau, sauf sur l'écran Messages où il mène.
    let unread = |st: &serde_json::Value| st["bandeau"].as_array().into_iter().flatten().find(|b| b["page"] == "messages").cloned();
    assert!(unread(&st).is_none());
    shared.channel.lock().unwrap().received.push(
        serde_json::from_value(serde_json::json!({ "kind": "Info", "seq": 1, "timestamp": 1, "text": "Bonjour", "successor": null, "read": false })).unwrap(),
    );
    let b = unread(&status(&shared)).expect("bandeau des messages non lus");
    assert!(b["texte"] == "1 message de votre Nœud non lu" && b["sauf"] == "messages" && b["niveau"] == "info", "{b}");
    shared.channel.lock().unwrap().mark_all_read();
    assert!(unread(&status(&shared)).is_none(), "bandeau retiré une fois lus");
    // Ligne d'emplacement : selon le type d'accès et la plateforme.
    assert_settings_in_place(&st, &["dossier", "lettre", "point de montage"]);
    // Onglets : les mêmes dans les deux modes, puis ceux du mode expert.
    let tabs = |k: &str, g: &str| -> Vec<String> {
        let p = st[k].as_array().unwrap().iter().filter(|p| p["groupe"] == g);
        p.map(|p| p["id"].as_str().unwrap().to_string()).collect()
    };
    assert_eq!(tabs("pages simples", "Fichiers"), ["explorateur", "fichiers", "partages", "contacts"]);
    assert_eq!(tabs("pages", "Fichiers"), ["explorateur", "fichiers", "partages", "contacts", "api-s3"]);
    assert_eq!(tabs("pages simples", "Mon Nœud"), ["noeud", "messages", "changer-noeud"]);
    assert_eq!(tabs("pages", "Mon Nœud"), ["noeud", "messages", "changer-noeud", "urgence", "flux"]);
    // Mode simple : quatre écrans au moins, chaque action citée existe.
    let simple = st["pages simples"].as_array().unwrap();
    assert!(simple.len() >= 4);
    assert_eq!(simple[0]["sections"][0], "mise en route");
    assert!(st["en un coup d'œil"]["état"].as_str().is_some());
    // Une action se cite par son `nom`, ou par son `id` (boutons `_aller`).
    let names: Vec<&str> = st["actions"].as_array().unwrap().iter().flat_map(|a| [a["nom"].as_str(), a["id"].as_str()]).flatten().collect();
    for p in simple {
        for a in p["actions"].as_array().unwrap() {
            // Selon le mode d'accès (dossier synchronisé, fichiers configurés).
            // Et selon l'étape d'une migration, ou la présence de messages.
            let conditional = ["mark_all_read", "set_auto_free", "release_old_versions", "start_node_move", "cancel_node_move", "dismiss_node_move", "wait_node_move", "fresh_node_move"];
            let n = a.as_str().unwrap();
            assert!(names.contains(&n) || conditional.contains(&n), "action {a} absente");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
