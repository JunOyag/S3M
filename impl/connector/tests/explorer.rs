//! Page « Explorateur » du dashboard Connecteur : actions sur l'espace.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use std::sync::Arc;

use s3m_connector::daemon::*;
use s3m_node::exchange::{BlockServer, NodeService, UserAccount};
use serde_json::{json, Value};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const NODE: [u8; 32] = [0x11; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn explorer_creates_uploads_reads_moves_and_deletes() {
    let dir = std::env::temp_dir().join(format!("p2p-explorer-{}", std::process::id()));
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
            quota_bytes: 1 << 30,
            used_bytes: 0,
            root: [0; 32],
        },
    );
    // Sans historique : les blocs remplacés sont libérés aussitôt.
    ns.history_retention_s = 0;
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| 1_700_000_000);
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(ns));
    let node = BlockServer::start(
        NODE,
        "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
        service.clone(),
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
    let act = |name: &str, v: Value| -> Result<Value, String> {
        s3m_connector::explorer::action(&sh, name, &v).expect("action de l'explorateur")
    };
    let names = |p: &str| -> Vec<String> {
        act("explorer_list", json!({ "chemin": p })).unwrap()["entrées"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["nom"].as_str().unwrap().to_string())
            .collect()
    };

    act("explorer_mkdir", json!({ "chemin": "/Photos" })).unwrap();
    act("explorer_mkdir", json!({ "chemin": "/Photos/2026" })).unwrap();
    // Envoi en deux morceaux, puis remplacement par un contenu plus court.
    let a = vec![1u8; s3m_connector::explorer::CHUNK];
    let b = vec![2u8; 1000];
    act(
        "explorer_write",
        json!({ "chemin": "/Photos/a.bin", "offset": 0, "données": hex::encode(&a), "fin": false }),
    )
    .unwrap();
    act("explorer_write", json!({ "chemin": "/Photos/a.bin", "offset": a.len(), "données": hex::encode(&b), "fin": true })).unwrap();
    let r1 = act(
        "explorer_read",
        json!({ "chemin": "/Photos/a.bin", "offset": 0 }),
    )
    .unwrap();
    assert_eq!(r1["fin"], false);
    let r2 = act(
        "explorer_read",
        json!({ "chemin": "/Photos/a.bin", "offset": a.len() }),
    )
    .unwrap();
    assert_eq!(r2["fin"], true);
    let mut got = hex::decode(r1["données"].as_str().unwrap()).unwrap();
    got.extend(hex::decode(r2["données"].as_str().unwrap()).unwrap());
    assert_eq!(got, [a.clone(), b.clone()].concat());
    act(
        "explorer_write",
        json!({ "chemin": "/Photos/a.bin", "offset": 0, "données": "0303", "fin": true }),
    )
    .unwrap();
    let r = act(
        "explorer_read",
        json!({ "chemin": "/Photos/a.bin", "offset": 0 }),
    )
    .unwrap();
    assert_eq!(r["données"], "0303", "remplacé, pas complété");

    // Copie en cours (`#explorateur`) : une synchronisation qui passe entre
    // deux morceaux n'envoie rien d'incomplet, l'ancien contenu reste lisible.
    let part = |p: &str, offset: usize, data: &[u8], last: bool| {
        act("explorer_write", json!({ "chemin": p, "offset": offset, "données": hex::encode(data), "fin": last }))
    };
    let content = |p: &str| act("explorer_read", json!({ "chemin": p, "offset": 0 })).unwrap()["données"].clone();
    let sync = || {
        let s = sh.clone();
        async move { tokio::task::spawn_blocking(move || s3m_connector::daemon::sync_drive(&s)).await.unwrap().unwrap().unwrap() }
    };
    let root = || sh.drive.as_ref().unwrap().lock().unwrap().root_hash();
    sync().await;
    let before = root();
    part("/Photos/a.bin", 0, &a, false).unwrap();
    part("/Photos/neuf.bin", 0, &a, false).unwrap();
    assert_eq!(sync().await, 0, "rien d'incomplet à envoyer");
    assert_eq!(root(), before);
    assert_eq!(content("/Photos/a.bin"), "0303");
    assert_eq!(names("/Photos"), vec!["2026", "a.bin"]);
    // Morceau manquant : refus, et la copie est abandonnée.
    assert!(part("/Photos/neuf.bin", a.len() + 1, &b, true).is_err());
    assert!(part("/Photos/neuf.bin", a.len(), &b, true).is_err());
    // Abandon : l'ancien contenu n'est ni tronqué ni supprimé.
    act("explorer_write_cancel", json!({ "chemin": "/Photos/a.bin" })).unwrap();
    assert!(part("/Photos/a.bin", a.len(), &b, true).is_err());
    assert_eq!(content("/Photos/a.bin"), "0303");
    let kept = || std::fs::read_dir(dir.join("data/workspace/uploads")).unwrap().count();
    assert_eq!(kept(), 0, "aucun reste sur le disque");
    // Copie menée à son terme : fichier en place d'un coup.
    part("/Photos/a.bin", 0, &a, false).unwrap();
    assert_eq!(kept(), 1);
    part("/Photos/a.bin", a.len(), &b, true).unwrap();
    assert_eq!(kept(), 0);
    assert_eq!(sh.drive.as_ref().unwrap().lock().unwrap().read("/Photos/a.bin", 0, 2 << 20).unwrap(), [a.clone(), b.clone()].concat());
    content("/Photos/a.bin");
    let last = || s3m_connector::explorer::recents(&sh)[0].action.clone();
    assert_eq!(last(), "téléchargé");
    // Affiché dans la page (`#affichage-fichier`) : pas un téléchargement.
    act("explorer_read", json!({ "chemin": "/Photos/a.bin", "offset": 0, "affichage": true })).unwrap();
    assert_eq!(last(), "affiché");

    // Liste : dossiers d'abord.
    assert_eq!(names("/Photos"), vec!["2026", "a.bin"]);
    // Déplacement, refus de déplacer un dossier dans lui-même.
    act(
        "explorer_move",
        json!({ "de": "/Photos/a.bin", "vers": "/Photos/2026/a.bin" }),
    )
    .unwrap();
    assert_eq!(names("/Photos/2026"), vec!["a.bin"]);
    assert!(act(
        "explorer_move",
        json!({ "de": "/Photos", "vers": "/Photos/2026/x" })
    )
    .is_err());
    // « .shared » : lecture seule, et nom réservé à la racine (création,
    // import, renommage refusés).
    assert!(act(
        "explorer_mkdir",
        json!({ "chemin": "/.shared/x" })
    )
    .is_err());
    for (name, v) in [
        ("explorer_mkdir", json!({ "chemin": "/.shared" })),
        ("explorer_write", json!({ "chemin": "/.shared", "offset": 0, "données": "00", "fin": true })),
        ("explorer_move", json!({ "de": "/Photos", "vers": "/.shared" })),
    ] {
        let e = act(name, v).unwrap_err();
        assert!(e.contains("réservé"), "{name} : {e}");
    }
    // Ailleurs qu'à la racine, le nom est libre.
    act("explorer_mkdir", json!({ "chemin": "/Photos/.shared" })).unwrap();
    act("explorer_delete", json!({ "chemin": "/Photos/.shared" })).unwrap();
    // Bucket S3 posé sur un dossier (`protocols.api-s3#buckets-relies`).
    let s3 = |name: &str, v: Value| s3m_connector::s3_api::action(&sh, name, &v);
    let link = |path: &str, bucket: &str, key: &str| s3("s3_link", json!({ "chemin": path, "nom du bucket": bucket, "clé": key, "droit": "lecture" }));
    let tagged = |parent: &str, n: &str| {
        let l = act("explorer_list", json!({ "chemin": parent })).unwrap();
        l["entrées"].as_array().unwrap().iter().find(|e| e["nom"] == n).unwrap()["buckets"].clone()
    };
    s3("s3_add_key", json!({ "nom de la clé": "essai", "buckets de /S3": "aucun" })).unwrap();
    act("explorer_mkdir", json!({ "chemin": "/Été" })).unwrap();
    act("explorer_mkdir", json!({ "chemin": "/Été/2026" })).unwrap();
    let info = s3("s3_link_info", json!({ "chemin": "/Été/2026" })).unwrap();
    assert_eq!(info["proposé"], "2026");
    let key = info["clés"][0][0].as_str().unwrap().to_string();
    for (p, b) in [("/", "tout"), ("/.shared", "partage"), ("/S3", "racine"), ("/S3/x", "interne"), ("/absent", "absent"), ("/Photos/2026/a.bin", "fichier"), ("/Été", "Nom Refusé")] {
        assert!(link(p, b, "").is_err(), "{p} → {b}");
    }
    assert!(link("/Été/2026", "ete", "INCONNUE").is_err());
    assert_eq!(tagged("/Été", "2026"), json!([]), "un refus n'enregistre rien");
    // Dossier nommé comme un libellé de S3m : jamais traduit.
    act("explorer_mkdir", json!({ "chemin": "/Contacts" })).unwrap();
    let mut info = s3("s3_link_info", json!({ "chemin": "/Contacts" })).unwrap();
    s3m_protocol::i18n::keyify(&mut info);
    assert_eq!(info["proposé"], "contacts");
    link("/Contacts", "contacts", &key).unwrap();
    let mut v = json!({});
    s3m_connector::s3_api::status(&sh, &mut v);
    s3m_protocol::i18n::keyify(&mut v);
    assert_eq!(v["buckets s3"]["_contenu"][0]["bucket"], "contacts");
    let grid = &v["clés d'accès s3"]["_contenu"][0]["_actions"][0]["panneau"]["formulaires"][0]["grille"];
    assert_eq!((&grid["valeurs"]["buckets de /S3"], &grid["valeurs"]["bucket « contacts »"]), (&json!("aucun"), &json!("lecture")), "{grid}");
    assert_eq!((&grid["champs"][1], &grid["options"][0][0]), (&json!("bucket « contacts »"), &json!("aucun")));
    s3("s3_unlink", json!({ "bucket": "contacts" })).unwrap();
    link("/Été/2026", "ete", &key).unwrap();
    assert!(link("/Photos", "ete", "").is_err(), "nom déjà pris");
    assert_eq!(tagged("/Été", "2026"), json!(["ete"]));
    let rights = || {
        let s = sh.s3.settings.read().unwrap();
        (s.right(&s.cles[0], "ete"), s.right(&s.cles[0], "autre"))
    };
    use s3m_connector::s3_api::Right;
    assert_eq!(rights(), (Right::Lecture, Right::Aucun));
    s3("s3_edit_key", json!({ "clé": key, "buckets de /S3": "lecture", "bucket « ete »": "ecriture" })).unwrap();
    assert_eq!(rights(), (Right::Ecriture, Right::Lecture));
    // Le droit des nouveaux buckets ne touche pas ceux qui existent ; celui
    // d'un bucket suit son renommage, et disparaît avec lui.
    let of = |b: &str| {
        let s = sh.s3.settings.read().unwrap();
        s.right(&s.cles[0], b)
    };
    for p in ["/S3", "/S3/ancien", "/S3/ferme"] {
        act("explorer_mkdir", json!({ "chemin": p })).unwrap();
    }
    s3("s3_edit_key", json!({ "clé": key, "buckets de /S3": "ecriture", "bucket « ferme »": "aucun" })).unwrap();
    assert_eq!((of("ancien"), of("ferme"), of("nouveau")), (Right::Lecture, Right::Aucun, Right::Ecriture));
    act("explorer_move", json!({ "de": "/S3/ferme", "vers": "/S3/clos" })).unwrap();
    assert_eq!((of("clos"), of("ferme")), (Right::Aucun, Right::Ecriture));
    act("explorer_delete", json!({ "chemin": "/S3/clos" })).unwrap();
    assert_eq!(of("clos"), Right::Ecriture);
    act("explorer_delete", json!({ "chemin": "/S3" })).unwrap();
    assert_eq!((of("ancien"), of("ete")), (Right::Ecriture, Right::Ecriture));
    // Portée : API active d'abord, adresse publique exigée pour Internet.
    assert!(s3("s3_scope", json!({ "portée": "reseau" })).is_err());
    sh.s3.settings.write().unwrap().active = true;
    for v in [json!({ "portée": "monde" }), json!({ "portée": "internet" }), json!({ "portée": "internet", "adresse publique": "192.168.1.1" })] {
        assert!(s3("s3_scope", v.clone()).is_err(), "{v}");
    }
    assert_eq!(sh.s3.settings.read().unwrap().portee, s3m_connector::s3_api::Scope::Ordinateur, "un refus n'ouvre rien");
    // Valeurs relues par la page telles quelles, pas comme des libellés.
    sh.s3.settings.write().unwrap().portee = s3m_connector::s3_api::Scope::Internet;
    let mut v = json!({});
    s3m_connector::s3_api::status(&sh, &mut v);
    s3m_protocol::i18n::keyify(&mut v);
    let forms = v["api s3"]["_formulaires"].as_array().unwrap();
    assert_eq!(forms.iter().find(|f| f["nom"] == "s3_scope").unwrap()["portée"]["valeurs"]["portée"], "internet");
    s3("s3_disable", json!({})).unwrap();
    // Dossier parent renommé dans S3m : le bucket suit. Supprimé : retiré.
    act("explorer_move", json!({ "de": "/Été", "vers": "/Hiver" })).unwrap();
    assert_eq!(tagged("/Hiver", "2026"), json!(["ete"]));
    act("explorer_delete", json!({ "chemin": "/Hiver" })).unwrap();
    assert!(sh.s3.settings.read().unwrap().liens.is_empty());
    // Même nom repris : les anciens droits ne reviennent pas.
    link("/Photos", "ete", "").unwrap();
    assert_eq!(rights().0, Right::Aucun);
    s3("s3_unlink", json!({ "bucket": "ete" })).unwrap();
    assert!(names("/").contains(&"Photos".to_string()), "retirer un bucket ne touche pas au dossier");

    // Durée de validité et révocation (`protocols.api-s3#cles`).
    const DAY: u64 = 86_400;
    let keys = || {
        let mut v = json!({});
        s3m_connector::s3_api::status(&sh, &mut v);
        v["clés d'accès s3"]["_contenu"].as_array().unwrap().clone()
    };
    let row = |n: &str| keys().into_iter().find(|k| k["nom"] == n).unwrap();
    let back = |n: &str, s: u64| sh.s3.settings.write().unwrap().cles.iter_mut().find(|k| k.nom == n).unwrap().validite.as_mut().unwrap().depuis = 1_700_000_000 - s;
    for bad in ["", "0", "-1", "1.5", "3651", "x"] {
        let e = s3("s3_add_key", json!({ "nom de la clé": "courte", "durée de validité": "autre", "nombre de jours": bad })).unwrap_err();
        assert!(e.contains("3650"), "{bad} : {e}");
    }
    assert!(s3("s3_add_key", json!({ "nom de la clé": "courte", "durée de validité": "toujours" })).is_err());
    assert_eq!(keys().len(), 1, "un refus ne crée rien");
    assert_eq!((&row("essai")["état"], &row("essai")["fin de validité"]), (&json!("🟢 Active"), &json!("illimitée")));
    s3("s3_add_key", json!({ "nom de la clé": "courte", "durée de validité": "30" })).unwrap();
    let id = row("courte")["identifiant de clé"].as_str().unwrap().to_string();
    for (elapsed, state) in [(0, "🟢 Active"), (23 * DAY - 1, "🟢 Active"), (23 * DAY, "🟠 Expire dans 7 jours"), (29 * DAY, "🟠 Expire dans 1 jour"), (30 * DAY - 1, "🟠 Expire dans 1 jour"), (30 * DAY, "🔴 Expirée")] {
        back("courte", elapsed);
        assert_eq!((&row("courte")["état"], &row("courte")["fin de validité"]), (&json!(state), &json!(1_700_000_000 - elapsed + 30 * DAY)), "{elapsed}");
    }
    // Nouvelle durée, comptée du jour : la clé expirée resert, même secret.
    let secret = || sh.s3.settings.read().unwrap().cles.iter().find(|k| k.id == id).map(|k| k.secret.clone());
    let before = secret().unwrap();
    s3("s3_edit_key", json!({ "clé": id, "durée de validité": "autre", "nombre de jours": "3650" })).unwrap();
    assert_eq!((&row("courte")["état"], &row("courte")["fin de validité"]), (&json!("🟢 Active"), &json!(1_700_000_000 + 3650 * DAY)));
    s3("s3_edit_key", json!({ "clé": id, "durée de validité": "illimitee" })).unwrap();
    assert_eq!((row("courte")["fin de validité"].clone(), secret().unwrap()), (json!("illimitée"), before.clone()));
    // Champs de la fenêtre relus tels quels, jamais pris pour des libellés.
    let mut v = json!({ "k": keys() });
    s3m_protocol::i18n::keyify(&mut v);
    assert_eq!(v["k"][0]["_actions"].as_array().unwrap().len(), 2, "modifier, révoquer");
    let form = &v["k"][0]["_actions"][0]["panneau"]["formulaires"][0];
    assert_eq!((&form["nom"], &form["valeurs"]["durée de validité"], &form["visible_si"]["nombre de jours"][1]), (&json!("s3_edit_key"), &json!("illimitee"), &json!("autre")), "{form}");
    // Nom, durée et droits d'un coup ; une échéance gardée ne repart pas.
    s3("s3_edit_key", json!({ "clé": id, "durée de validité": "30" })).unwrap();
    back("courte", 10 * DAY);
    let form = row("courte")["_actions"][0]["panneau"]["formulaires"][0].clone();
    assert_eq!((&form["valeurs"]["nom de la clé"], &form["valeurs"]["durée de validité"]), (&json!("courte"), &json!("garder")));
    let end = row("courte")["fin de validité"].clone();
    s3("s3_edit_key", json!({ "clé": id, "nom de la clé": "longue", "durée de validité": "garder", "buckets de /S3": "lecture" })).unwrap();
    assert_eq!((&row("longue")["fin de validité"], &row("longue")["droits"]), (&end, &json!(["nouveaux buckets : lecture seule"])));
    for bad in [json!({ "nom de la clé": " " }), json!({ "nom de la clé": "x", "durée de validité": "0" }), json!({ "nom de la clé": "x", "buckets de /S3": "tout" })] {
        let mut v = bad.clone();
        v["clé"] = json!(id);
        assert!(s3("s3_edit_key", v).is_err(), "{bad}");
        assert_eq!(row("longue")["fin de validité"], end, "un refus ne change rien");
    }
    s3("s3_edit_key", json!({ "clé": id, "nom de la clé": "courte" })).unwrap();
    // Révoquée : plus de secret nulle part, mais encore dans la liste.
    s3("s3_remove_key", json!({ "clé": id })).unwrap();
    assert_eq!(secret(), None);
    let file = std::fs::read_to_string(dir.join("data/api-s3.json")).unwrap();
    assert!(file.contains(&id) && !file.contains(&before), "{file}");
    let r = keys().pop().unwrap();
    assert_eq!((&r["nom"], &r["état"], &r["fin de validité"], &r["_gris"]), (&json!("courte"), &json!("⚫ Révoquée"), &json!(1_700_000_000), &json!(true)));
    assert_eq!(r["_actions"].as_array().unwrap().iter().map(|a| a["nom"].as_str().unwrap()).collect::<Vec<_>>(), ["s3_forget_key"]);
    for a in ["s3_edit_key", "s3_remove_key"] {
        assert!(s3(a, json!({ "clé": id, "durée de validité": "30" })).is_err(), "{a} : une révocation est définitive");
    }
    // Retirée de la liste à la demande, ou seule au bout de 30 jours.
    sh.s3.settings.write().unwrap().revoquees[0].revoquee = 1_700_000_000 - 30 * DAY + 1;
    assert_eq!(keys().len(), 2);
    sh.s3.settings.write().unwrap().revoquees[0].revoquee = 1_700_000_000 - 30 * DAY;
    assert_eq!(keys().len(), 1);
    sh.s3.settings.write().unwrap().revoquees[0].revoquee = 1_700_000_000;
    // Élément visé absent de la demande : refus, jamais un faux succès.
    for a in ["s3_forget_key", "s3_remove_key", "s3_edit_key", "s3_unlink"] {
        assert!(s3(a, json!({})).is_err(), "{a}");
    }
    assert_eq!(keys().len(), 2);
    // Chaque bouton dit son effet au survol ; clé active, clé révoquée.
    let tips = |rows: Vec<Value>| rows.iter().flat_map(|r| r["_actions"].as_array().unwrap().clone())
        .map(|a| (a["nom"].as_str().unwrap().to_string(), a["infobulle"].as_str().unwrap_or_default().to_string())).collect::<Vec<_>>();
    assert!(tips(keys()).iter().all(|(_, t)| !t.is_empty()), "{:?}", tips(keys()));
    s3("s3_forget_key", json!({ "clé": id })).unwrap();
    assert_eq!(keys().len(), 1);
    // Chaque liste porte son bouton de création, API active.
    sh.s3.settings.write().unwrap().active = true;
    let mut v = json!({});
    s3m_connector::s3_api::status(&sh, &mut v);
    let forms = |s: &str| v[s]["_formulaires"].as_array().unwrap().iter().map(|f| f["nom"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!((forms("buckets s3"), forms("clés d'accès s3")), (vec!["s3_add_bucket".to_string()], vec!["s3_add_key".to_string()]));
    assert!(!forms("api s3").iter().any(|f| f.starts_with("s3_add")));
    sh.s3.settings.write().unwrap().active = false;

    // Bucket renommé, droits réglés ou supprimé depuis sa ligne.
    for p in ["/S3", "/S3/ancien", "/S3/Mes_Photos", "/S3/garde"] {
        act("explorer_mkdir", json!({ "chemin": p })).unwrap();
    }
    act("explorer_write", json!({ "chemin": "/S3/ancien/a.txt", "offset": 0, "données": "00", "fin": true })).unwrap();
    act("explorer_mkdir", json!({ "chemin": "/Relié" })).unwrap();
    s3("s3_add_key", json!({ "nom de la clé": "deux" })).unwrap();
    let two = row("deux")["identifiant de clé"].as_str().unwrap().to_string();
    let field = format!("clé « deux » (…{})", &two[two.len() - 4..]);
    let of = |b: &str| {
        let s = sh.s3.settings.read().unwrap();
        s.right(s.cles.iter().find(|k| k.id == two).unwrap(), b)
    };
    link("/Relié", "relie", &two).unwrap();
    let edit = |v: Value| s3("s3_edit_bucket", v);
    edit(json!({ "bucket": "ancien", "nom du bucket": "ancien", field.clone(): "lecture" })).unwrap();
    assert_eq!((of("ancien"), names("/S3").contains(&"ancien".to_string())), (Right::Lecture, true));
    // Refus : rien ne change, ni le nom ni les droits.
    for bad in [
        json!({ "bucket": "ancien", "nom du bucket": "Nom Refusé", field.clone(): "aucun" }),
        json!({ "bucket": "ancien", "nom du bucket": "", field.clone(): "aucun" }),
        json!({ "bucket": "ancien", "nom du bucket": "garde", field.clone(): "aucun" }),
        json!({ "bucket": "ancien", "nom du bucket": "relie", field.clone(): "aucun" }),
        json!({ "bucket": "ancien", "nom du bucket": "neuf", field.clone(): "tout" }),
        json!({ "bucket": "relie", "nom du bucket": "garde", field.clone(): "aucun" }),
        json!({ "bucket": "absent", "nom du bucket": "neuf" }),
        json!({ "nom du bucket": "neuf" }),
    ] {
        assert!(edit(bad.clone()).is_err(), "{bad}");
    }
    assert_eq!((of("ancien"), of("relie")), (Right::Lecture, Right::Lecture));
    assert_eq!(names("/S3").len(), 3, "{:?}", names("/S3"));
    // Boutons de chaque ligne, API en marche ; un dossier caché par un bucket
    // relié du même nom se renomme sans toucher à celui-ci.
    act("explorer_mkdir", json!({ "chemin": "/S3/relie" })).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    s3("s3_enable", json!({ "port": port })).unwrap();
    let buckets = || {
        let mut v = json!({});
        s3m_connector::s3_api::status(&sh, &mut v);
        v["buckets s3"]["_contenu"].as_array().unwrap().clone()
    };
    for _ in 0..100 {
        if buckets().len() == 5 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let line = |path: &str| buckets().into_iter().find(|b| b["dossier"] == path).unwrap_or_else(|| panic!("{path} : {:?}", buckets()));
    let buttons = |path: &str| {
        let l = line(path);
        let names = l["_actions"].as_array().unwrap().iter().map(|a| a["nom"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        (names.join(" "), l["_actions"][0]["panneau"]["formulaires"][0].get("grille").is_some())
    };
    assert_eq!(buttons("/S3/ancien"), ("s3_edit_bucket s3_delete_bucket".into(), true));
    assert_eq!(buttons("/Relié"), ("s3_edit_bucket s3_unlink".into(), true));
    assert_eq!(buttons("/S3/Mes_Photos"), ("s3_edit_bucket".into(), false));
    assert_eq!(buttons("/S3/relie"), ("s3_edit_bucket".into(), false));
    let all = tips(buckets());
    assert!(all.iter().all(|(_, t)| !t.is_empty()), "{all:?}");
    let tip = |n: &str| all.iter().find(|(a, _)| a == n).unwrap().1.clone();
    assert!(tip("s3_delete_bucket").contains("tous ses fichiers") && tip("s3_unlink").contains("restent en place"), "{all:?}");
    let mut sent = line("/S3/relie")["_actions"][0]["panneau"]["formulaires"][0]["fixes"].clone();
    sent["nom du bucket"] = json!("cache");
    edit(sent).unwrap();
    assert_eq!((line("/S3/cache")["état"].clone(), line("/Relié")["bucket"].clone(), of("relie")), (json!("utilisable"), json!("relie"), Right::Lecture));
    s3("s3_delete_bucket", json!({ "bucket": "cache" })).unwrap();
    assert_eq!((buckets().len(), names("/S3").len()), (4, 3), "la liste suit aussitôt");
    s3("s3_disable", json!({})).unwrap();
    // Dans /S3, le dossier suit, avec ses fichiers et ses droits.
    edit(json!({ "bucket": "ancien", "nom du bucket": "neuf" })).unwrap();
    assert_eq!((names("/S3/neuf"), of("neuf"), of("ancien")), (vec!["a.txt".to_string()], Right::Lecture, Right::Ecriture));
    // Nom refusé par S3 : pas un bucket, rien à supprimer ; corrigé ici aussi.
    assert!(s3("s3_delete_bucket", json!({ "bucket": "Mes_Photos" })).is_err());
    edit(json!({ "bucket": "Mes_Photos", "nom du bucket": "mes-photos" })).unwrap();
    assert!(names("/S3").contains(&"mes-photos".to_string()) && !names("/S3").contains(&"Mes_Photos".to_string()));
    // Relié : seul le nom du bucket change.
    edit(json!({ "bucket": "relie", "nom du bucket": "etiquette", field.clone(): "ecriture" })).unwrap();
    assert_eq!((tagged("/", "Relié"), of("etiquette"), of("relie")), (json!(["etiquette"]), Right::Ecriture, Right::Ecriture));
    // Supprimer : jamais un bucket relié, ni autre chose qu'un bucket.
    for bad in ["", "etiquette", "..", "neuf/a.txt", "absent", "/"] {
        assert!(s3("s3_delete_bucket", json!({ "bucket": bad })).is_err(), "{bad}");
    }
    assert!(s3("s3_delete_bucket", json!({})).is_err());
    assert_eq!((names("/S3").len(), names("/Relié").len()), (3, 0));
    s3("s3_delete_bucket", json!({ "bucket": "neuf" })).unwrap();
    assert!(!names("/S3").contains(&"neuf".to_string()));
    assert_eq!(of("neuf"), Right::Ecriture, "ses droits partent avec lui");
    s3("s3_unlink", json!({ "bucket": "etiquette" })).unwrap();
    act("explorer_delete", json!({ "chemin": "/Relié" })).unwrap();
    act("explorer_delete", json!({ "chemin": "/S3" })).unwrap();
    s3("s3_remove_key", json!({ "clé": two })).unwrap();
    s3("s3_forget_key", json!({ "clé": two })).unwrap();

    // Suppression d'un dossier non vide, contenu compris.
    // Synchronisation : blocs envoyés et comptés chez le Nœud.
    let sync = |sh: &Arc<Shared>| {
        let sh = sh.clone();
        async move {
            tokio::task::spawn_blocking(move || sync_drive(&sh))
                .await
                .unwrap()
                .unwrap()
                .unwrap()
        }
    };
    sync(&sh).await;
    // Nœud injoignable : un fichier absent de cet appareil est signalé et
    // son téléchargement refusé aussitôt.
    act("explorer_write", json!({ "chemin": "/loin.txt", "offset": 0, "données": "0909", "fin": true })).unwrap();
    sync(&sh).await;
    // L'écriture a aussi demandé une synchronisation de fond, qui sonde le
    // Nœud (joignable ici) : terminée avant de simuler la panne.
    while sh.sync_running.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    // Pas encore dispersé : lisible sans le Nœud depuis sa copie chiffrée.
    sh.health.lock().unwrap().reachable = Some(false);
    let l = act("explorer_list", json!({ "chemin": "/" })).unwrap();
    assert_eq!(l["entrées"].as_array().unwrap().iter().find(|e| e["nom"] == "loin.txt").unwrap()["indisponible"], false);
    // Dispersé : cette copie est retirée.
    let unsent = sh.unsent.clone().unwrap();
    for h in unsent.list(1000) {
        unsent.remove(&h);
    }
    // Début de panne, partenaires pas encore sondés : rien n'est refusé d'office.
    assert!(!s3m_connector::explorer::remote_unreadable(&sh));
    // Sondés, aucun ne répond.
    sh.health.lock().unwrap().partners_checked = true;
    let l = act("explorer_list", json!({ "chemin": "/" })).unwrap();
    let e = l["entrées"].as_array().unwrap().iter().find(|e| e["nom"] == "loin.txt").unwrap().clone();
    assert_eq!(e["indisponible"], true, "{l}");
    let t = std::time::Instant::now();
    let err = act("explorer_read", json!({ "chemin": "/loin.txt", "offset": 0 })).unwrap_err();
    assert!(err.contains("injoignables") && t.elapsed() < std::time::Duration::from_secs(1), "{err}");
    // Partenaires en ligne : lecture de secours tentée (pas de refus d'office).
    sh.health.lock().unwrap().partners_online = Some((3, 4));
    let l = act("explorer_list", json!({ "chemin": "/" })).unwrap();
    assert_eq!(l["entrées"].as_array().unwrap().iter().find(|e| e["nom"] == "loin.txt").unwrap()["indisponible"], false);
    sh.health.lock().unwrap().partners_online = None;
    sh.health.lock().unwrap().reachable = Some(true);
    assert_eq!(act("explorer_read", json!({ "chemin": "/loin.txt", "offset": 0 })).unwrap()["données"], "0909");
    // Lu une fois : désormais sur cet appareil.
    sh.health.lock().unwrap().reachable = Some(false);
    let l = act("explorer_list", json!({ "chemin": "/" })).unwrap();
    assert_eq!(l["entrées"].as_array().unwrap().iter().find(|e| e["nom"] == "loin.txt").unwrap()["indisponible"], false);
    // Mode lecteur : « Libérer l'espace » retire la copie locale.
    let r = s3m_connector::daemon::drive_free(&sh, &json!({ "élément": "/loin.txt" })).unwrap()["message"].as_str().unwrap().to_string();
    assert!(r.contains("1 fichier(s) libéré(s)"), "{r}");
    let l = act("explorer_list", json!({ "chemin": "/" })).unwrap();
    assert_eq!(l["entrées"].as_array().unwrap().iter().find(|e| e["nom"] == "loin.txt").unwrap()["indisponible"], true);
    sh.health.lock().unwrap().reachable = Some(true);
    act("explorer_delete", json!({ "chemin": "/loin.txt" })).unwrap();
    let used = |s: &Arc<s3m_node::service_lock::ServiceLock<NodeService>>| s.lock().unwrap().users[&pub_user].used_bytes;
    let before = used(&service);
    assert!(before > 0);
    act("explorer_delete", json!({ "chemin": "/Photos" })).unwrap();
    assert!(!names("/").contains(&"Photos".to_string()));
    // Suppression synchronisée : anciens blocs libérés, quota rendu.
    sync(&sh).await;
    let after = used(&service);
    assert!(after < before, "quota rendu : {after} < {before}");

    // Nœud vraiment perdu, partenaires pas encore sondés : la lecture de
    // secours est tentée ; sans partenaire, elle échoue avec l'explication,
    // puis les lectures suivantes sont refusées aussitôt.
    act("explorer_write", json!({ "chemin": "/perdu.txt", "offset": 0, "données": "0a0b", "fin": true })).unwrap();
    sync(&sh).await;
    while sh.sync_running.load(std::sync::atomic::Ordering::SeqCst) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    for h in unsent.list(1000) {
        unsent.remove(&h);
    }
    s3m_connector::daemon::drive_free(&sh, &json!({ "élément": "/perdu.txt" })).unwrap();
    drop(node);
    {
        let mut h = sh.health.lock().unwrap();
        (h.reachable, h.partners_checked, h.partners_online) = (Some(false), false, None);
    }
    assert!(!sh.rescue.is_down());
    let err = act("explorer_read", json!({ "chemin": "/perdu.txt", "offset": 0 })).unwrap_err();
    assert!(err.contains("injoignables"), "{err}");
    assert!(sh.rescue.is_down(), "lecture de secours tentée");
    let t = std::time::Instant::now();
    act("explorer_read", json!({ "chemin": "/perdu.txt", "offset": 0 })).unwrap_err();
    assert!(t.elapsed() < std::time::Duration::from_secs(1));
    s3m_connector::daemon::stop(sh.clone()).await;
}
