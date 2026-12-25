//! Accès aux fichiers : même formulaire dans l'assistant et dans le tableau
//! de bord (`protocols.acces-applicatif#mode-dossier`).

use s3m_connector::setup::{access_form, parse_access, AccessChoice};
use serde_json::json;

#[test]
fn access_choice_is_validated_and_the_form_fits_the_platform() {
    let dir = std::env::temp_dir();
    let folder = dir.join("S3m-essai").display().to_string();
    let c = parse_access(&json!({ "accès": "dossier", "dossier": folder })).unwrap();
    assert_eq!(c.access.as_deref(), Some("dossier"));
    assert!(c.mount.is_none());
    assert!(parse_access(&json!({ "accès": "dossier", "dossier": "relatif" })).is_err());
    assert!(parse_access(&json!({ "accès": "autre" })).is_err());
    let f = access_form(&AccessChoice::default(), &dir);
    assert_eq!(f["libellé"], "Appliquer");
    let fields = f["champs"].to_string();
    if cfg!(windows) {
        assert!(fields.contains("lettre") && !fields.contains("point de montage"));
    } else {
        assert!(fields.contains("point de montage") && !fields.contains("lettre"));
    }
    assert_eq!(f["visible_si"]["dossier"], json!(["accès", "dossier"]));
}

/// Le dossier proposé par défaut existe toujours, sinon le champ est vide.
/// Mode dossier : Windows seulement.
#[cfg(windows)]
#[test]
fn a_folder_of_another_identity_is_refused() {
    use s3m_connector::daemon::check_folder_free;
    use s3m_connector::setup::{prepare, write_config};
    let app = std::env::temp_dir().join(format!("s3m-folder-taken-{}", std::process::id()));
    let (one, two) = (app.join("identites").join("1"), app.join("identites").join("2"));
    let used = app.join("Cloud").join("ID1");
    let node = "/ip4/127.0.0.1/tcp/9/p2p/12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";
    let configure = |dir: &std::path::Path, access: &str, folder: &std::path::Path| {
        let p = prepare(dir).unwrap();
        let c = AccessChoice { access: Some(access.into()), folder: Some(folder.into()), mount: None };
        write_config(dir, &p, node, &c).unwrap()
    };
    configure(&one, "dossier", &used);
    // Assistant de l'identité 2 : pas encore de configuration.
    let mine = two.join("connector.json");
    let shouted = std::path::PathBuf::from(used.display().to_string().to_uppercase() + "/");
    for f in [&used, &shouted] {
        let e = check_folder_free(&mine, f).unwrap_err();
        assert!(e.contains("déjà utilisé") && e.contains("ID1"), "{e}");
    }
    for f in [used.join("sous"), app.join("Cloud")] {
        assert!(check_folder_free(&mine, &f).unwrap_err().contains("imbriqué"));
    }
    assert!(check_folder_free(&mine, &app.join("Cloud").join("ID10")).is_ok(), "nom voisin");
    // Son propre dossier n'est pas « pris ».
    assert!(check_folder_free(&one.join("connector.json"), &used).is_ok());
    // Identité passée en web, ou archivée : dossier libre.
    configure(&one, "web", &used);
    assert!(check_folder_free(&mine, &used).is_ok());
    configure(&one, "dossier", &used);
    std::fs::rename(&one, app.join("identites").join("1.retiree-5")).unwrap();
    assert!(check_folder_free(&mine, &used).is_ok());
    let _ = std::fs::remove_dir_all(app);
}

#[test]
fn default_folder_is_never_a_missing_path() {
    let dir = std::env::temp_dir().join(format!("p2p-access-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let missing = AccessChoice {
        access: Some("dossier".into()),
        folder: Some(dir.join("absent")),
        mount: None,
    };
    assert_eq!(access_form(&missing, &dir)["valeurs"]["dossier"], "");
    let present = AccessChoice {
        folder: Some(dir.clone()),
        ..missing
    };
    assert_eq!(
        access_form(&present, &dir)["valeurs"]["dossier"],
        dir.display().to_string()
    );
}

#[test]
fn start_form_takes_everything_typed_in_one_click() {
    let dir = std::env::temp_dir();
    let f = s3m_connector::setup::start_form(&AccessChoice::default(), &dir);
    assert_eq!(f["nom"], "start");
    assert_eq!(f["libellé"], "Démarrer sous cette identité");
    let champs: Vec<&str> = f["champs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(champs[0], "adresse du nœud");
    assert!(champs.contains(&"accès") && champs.contains(&"dossier"));
    // Le mode dossier n'existe que sous Windows.
    let offered = f["options"]["accès"].to_string();
    assert_eq!(offered.contains("dossier"), cfg!(windows), "{offered}");
    let default = f["valeurs"]["accès"].as_str().unwrap();
    if cfg!(windows) {
        assert_eq!(default, "dossier");
    } else {
        assert!(default != "dossier" && offered.contains(default), "{default}");
    }
}

/// Accès web (`protocols.acces-applicatif#mode-web`) : ni lecteur ni
/// dossier, proposé partout, sans pilote.
#[test]
fn web_access_needs_neither_drive_nor_folder() {
    let dir = std::env::temp_dir();
    let c = parse_access(&json!({ "accès": "web" })).unwrap();
    assert_eq!(c.access.as_deref(), Some("web"));
    assert!(c.folder.is_none() && c.mount.is_none());
    let f = access_form(&AccessChoice::default(), &dir);
    assert!(f["options"]["accès"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o[0] == "web"));
    assert_eq!(
        s3m_connector::setup::access_summary(&c, &dir)["accès choisi"],
        "web (tableau de bord seul)"
    );
    assert_eq!(s3m_connector::daemon::access_label("web"), "web (tableau de bord seul)");
}
