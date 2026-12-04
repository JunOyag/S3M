//! Plusieurs identités (`deploiement.packaging#plusieurs-identites`) :
//! rangement, ajout, retrait, état d'ensemble, dossier synchronisé distinct.

use s3m_connector::daemon::{folder_path, identity_number, Config, TrayState};
use s3m_connector::identities::*;

fn app(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("p2p-ident-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn identities_are_listed_added_and_set_aside() {
    let a = app("list");
    // Premier lancement : `identites\1`, même non configurée (assistant).
    assert_eq!(list(&a), vec![(1, a.join("identites").join("1"))]);
    // Identité d'origine encore à la racine (rangement pas encore fait) :
    // numéro 1, les suivantes à partir de 2.
    std::fs::write(a.join("connector.json"), "{}").unwrap();
    std::fs::write(a.join("user.seed"), "mots").unwrap();
    std::fs::create_dir_all(a.join("logs")).unwrap();
    let (n, d2) = next_dir(&a).unwrap();
    assert_eq!(n, 2);
    // Assistant pas terminé : pas listée, numéro réutilisé.
    assert_eq!(list(&a).len(), 1);
    assert_eq!(next_dir(&a).unwrap().0, 2);
    std::fs::write(d2.join("connector.json"), "{}").unwrap();
    let (n3, d3) = next_dir(&a).unwrap();
    assert_eq!(n3, 3);
    std::fs::write(d3.join("connector.json"), "{}").unwrap();
    assert_eq!(
        list(&a),
        vec![(1, a.clone()), (2, d2.clone()), (3, d3.clone())]
    );
    // Retrait d'une identité ajoutée : renommée, jamais effacée.
    let to = set_aside(&a, &d2, 77).unwrap();
    assert!(to.ends_with("2.retiree-77") && to.join("connector.json").exists());
    assert_eq!(list(&a), vec![(1, a.clone()), (3, d3.clone())]);
    assert_eq!(next_dir(&a).unwrap().0, 2);
    // Retrait de l'origine (il en reste une autre) : ses fichiers sont mis de
    // côté, ceux de l'application restent, elle n'est plus lancée.
    let to = set_aside(&a, &a, 78).unwrap();
    assert!(
        to.ends_with("1.retiree-78")
            && to.join("connector.json").exists()
            && to.join("user.seed").exists()
    );
    assert!(a.join("logs").exists() && !a.join("connector.json").exists());
    assert_eq!(list(&a), vec![(3, d3.clone())]);
    // Changement de Nœud : configuration mise de côté, phrase gardée —
    // l'identité reste lancée (assistant) et son dossier n'est pas repris.
    std::fs::write(d3.join("user.seed"), "mots").unwrap();
    std::fs::remove_file(d3.join("connector.json")).unwrap();
    assert_eq!(list(&a), vec![(3, d3.clone())]);
    let (n4, _) = next_dir(&a).unwrap();
    assert_ne!(n4, 3);
    let back = app("retour");
    std::fs::write(back.join("user.seed"), "mots").unwrap();
    let (_, other) = next_dir(&back).unwrap();
    std::fs::write(other.join("connector.json"), "{}").unwrap();
    assert_eq!(
        list(&back)[0],
        (1, back.clone()),
        "origine sans configuration mais avec sa phrase"
    );
    // Dernière identité : l'origine ne se retire pas seule.
    let solo = app("solo");
    std::fs::write(solo.join("connector.json"), "{}").unwrap();
    assert!(set_aside(&solo, &solo, 1).is_err());
}

/// Rangement de l'identité d'origine dans `identites\1` (2026-12-02) :
/// ses fichiers quittent la racine, ceux de l'application y restent.
#[test]
fn the_origin_identity_is_moved_into_identites_1() {
    // Premier lancement : `identites\1` créé pour l'assistant.
    let a = app("arrange-new");
    assert_eq!(arrange(&a).unwrap(), None);
    assert!(a.join("identites").join("1").is_dir());
    assert_eq!(list(&a), vec![(1, a.join("identites").join("1"))]);
    assert_eq!(next_dir(&a).unwrap().0, 1, "assistant pas terminé : même numéro");
    // Installation d'avant : identité à la racine, une autre en n° 2.
    let b = app("arrange-old");
    std::fs::write(b.join("connector.json"), "{}").unwrap();
    std::fs::write(b.join("user.seed"), "mots").unwrap();
    std::fs::create_dir_all(b.join("data").join("workspace")).unwrap();
    std::fs::write(b.join("data").join("workspace").join("journal.json"), "{}").unwrap();
    std::fs::create_dir_all(b.join("logs")).unwrap();
    std::fs::write(b.join("logs").join("s3m.log"), "x").unwrap();
    std::fs::write(b.join("s3m.lock"), "").unwrap();
    std::fs::write(b.join("setup.url"), "u").unwrap();
    let (_, d2) = next_dir(&b).unwrap();
    std::fs::write(d2.join("connector.json"), "{}").unwrap();
    let to = arrange(&b).unwrap().expect("déplacée");
    assert_eq!(to, b.join("identites").join("1"));
    assert!(to.join("connector.json").exists() && to.join("user.seed").exists());
    assert!(to.join("data").join("workspace").join("journal.json").exists());
    assert!(!b.join("connector.json").exists() && !b.join("data").exists());
    assert!(b.join("logs").join("s3m.log").exists() && b.join("s3m.lock").exists() && b.join("setup.url").exists());
    assert_eq!(list(&b), vec![(1, to.clone()), (2, d2.clone())]);
    assert_eq!(arrange(&b).unwrap(), None, "déjà rangée");
    assert_eq!(next_dir(&b).unwrap().0, 3);
    // Archivée puis réactivée : premier numéro libre à partir de 1.
    let ar = set_aside(&b, &to, 9).unwrap();
    assert!(ar.ends_with("1.retiree-9"));
    assert!(set_aside(&b, &d2, 10).is_ok());
    let solo = app("arrange-solo");
    std::fs::write(solo.join("connector.json"), "{}").unwrap();
    let one = arrange(&solo).unwrap().unwrap();
    assert!(set_aside(&solo, &one, 1).is_err(), "la seule identité ne se retire pas");
    let (n, _) = restore(&b, &ar).unwrap();
    assert_eq!(n, 1);
}

#[test]
fn archived_identities_are_restored_or_purged() {
    let a = app("archive");
    std::fs::write(a.join("connector.json"), "{}").unwrap();
    let (_, d2) = next_dir(&a).unwrap();
    std::fs::write(d2.join("connector.json"), "{}").unwrap();
    std::fs::create_dir_all(d2.join("data")).unwrap();
    std::fs::write(
        d2.join("data").join("names.json"),
        r#"{"pseudo":"Toto","node_label":""}"#,
    )
    .unwrap();
    let (_, d3) = next_dir(&a).unwrap();
    std::fs::write(d3.join("connector.json"), "{}").unwrap();
    // 2023-11-14 22:13:20 UTC, puis un peu plus tard.
    set_aside(&a, &d2, 1_700_000_000).unwrap();
    set_aside(&a, &d3, 1_700_000_100).unwrap();
    let ar = archived(&a);
    assert_eq!(ar.len(), 2);
    assert_eq!(ar[0].num, 3, "la plus récente d'abord");
    assert_eq!(ar[1].label(), "Toto — archivée le 14/11/2023");
    assert_eq!(ar[0].label(), "Identité 3 — archivée le 14/11/2023");
    // Restauration : premier numéro libre ; dossier vide d'assistant réutilisé.
    std::fs::create_dir_all(a.join("identites").join("2")).unwrap();
    let (n, to) = restore(&a, &ar[1].dir).unwrap();
    assert_eq!(n, 2);
    assert!(to.join("connector.json").exists());
    assert!(list(&a).iter().any(|(k, _)| *k == 2));
    // Suppression définitive ; rien hors des archives.
    purge(&a, &ar[0].dir).unwrap();
    assert!(archived(&a).is_empty());
    assert!(purge(&a, &to).is_err());
    assert!(restore(&a, &a).is_err());
}

#[test]
fn icon_follows_the_worst_identity() {
    use TrayState::*;
    assert_eq!(worst(&[Ok, Syncing]), Syncing);
    assert_eq!(
        worst(&[Starting, Syncing]),
        Syncing,
        "le travail en attente passe avant le démarrage"
    );
    assert_eq!(needing_attention(&[Ok, Syncing, Offline]), 2);
    assert_eq!(worst(&[Ok, Offline, Paused]), Offline);
    assert_eq!(worst(&[Error, Offline]), Error);
    assert_eq!(worst(&[]), Starting);
}

#[test]
fn each_identity_gets_its_own_synced_folder() {
    let a = app("folder");
    let cfg = |p: std::path::PathBuf| {
        let mut c: Config = serde_json::from_value(serde_json::json!({
            "seed_file": "user.seed", "data_dir": "data",
            "node": { "addr": "/ip4/127.0.0.1/tcp/1", "node_id": "00", "salt": "00" }
        }))
        .unwrap();
        c.source = Some(p);
        c
    };
    let first = cfg(a.join("connector.json"));
    let ranged = cfg(a.join("identites").join("1").join("connector.json"));
    let second = cfg(a.join("identites").join("2").join("connector.json"));
    assert_eq!(identity_number(first.source.as_ref().unwrap()), None);
    assert_eq!(identity_number(ranged.source.as_ref().unwrap()), Some(1));
    assert_eq!(identity_number(second.source.as_ref().unwrap()), Some(2));
    assert!(folder_path(&first).ends_with("S3m"));
    assert!(folder_path(&ranged).ends_with("S3m"), "n° 1 rangée : même dossier qu'avant");
    assert!(folder_path(&second).ends_with("S3m 2"));
}

/// Identité démontée (`deploiement.packaging#identites-montees`) : marqueur
/// gardé dans son dossier, montée par défaut, remontée sans rien perdre.
#[test]
fn an_identity_can_be_unmounted_and_mounted_again() {
    let d = std::env::temp_dir().join(format!("s3m-mount-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("connector.json"), b"{}").unwrap();
    assert!(is_mounted(&d), "montée par défaut");
    set_mounted(&d, false).unwrap();
    assert!(!is_mounted(&d));
    set_mounted(&d, true).unwrap();
    set_mounted(&d, true).unwrap();
    assert!(is_mounted(&d));
    assert!(d.join("connector.json").exists(), "rien d'autre touché");
    let _ = std::fs::remove_dir_all(&d);
}
