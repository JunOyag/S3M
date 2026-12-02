//! Stockage local (`deploiement.packaging#stockage-local`) : anciennes
//! configurations d'un changement de Nœud effacées après le nouveau
//! rattachement, sauf celles qui gardent des modifications pas encore
//! envoyées.

use s3m_connector::local_storage::*;

#[test]
fn old_configurations_are_deleted_unless_they_hold_unsent_changes() {
    let d = std::env::temp_dir().join(format!("p2p-local-storage-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    // Rien d'envoyé en attente : effacée avec sa configuration.
    std::fs::create_dir_all(d.join("data.100").join("workspace").join("cache")).unwrap();
    std::fs::write(d.join("data.100").join("workspace").join("cache").join("x"), vec![0u8; 1000]).unwrap();
    std::fs::write(d.join("data.100").join("workspace").join("journal.json"), r#"{"changes":{}}"#).unwrap();
    std::fs::write(d.join("connector.100.json"), "{}").unwrap();
    // Modification pas encore envoyée (journal) : gardée.
    std::fs::create_dir_all(d.join("data.200").join("workspace")).unwrap();
    std::fs::write(d.join("data.200").join("workspace").join("journal.json"), r#"{"changes":{"/a":"Deleted"}}"#).unwrap();
    std::fs::write(d.join("connector.200.json"), "{}").unwrap();
    // Blocs pas encore dispersés : gardée.
    std::fs::create_dir_all(d.join("data.300").join("unsent")).unwrap();
    std::fs::write(d.join("data.300").join("unsent").join("b"), "x").unwrap();
    // Configuration en cours et dossier sans horodatage : jamais touchés.
    std::fs::create_dir_all(d.join("data")).unwrap();
    std::fs::create_dir_all(d.join("data.ancien")).unwrap();

    let l = set_aside_list(&d);
    assert_eq!(l.iter().map(|s| s.stamp.as_str()).collect::<Vec<_>>(), vec!["100", "200", "300"]);
    assert_eq!(l.iter().map(|s| s.pending).collect::<Vec<_>>(), vec![false, true, true]);
    assert!(l[0].bytes >= 1000);

    let (n, bytes, kept) = purge_set_aside(&d);
    assert_eq!((n, kept), (1, 2));
    assert!(bytes >= 1000);
    assert!(!d.join("data.100").exists() && !d.join("connector.100.json").exists());
    assert!(d.join("data.200").exists() && d.join("connector.200.json").exists());
    assert!(d.join("data.300").exists() && d.join("data").exists() && d.join("data.ancien").exists());
    assert!(dir_size(&d) > 0);
}
