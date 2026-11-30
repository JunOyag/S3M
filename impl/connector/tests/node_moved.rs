//! « Changer de Nœud » met l'ancienne configuration de côté
//! (`deploiement.packaging`). Depuis le 2026-11-30, un Nœud qui change
//! d'adresse n'est plus retrouvé par mDNS (un Nœud configuré ne s'annonce
//! pas) mais par son entrée DHT (`network.bootstrap`).

use s3m_connector::setup::{config_path, set_aside_config};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn temp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn changing_node_sets_the_old_configuration_aside_and_keeps_the_identity() {
    let dir = temp("change");
    std::fs::write(dir.join("user.seed"), MNEMONIC).unwrap();
    std::fs::write(config_path(&dir), "{}").unwrap();
    std::fs::create_dir_all(dir.join("data")).unwrap();
    set_aside_config(&dir, 42).unwrap();
    assert!(!config_path(&dir).exists() && !dir.join("data").exists());
    assert!(dir.join("connector.42.json").exists() && dir.join("data.42").exists());
    assert!(dir.join("user.seed").exists(), "identité conservée");
}
