//! Configuration publiée du Nœud (`deploiement.configuration-noeud`,
//! `network.NodeConfigBackup`) : complément, limite, clé et libellés.

use s3m_core::vdf::VdfProof;
use s3m_protocol::entries::{node_entry_envelope, NodeEntryParams};
use s3m_protocol::mfa::SecurityKey;
use s3m_protocol::node_config::*;

fn config(settings: &str) -> NodeConfig {
    NodeConfig {
        settings_json: settings.into(),
        updated_at: 1_797_000_000,
        totp_disabled: true,
        security_keys: vec![SecurityKey {
            credential_id: vec![7; 64],
            public_key: vec![9; 77],
            sign_count: 3,
            name: "clé du bureau".into(),
            added_at: 1_796_000_000,
        }],
    }
}

fn entry(seed: &[u8; 32], ciphertext: Option<&[u8]>) -> Vec<u8> {
    node_entry_envelope(
        seed,
        &NodeEntryParams {
            ip: "203.0.113.2",
            port: 4001,
            timestamp: 1,
            proof: &VdfProof { y: vec![1; 100], pi: vec![2; 100] },
            pub_node_recovery: &[0; 32],
            snapshot_pointer: None,
            addrs: &[],
            pub_node_announce: None,
            name: None,
            config_ciphertext: ciphertext,
            migration_pointer: None,
        },
        &[1; 12],
    )
    .unwrap()
}

#[test]
fn the_size_reveals_only_a_multiple_of_4096() {
    let (short, long) = (encode(&config("{}")).unwrap(), encode(&config(&"x".repeat(3_000))).unwrap());
    assert_eq!(short.len(), PADDING);
    assert_eq!(short.len(), long.len());
    assert_eq!(encode(&config(&"x".repeat(5_000))).unwrap().len(), 2 * PADDING);
    assert_eq!(decode(&long).unwrap(), config(&"x".repeat(3_000)));
}

#[test]
fn a_configuration_over_the_limit_is_refused() {
    assert!(encode(&config(&"x".repeat(15_500))).is_some_and(|c| c.len() == MAX_CLEAR));
    assert!(encode(&config(&"x".repeat(16_400))).is_none());
    assert!(seal(&[5; 32], &config(&"x".repeat(16_400)), &[1; 12]).unwrap().is_none());
}

#[test]
fn only_the_node_reads_its_published_configuration() {
    let (seed, c) = ([5u8; 32], config(r#"{"alerts":{"smtp_password":"s3cret"}}"#));
    let blob = seal(&seed, &c, &[1; 12]).unwrap().unwrap();
    assert!(!blob.windows(6).any(|w| w == b"s3cret"));
    let env = entry(&seed, Some(&blob));
    assert_eq!(open_node_entry_config(&seed, &env).unwrap(), Some(c));
    assert!(open_node_entry_config(&[6; 32], &env).is_err(), "autre phrase");
    assert_eq!(open_node_entry_config(&seed, &entry(&seed, None)).unwrap(), None);
}

/// Un fichier local copié dans l'annuaire (ou l'inverse) ne s'ouvre pas.
#[test]
fn the_two_uses_of_the_key_are_separated() {
    let (seed, clear) = ([5u8; 32], encode(&config("{}")).unwrap());
    let local = seal_local(&seed, &clear, &[2; 12]).unwrap();
    assert_eq!(open_local(&seed, &local).unwrap(), clear);
    assert!(open_local(&[6; 32], &local).is_err());
    assert!(open_node_entry_config(&seed, &entry(&seed, Some(&local))).is_err());
}

#[test]
fn damaged_bytes_never_panic() {
    let good = encode(&config("{}")).unwrap();
    for bad in [&[][..], &[0, 0, 0], &[0xff; 4_096], &good[..100]] {
        assert!(decode(bad).is_err());
    }
}
