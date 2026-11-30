//! Réseaux mainnet et testnet (`network.reseaux`) : identités, KDF et
//! chaînes de séparation de domaines liées au réseau.

use s3m_core::identity_derivation::{derive_identity_seed, IdentityRole};
use s3m_core::network::{self, Network};
use s3m_core::symmetric_suite::kdf;

#[test]
fn tag_prefixes_only_s3m_strings() {
    assert_eq!(Network::Mainnet.tag("s3m/kdf/v1"), "s3m/mainnet/kdf/v1");
    assert_eq!(Network::Testnet.tag("s3m/sig/node-entry/v1"), "s3m/testnet/sig/node-entry/v1");
    assert_eq!(Network::Testnet.tag("attach"), "attach");
    assert_eq!(Network::Testnet.tag_bytes(b"s3m/share-id"), b"s3m/testnet/share-id".to_vec());
    assert_eq!(Network::parse("TestNet"), Some(Network::Testnet));
    assert_eq!(Network::parse("devnet"), None);
}

/// Invariant 1 : même phrase, deux réseaux, identités différentes.
#[test]
fn the_same_seed_gives_different_identities_on_each_network() {
    let seed = [7u8; 64];
    for role in [IdentityRole::User, IdentityRole::Node, IdentityRole::NodeRecovery, IdentityRole::MasterKey] {
        let m = network::with(Network::Mainnet, || derive_identity_seed(&seed, role, 0).unwrap());
        let t = network::with(Network::Testnet, || derive_identity_seed(&seed, role, 0).unwrap());
        assert_ne!(m, t, "{role:?}");
    }
}

/// Clés dérivées (K_block, K_self, clés de recherche…) disjointes.
#[test]
fn kdf_outputs_differ_between_networks() {
    let m = network::with(Network::Mainnet, || kdf(b"secret", "attach", b"", &[b"x"]).unwrap());
    let t = network::with(Network::Testnet, || kdf(b"secret", "attach", b"", &[b"x"]).unwrap());
    assert_ne!(m, t);
}

/// Sans réseau fixé : mainnet.
#[test]
fn mainnet_is_the_default() {
    assert_eq!(network::current(), Network::Mainnet);
    network::with(Network::Testnet, || assert_eq!(network::current(), Network::Testnet));
    assert_eq!(network::current(), Network::Mainnet);
}

/// Invariant 5 : un bloc chiffré sur un réseau est indéchiffrable sur
/// l'autre (même clé maîtresse, même sel, même index : `K_block` diffère).
#[test]
fn a_block_sealed_on_one_network_cannot_be_opened_on_the_other() {
    use s3m_core::k_block::{derive_k_block, open_block, seal_block};
    let header = s3m_core::version::CURRENT_HEADER;
    let master = [3u8; 32];
    let frame = network::with(Network::Testnet, || {
        let k = derive_k_block(&master, &[5u8; 16], 4).unwrap();
        seal_block(&k, &header, &[9; 12], b"contenu").unwrap()
    });
    network::with(Network::Testnet, || {
        let k = derive_k_block(&master, &[5u8; 16], 4).unwrap();
        assert!(open_block(&k, &header, &frame).is_ok());
    });
    network::with(Network::Mainnet, || {
        let k = derive_k_block(&master, &[5u8; 16], 4).unwrap();
        assert!(open_block(&k, &header, &frame).is_err());
    });
}
