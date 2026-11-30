//! Réseaux mainnet et testnet (`network.reseaux`), partie commune :
//! signatures, protocoles, prologue Noise et listes d'amorçage propres au
//! réseau.

use s3m_protocol::dht::{sign, verify_signature, EntryKind};
use s3m_protocol::network::{self, *};

fn pub_of(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

/// Invariant 4 : une signature (entrée DHT, message…) d'un réseau ne vaut
/// rien sur l'autre.
#[test]
fn a_signature_from_the_other_network_is_rejected() {
    let seed = [0x31; 32];
    let label = EntryKind::Node.signature_label();
    let payload = b"entree";
    let sig = network::with(Network::Testnet, || sign(&seed, label, payload));
    network::with(Network::Testnet, || {
        verify_signature(&pub_of(&seed), label, payload, &sig).expect("même réseau")
    });
    network::with(Network::Mainnet, || {
        assert!(verify_signature(&pub_of(&seed), label, payload, &sig).is_err())
    });
}

#[test]
fn protocols_and_noise_prologue_are_specific_to_each_network() {
    let (m, t) = (Network::Mainnet, Network::Testnet);
    for f in [kad_protocol, identify_protocol, blocks_protocol, admin_protocol] {
        assert_ne!(f(m), f(t));
        assert!(f(m).starts_with("/s3m/mainnet/") && f(t).starts_with("/s3m/testnet/"));
    }
    assert_eq!(noise_prologue(t), b"s3m/testnet/noise/v1".to_vec());
    assert_ne!(noise_prologue(m), noise_prologue(t));
    assert!(is_foreign_identify(identify_protocol(t), m));
    assert!(!is_foreign_identify(identify_protocol(m), m));
    assert!(!is_foreign_identify("/ipfs/id/1.0.0", m));
}

#[test]
fn each_network_has_its_trusted_bootstrap_list() {
    assert_eq!(
        bootstrap(Network::Mainnet),
        &["/ip4/82.236.27.159/tcp/24500/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d"]
    );
    assert_eq!(
        bootstrap(Network::Testnet),
        &["/ip4/82.236.27.159/tcp/20885/p2p/12D3KooWCtudj9sVgBHZg3hgxh3qvAnEKojWLurU87ELeMBANL4Q"]
    );
    let extra = "/ip4/203.0.113.1/tcp/4001/p2p/12D3KooWR7WEoLMhreDWAf4KSnZuY2BYYYNeSH69Xpb4vLBAHH8d".to_string();
    let all = bootstrap_with(Network::Testnet, &[extra.clone(), bootstrap(Network::Testnet)[0].to_string()]);
    assert_eq!(all.len(), 2);
    assert_eq!(all[1], extra);
}

/// Clé d'index par IP publique (`network.decouverte-noeuds#meme-ip`) :
/// vecteur calculé indépendamment (SHA-256 de la chaîne exacte), propre au
/// réseau et à l'adresse.
#[test]
fn the_public_ip_index_key_is_bound_to_the_network_and_the_address() {
    use sha2::{Digest, Sha256};
    let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
    let want = Sha256::digest(b"s3m/testnet/ip-publique/v1203.0.113.9").to_vec();
    assert_eq!(ip_key(Network::Testnet, &ip), want);
    assert_ne!(ip_key(Network::Mainnet, &ip), want);
    assert_ne!(ip_key(Network::Testnet, &"203.0.113.10".parse().unwrap()), want);
    let v6: std::net::IpAddr = "2001:0db8:0000::0001".parse().unwrap();
    assert_eq!(
        ip_key(Network::Mainnet, &v6),
        Sha256::digest(b"s3m/mainnet/ip-publique/v12001:db8::1").to_vec()
    );
}
