//! Réseaux mainnet et testnet — id `network.reseaux`, partie commune au
//! Nœud et au Connecteur. Réf. spec : docs/01-network-dht/reseaux.md.
//!
//! Noms de protocoles libp2p et prologue Noise propres au réseau, listes
//! d'amorçage de confiance (`boot_mainnet.rs`, `boot_testnet.rs`). Le réseau
//! courant et le préfixe des chaînes `s3m/…` sont dans `s3m_core::network`.

pub use s3m_core::network::{current, set_current, tag, tag_bytes, with, Network};

/// Kademlia : `/s3m/<réseau>/kad/1.0.0`.
pub fn kad_protocol(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "/s3m/mainnet/kad/1.0.0",
        Network::Testnet => "/s3m/testnet/kad/1.0.0",
    }
}

/// Identify : `/s3m/<réseau>/id/1.0.0`.
pub fn identify_protocol(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "/s3m/mainnet/id/1.0.0",
        Network::Testnet => "/s3m/testnet/id/1.0.0",
    }
}

/// Échange de blocs : `/s3m/<réseau>/blocks/1`.
pub fn blocks_protocol(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "/s3m/mainnet/blocks/1",
        Network::Testnet => "/s3m/testnet/blocks/1",
    }
}

/// Canal d'administration : `/s3m/<réseau>/admin/1`.
pub fn admin_protocol(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "/s3m/mainnet/admin/1",
        Network::Testnet => "/s3m/testnet/admin/1",
    }
}

/// Prologue Noise `s3m/<réseau>/noise/v1` : deux réseaux différents font
/// échouer la poignée de main.
pub fn noise_prologue(n: Network) -> Vec<u8> {
    n.tag_bytes(b"s3m/noise/v1")
}

/// Protocole Identify de l'autre réseau ? (connexion à fermer aussitôt).
pub fn is_foreign_identify(protocol_version: &str, n: Network) -> bool {
    Network::ALL
        .iter()
        .any(|&o| o != n && protocol_version == identify_protocol(o))
}

/// Clé d'index des Nœuds par adresse IP publique
/// (`network.decouverte-noeuds#meme-ip`) :
/// `SHA-256("s3m/<réseau>/ip-publique/v1" ‖ IP)`, IP en texte (IPv6 sous
/// forme canonique). Les Nœuds qui publient cette adresse s'en déclarent
/// fournisseurs Kademlia.
pub fn ip_key(n: Network, ip: &std::net::IpAddr) -> Vec<u8> {
    let mut m = n.tag_bytes(b"s3m/ip-publique/v1");
    m.extend_from_slice(ip.to_string().as_bytes());
    s3m_core::symmetric_suite::hash_sha256(&m).to_vec()
}

/// Nœuds d'amorçage de confiance du réseau, inscrits dans le code.
pub fn bootstrap(n: Network) -> &'static [&'static str] {
    match n {
        Network::Mainnet => crate::boot_mainnet::TRUSTED,
        Network::Testnet => crate::boot_testnet::TRUSTED,
    }
}

/// Liste d'amorçage effective : liste de confiance du réseau puis adresses
/// de la configuration, sans doublon.
pub fn bootstrap_with(n: Network, configured: &[String]) -> Vec<String> {
    let mut out: Vec<String> = bootstrap(n).iter().map(|s| s.to_string()).collect();
    for c in configured {
        if !out.contains(c) {
            out.push(c.clone());
        }
    }
    out
}
