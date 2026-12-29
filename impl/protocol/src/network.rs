//! Réseaux mainnet et testnet — id `network.reseaux`, partie commune au
//! Nœud et au Connecteur. Réf. spec : docs/01-network-dht/reseaux.md.
//!
//! Noms de protocoles libp2p et prologue Noise propres au réseau, listes
//! d'amorçage de confiance (`boot_mainnet.rs`, `boot_testnet.rs`). Le réseau
//! courant et le préfixe des chaînes `s3m/…` sont dans `s3m_core::network`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};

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
/// `SHA-256("s3m/<réseau>/ip-publique/v1" ‖ IP)`, IP en texte (IPv6 : son
/// réseau /64, commun aux machines d'une même box). Les Nœuds qui publient cette adresse s'en déclarent
/// fournisseurs Kademlia.
pub fn ip_key(n: Network, ip: &std::net::IpAddr) -> Vec<u8> {
    let mut m = n.tag_bytes(b"s3m/ip-publique/v1");
    m.extend_from_slice(home_of(ip).as_bytes());
    s3m_core::symmetric_suite::hash_sha256(&m).to_vec()
}

/// Ce qu'ont en commun les machines d'une même box
/// (`network.decouverte-noeuds#meme-ip`) : l'IPv4 publique, ou le /64 IPv6.
pub fn home_of(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v) => v.to_string(),
        IpAddr::V6(v) => {
            let s = v.segments();
            format!("{}/64", Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
    }
}

/// Adresse IP publiquement routable (`network.traversee-nat#annonce`) : hors
/// réseaux privés, boucle locale, lien local et adresses partagées (CGNAT) ;
/// en IPv6, unicast globale hors tunnels 6to4 et Teredo.
pub fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            (s[0] & 0xe000) == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && s[1] == 0)
        }
    }
}

/// Familles d'adresses par lesquelles cette machine sort sur Internet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Families {
    pub v4: bool,
    pub v6: bool,
}

/// Adresse IPv6 publique choisie par le système pour sortir (aucun paquet
/// envoyé).
pub fn outgoing_ipv6() -> Option<Ipv6Addr> {
    let s = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).ok()?;
    s.connect("[2001:db8::1]:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V6(v) if is_public_ip(&IpAddr::V6(v)) => Some(v),
        _ => None,
    }
}

impl Families {
    /// Relevé du système (aucun paquet envoyé).
    pub fn of_this_machine() -> Self {
        let v4 = || {
            let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
            s.connect("192.0.2.1:9").ok()?;
            Some(!s.local_addr().ok()?.ip().is_loopback())
        };
        Self { v4: v4().unwrap_or(false), v6: outgoing_ipv6().is_some() }
    }

    /// Adresses d'une famille absente en dernier, ordre gardé par ailleurs
    /// (`network.traversee-nat#annonce`). Aucune famille connue (machine hors
    /// ligne) : ordre inchangé.
    pub fn usable_first<A: ToString>(self, addrs: &mut [A]) {
        if self.v4 == self.v6 {
            return;
        }
        let missing = if self.v4 { "/ip6/" } else { "/ip4/" };
        let local = |a: &str| a.starts_with("/ip4/127.") || a.starts_with("/ip6/::1/");
        addrs.sort_by_key(|a| {
            let a = a.to_string();
            a.starts_with(missing) && !local(&a)
        });
    }
}

/// Essai de joignabilité IPv6 entre Nœuds
/// (`network.traversee-nat#verification-ipv6`).
pub fn reach_protocol(n: Network) -> String {
    format!("/s3m/{}/joignable/1", n.name())
}

/// Écoute double (`network.traversee-nat#ipv6`) : `/ip4/0.0.0.0/…` est suivie
/// de `/ip6/::/…`, même port. Toute autre adresse est rendue telle quelle.
pub fn dual_listen(listen: &[String], ipv6: bool) -> Vec<String> {
    let mut out = Vec::new();
    for a in listen {
        let twin = a.strip_prefix("/ip4/0.0.0.0/").map(|rest| format!("/ip6/::/{rest}"));
        out.push(a.clone());
        out.extend(twin.filter(|t| ipv6 && !listen.contains(t)));
    }
    out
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
