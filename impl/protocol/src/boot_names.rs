//! Nœuds d'amorçage désignés par un nom — id `network.bootstrap` § Noms de
//! domaine. Réf. spec : docs/01-network-dht/bootstrap.md#noms.
//!
//! Partie commune, sans accès réseau : lecture de
//! `/dns4/<nom>/tcp/<port>/p2p/<PeerId>` et passage aux adresses `/ip4/…`.
//! Le Nœud et le Connecteur résolvent eux-mêmes le nom ; libp2p ne reçoit
//! jamais que des adresses IP.

use std::net::Ipv4Addr;

/// Nœud d'amorçage désigné par un nom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootName {
    pub host: String,
    pub port: u16,
    pub peer: String,
}

/// Adresse désignée par un nom (`/dns`, `/dns4`, `/dns6`, `/dnsaddr`) ?
pub fn is_named(addr: &str) -> bool {
    addr.trim_start().starts_with("/dns")
}

/// IPv4 publiquement routable : hors réseaux privés, boucle locale, lien
/// local et adresses partagées (CGNAT) — `network.traversee-nat#annonce`.
pub fn is_public_v4(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || o[0] == 100 && (o[1] & 0xc0) == 64)
}

/// `PeerId` Ed25519 en base58 (`12D3KooW…`, 52 caractères).
fn is_peer_id(s: &str) -> bool {
    s.len() == 52
        && s.starts_with("12D3KooW")
        && s.chars().all(|c| c.is_ascii_alphanumeric() && !"0OIl".contains(c))
}

fn is_host(s: &str) -> bool {
    s.len() <= 253
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

impl BootName {
    /// Lit `/dns4/<nom>/tcp/<port>/p2p/<PeerId>`. `PeerId` obligatoire : lui
    /// seul empêche un DNS détourné de substituer un autre Nœud.
    pub fn parse(addr: &str) -> Result<Self, String> {
        let a = addr.trim();
        let bad = || format!("adresse nommée invalide : {a} (forme attendue : /dns4/<nom>/tcp/<port>/p2p/<PeerId>)");
        let parts: Vec<&str> = a.split('/').collect();
        let (host, port, peer) = match parts[..] {
            ["", "dns4", host, "tcp", port] | ["", "dns4", host, "tcp", port, "p2p"] => (host, port, ""),
            ["", "dns4", host, "tcp", port, "p2p", peer] => (host, port, peer),
            _ => return Err(bad()),
        };
        let port = port.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(bad)?;
        if !is_host(host) {
            return Err(bad());
        }
        if !is_peer_id(peer) {
            return Err(format!("adresse nommée sans PeerId valide : {a}"));
        }
        // Noms ENS : `network.noms-web3`, pas encore implémenté.
        if host.to_ascii_lowercase().ends_with(".eth") {
            return Err(format!("nom web3 pas encore pris en charge, ignoré : {a}"));
        }
        Ok(Self { host: host.to_string(), port, peer: peer.to_string() })
    }

    /// Adresses `/ip4/…` de même port et de même `PeerId`, une par IPv4
    /// publique obtenue, sans doublon. `allow_private` : tests en boucle
    /// locale uniquement, jamais en production.
    pub fn addresses(&self, ips: &[Ipv4Addr], allow_private: bool) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for ip in ips.iter().filter(|ip| allow_private || is_public_v4(ip)) {
            let a = format!("/ip4/{ip}/tcp/{}/p2p/{}", self.port, self.peer);
            if !out.contains(&a) {
                out.push(a);
            }
        }
        out
    }
}

/// Liste d'amorçage triée.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct BootList {
    /// Adresses IP, essayées sans attendre.
    pub direct: Vec<String>,
    /// Noms à résoudre.
    pub names: Vec<BootName>,
    /// Adresses nommées refusées : ligne à inscrire au journal.
    pub refused: Vec<String>,
}

/// Sépare les adresses IP des noms à résoudre.
pub fn split(addrs: &[String]) -> BootList {
    let mut out = BootList::default();
    for a in addrs {
        if !is_named(a) {
            out.direct.push(a.clone());
            continue;
        }
        match BootName::parse(a) {
            Ok(n) => out.names.push(n),
            Err(e) => out.refused.push(e),
        }
    }
    out
}

/// Nœuds d'amorçage nommés sans adresse `/ip4` de même `PeerId`, exigée en
/// secours dans les listes du code (`network.reseaux#amorcage`).
pub fn without_fallback<'a>(list: &[&'a str]) -> Vec<&'a str> {
    let peer = |a: &str| a.rsplit('/').next().unwrap_or("").to_string();
    list.iter()
        .filter(|a| is_named(a))
        .filter(|a| !list.iter().any(|b| b.starts_with("/ip4/") && peer(b) == peer(a)))
        .copied()
        .collect()
}
