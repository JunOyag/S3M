//! Joignabilité IPv6 du Nœud — id `network.traversee-nat`.
//! Réf. spec : docs/01-network-dht/traversee-nat.md#verification-ipv6.
//!
//! Une box filtre souvent l'IPv6 entrant : une adresse n'est publiée qu'après
//! qu'un autre Nœud s'y est connecté. Deux rôles, sans accès réseau ici
//! (`net.rs` les relie au swarm) : [`Asker`] choisit quoi demander et à qui,
//! [`Judge`] décide quels essais ce Nœud accepte de faire pour les autres.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use s3m_protocol::network::is_public_ip;
use serde::{Deserialize, Serialize};

/// Durée maximale d'un essai.
pub const TRY: Duration = Duration::from_secs(10);
/// Nouvel essai après un échec.
pub const RETRY: Duration = Duration::from_secs(600);
/// Nouvel essai après un refus ou sans réponse.
pub const AGAIN: Duration = Duration::from_secs(60);
/// Revérification d'une adresse confirmée.
pub const RECHECK: Duration = Duration::from_secs(3600);
/// Échecs de suite avant le retrait d'une adresse confirmée.
pub const FAILS: u8 = 2;
/// Essais faits pour d'autres : un par `WINDOW` et par demandeur, `PER_WINDOW` en tout.
pub const WINDOW: Duration = Duration::from_secs(60);
pub const PER_WINDOW: usize = 30;
const MIN_PORT: u16 = 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachRequest {
    pub addr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Ok,
    Failed,
    Refused,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReachResponse {
    pub result: Verdict,
}

/// État d'une adresse IPv6 selon le système.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    /// Extension de confidentialité : remplacée au bout de quelques heures.
    pub temporary: bool,
    /// Périmée (ancien préfixe) ou pas encore utilisable.
    pub unusable: bool,
}

/// IPv6 d'une multiaddr directe.
pub fn ip6_of(a: &Multiaddr) -> Option<Ipv6Addr> {
    match a.iter().next() {
        Some(Protocol::Ip6(v)) if !a.iter().any(|p| matches!(p, Protocol::P2pCircuit)) => Some(v),
        _ => None,
    }
}

/// Adresses à vérifier parmi celles écoutées : publiques, utilisables, et
/// stables (temporaires à défaut). TCP d'abord. `any` : tests en boucle locale.
pub fn candidates(listened: &[Multiaddr], flags: &HashMap<Ipv6Addr, Flags>, any: bool) -> Vec<Multiaddr> {
    let of = |ip: &Ipv6Addr| flags.get(ip).copied().unwrap_or_default();
    let usable: Vec<(&Multiaddr, Flags)> = listened
        .iter()
        .filter_map(|a| Some((a, ip6_of(a)?)))
        .filter(|(_, ip)| any || is_public_ip(&IpAddr::V6(*ip)))
        .map(|(a, ip)| (a, of(&ip)))
        .filter(|(_, f)| !f.unusable)
        .collect();
    let stable = usable.iter().any(|(_, f)| !f.temporary);
    let mut out: Vec<Multiaddr> = Vec::new();
    for (a, _) in usable.iter().filter(|(_, f)| !(stable && f.temporary)) {
        if !out.contains(a) {
            out.push((*a).clone());
        }
    }
    out.sort_by_key(|a| a.iter().any(|p| matches!(p, Protocol::Udp(_))));
    out
}

struct Entry {
    confirmed: bool,
    fails: u8,
    next: Instant,
}

struct Ask {
    peer: PeerId,
    addr: Multiaddr,
    at: Instant,
    /// Le pair dit s'être connecté.
    ok: bool,
    /// Sa connexion IPv6 est bien arrivée.
    seen: bool,
}

/// Effet d'un essai sur les adresses publiées.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Publish(Multiaddr),
    Withdraw(Multiaddr),
}

/// Côté demandeur.
#[derive(Default)]
pub struct Asker {
    entries: Vec<(Multiaddr, Entry)>,
    ask: Option<Ask>,
    turn: usize,
}

impl Asker {
    /// Adresses à vérifier ; celles qui ont disparu et étaient confirmées sont
    /// à retirer.
    pub fn set(&mut self, addrs: Vec<Multiaddr>, now: Instant) -> Vec<Change> {
        let gone = self.entries.iter().filter(|(a, e)| e.confirmed && !addrs.contains(a));
        let out = gone.map(|(a, _)| Change::Withdraw(a.clone())).collect();
        self.entries.retain(|(a, _)| addrs.contains(a));
        if self.ask.as_ref().is_some_and(|q| !addrs.contains(&q.addr)) {
            self.ask = None;
        }
        for a in addrs {
            if !self.entries.iter().any(|(b, _)| *b == a) {
                self.entries.push((a, Entry { confirmed: false, fails: 0, next: now }));
            }
        }
        out
    }

    /// Prochain essai à demander parmi `peers` (un pair différent à chaque
    /// fois si possible). Un seul essai à la fois.
    pub fn next(&mut self, peers: &[PeerId], now: Instant) -> Option<(PeerId, Multiaddr)> {
        if self.ask.as_ref().is_some_and(|q| now >= q.at + 2 * TRY) {
            self.set_aside(now, AGAIN); // pair muet : ne prouve rien
        }
        if self.ask.is_some() || peers.is_empty() {
            return None;
        }
        let addr = self.entries.iter().find(|(_, e)| now >= e.next)?.0.clone();
        let peer = peers[self.turn % peers.len()];
        self.turn = self.turn.wrapping_add(1);
        self.ask = Some(Ask { peer, addr: addr.clone(), at: now, ok: false, seen: false });
        Some((peer, addr))
    }

    /// Connexion IPv6 reçue de `peer`.
    pub fn on_inbound(&mut self, peer: &PeerId, now: Instant) -> Option<Change> {
        let q = self.ask.as_mut().filter(|q| q.peer == *peer)?;
        q.seen = true;
        self.settle(now)
    }

    /// Réponse de `peer` ; `None` : aucune (connexion perdue).
    pub fn on_reply(&mut self, peer: &PeerId, r: Option<Verdict>, now: Instant) -> Option<Change> {
        let q = self.ask.as_mut().filter(|q| q.peer == *peer)?;
        match r {
            Some(Verdict::Ok) => {
                q.ok = true;
                self.settle(now)
            }
            Some(Verdict::Failed) => {
                let addr = q.addr.clone();
                self.set_aside(now, RETRY);
                let e = self.entry(&addr)?;
                e.fails = e.fails.saturating_add(1);
                (e.confirmed && e.fails >= FAILS).then(|| {
                    e.confirmed = false;
                    Change::Withdraw(addr)
                })
            }
            Some(Verdict::Refused) | None => {
                self.set_aside(now, AGAIN);
                None
            }
        }
    }

    fn entry(&mut self, a: &Multiaddr) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|(b, _)| b == a).map(|(_, e)| e)
    }

    fn set_aside(&mut self, now: Instant, wait: Duration) {
        if let Some(q) = self.ask.take() {
            if let Some(e) = self.entry(&q.addr) {
                e.next = now + wait;
            }
        }
    }

    fn settle(&mut self, now: Instant) -> Option<Change> {
        let addr = self.ask.as_ref().filter(|q| q.ok && q.seen)?.addr.clone();
        self.set_aside(now, RECHECK);
        let e = self.entry(&addr)?;
        e.fails = 0;
        (!std::mem::replace(&mut e.confirmed, true)).then_some(Change::Publish(addr))
    }

    /// Résumé affiché au tableau de bord.
    pub fn summary(&self) -> &'static str {
        if self.entries.is_empty() {
            "aucune adresse IPv6 publique"
        } else if self.entries.iter().any(|(_, e)| e.confirmed) {
            "joignable en IPv6"
        } else if self.entries.iter().any(|(_, e)| e.fails > 0) {
            "non joignable en IPv6 (pare-feu de la box ?)"
        } else {
            "adresse IPv6 en attente de vérification par un autre Nœud"
        }
    }
}

/// Côté qui fait l'essai : bornes contre l'abus.
#[derive(Default)]
pub struct Judge {
    last: HashMap<PeerId, Instant>,
    recent: VecDeque<Instant>,
}

impl Judge {
    /// Adresse à essayer pour `peer`, ou `None` : refus. `any` : tests en
    /// boucle locale.
    pub fn admit(&mut self, peer: &PeerId, addr: &str, any: bool, now: Instant) -> Option<Multiaddr> {
        let mut a: Multiaddr = addr.parse().ok()?;
        if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
            a.pop();
        }
        let parts: Vec<Protocol> = a.iter().collect();
        let (ip, port) = match parts[..] {
            [Protocol::Ip6(ip), Protocol::Tcp(p)] => (ip, p),
            [Protocol::Ip6(ip), Protocol::Udp(p), Protocol::QuicV1] => (ip, p),
            _ => return None,
        };
        if port < MIN_PORT || !(any || is_public_ip(&IpAddr::V6(ip))) {
            return None;
        }
        self.recent.retain(|t| now < *t + WINDOW);
        self.last.retain(|_, t| now < *t + WINDOW);
        if self.recent.len() >= PER_WINDOW || self.last.contains_key(peer) {
            return None;
        }
        self.recent.push_back(now);
        self.last.insert(*peer, now);
        Some(a)
    }
}

/// État des adresses IPv6 de la machine, selon le système.
#[cfg(not(windows))]
pub fn system_flags() -> HashMap<Ipv6Addr, Flags> {
    std::fs::read_to_string("/proc/net/if_inet6").map(|s| parse_if_inet6(&s)).unwrap_or_default()
}

/// Lit `/proc/net/if_inet6` : adresse, interface, longueur, portée, drapeaux.
pub fn parse_if_inet6(s: &str) -> HashMap<Ipv6Addr, Flags> {
    s.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let ip = Ipv6Addr::from(u128::from_str_radix(f.first()?, 16).ok()?);
            let bits = u32::from_str_radix(f.get(4)?, 16).ok()?;
            // IFA_F_TEMPORARY ; IFA_F_DADFAILED, DEPRECATED, TENTATIVE.
            Some((ip, Flags { temporary: bits & 0x01 != 0, unusable: bits & (0x08 | 0x20 | 0x40) != 0 }))
        })
        .collect()
}

#[cfg(windows)]
pub fn system_flags() -> HashMap<Ipv6Addr, Flags> {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{IpDadStatePreferred, IpSuffixOriginRandom, AF_INET6, SOCKADDR_IN6};
    let mut out = HashMap::new();
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 32 * 1024;
    for _ in 0..3 {
        // u64 : alignement de la structure.
        let mut buf = vec![0u64; size as usize / 8 + 1];
        let first = buf.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: `buf` fait au moins `size` octets, alignés sur 8.
        let r = unsafe { GetAdaptersAddresses(AF_INET6.0 as u32, flags, None, Some(first), &mut size) };
        if r == 111 {
            continue; // ERROR_BUFFER_OVERFLOW : `size` porte la taille voulue
        }
        if r != 0 {
            break;
        }
        let mut ad = first;
        // SAFETY: listes chaînées écrites par le système dans `buf`, vivant
        // jusqu'à la fin de la boucle ; terminées par un pointeur nul.
        while let Some(a) = unsafe { ad.as_ref() } {
            let mut ua = a.FirstUnicastAddress;
            while let Some(u) = unsafe { ua.as_ref() } {
                if let Some(sa) = unsafe { u.Address.lpSockaddr.cast::<SOCKADDR_IN6>().as_ref() } {
                    if sa.sin6_family == AF_INET6 {
                        let ip = Ipv6Addr::from(unsafe { sa.sin6_addr.u.Byte });
                        out.insert(ip, Flags {
                            temporary: u.SuffixOrigin == IpSuffixOriginRandom,
                            unusable: u.DadState != IpDadStatePreferred,
                        });
                    }
                }
                ua = u.Next;
            }
            ad = a.Next;
        }
        break;
    }
    out
}
