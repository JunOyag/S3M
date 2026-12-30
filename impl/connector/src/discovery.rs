//! Découverte de Nœuds par le Connecteur — id `network.decouverte-noeuds`
//! (partie connector). Réf. spec : docs/01-network-dht/decouverte-noeuds.md.
//!
//! Trois provenances, toutes du réseau S3m courant et confirmées par un
//! `Probe` : réseau local (mDNS, `crate::lan`), même adresse IP publique
//! ou même réseau IPv6 (fournisseurs Kademlia de `ip_key`, vérifiés par l'entrée Node signée) et
//! 20 Nœuds les plus proches de `pub_user` (distance XOR).

use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;

use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use s3m_protocol::exchange::{Body, Request, Response};
use s3m_protocol::network::home_of;

use crate::dht_directory::DhtClient;
use crate::exchange::BlockClient;
use crate::lan::{node_id_of, FoundNode, Origin};

pub use s3m_protocol::network::is_public_ip;

/// Adresse IPv4 locale de la route par défaut (aucun paquet envoyé).
pub(crate) fn lan_ipv4() -> Option<std::net::Ipv4Addr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        IpAddr::V4(v) if !v.is_loopback() && !v.is_unspecified() => Some(v),
        _ => None,
    }
}

/// Adresse externe de la box (UPnP IGD, lecture seule : aucune ouverture
/// de port), si elle est publique.
pub async fn box_public_ip() -> Option<IpAddr> {
    let lan = lan_ipv4()?;
    let opts = igd_next::SearchOptions {
        bind_addr: std::net::SocketAddr::new(IpAddr::V4(lan), 0),
        timeout: Some(Duration::from_secs(3)),
        ..Default::default()
    };
    let gw = igd_next::aio::tokio::search_gateway(opts).await.ok()?;
    let ip = tokio::time::timeout(Duration::from_secs(3), gw.get_external_ip())
        .await
        .ok()?
        .ok()?;
    is_public_ip(&ip).then_some(ip)
}

/// Adresses IP publiques du Connecteur : IPv4 de la box (UPnP), sinon vue par
/// un pair de l'annuaire (Identify) ; IPv6 de cette machine. Sans adresse
/// privée ou inconnue.
pub async fn public_ips(client: &DhtClient) -> Vec<IpAddr> {
    let v4 = match box_public_ip().await {
        Some(ip) => Some(ip),
        None => client.observed_ip(),
    };
    let v6 = s3m_protocol::network::outgoing_ipv6().map(IpAddr::V6);
    v4.into_iter().chain(v6).collect()
}

/// L'entrée Node publie-t-elle `ip` comme adresse directe ? En IPv6 : une
/// adresse du même réseau /64.
pub fn entry_publishes_ip(envelope: &[u8], ip: &IpAddr) -> bool {
    let Some((addrs, direct)) = s3m_protocol::entries::node_entry_addrs(envelope) else {
        return false;
    };
    let home = home_of(ip);
    let same = |a: IpAddr| home_of(&a) == home;
    if direct.is_some_and(|(d, _)| d.parse::<IpAddr>().is_ok_and(same)) {
        return true;
    }
    addrs.iter().filter_map(|a| a.parse::<Multiaddr>().ok()).any(|m| {
        !m.iter().any(|p| matches!(p, Protocol::P2pCircuit))
            && m.iter().any(|p| match p {
                Protocol::Ip4(v) => same(IpAddr::V4(v)),
                Protocol::Ip6(v) => same(IpAddr::V6(v)),
                _ => false,
            })
    })
}

/// Premier `addr` qui répond au `Probe`, avec la réponse.
async fn probe(client: &BlockClient, node_id: [u8; 32], addrs: Vec<Multiaddr>, origin: Origin) -> Option<FoundNode> {
    for a in addrs {
        let req = Request {
            credential: None,
            body: Body::Probe { nonce: vec![2; 16] },
        };
        if let Ok(Ok(Response::ProbeReply {
            accepting_partners,
            node_name,
            accepting_users,
            ..
        })) = tokio::time::timeout(Duration::from_secs(4), client.request(a.clone(), req)).await
        {
            return Some(FoundNode {
                node_id,
                addr: a.to_string(),
                accepting_partners,
                accepting_users,
                name: node_name,
                to_configure: false,
                origin,
            });
        }
    }
    None
}

/// Une de ces adresses répond-elle au `Probe` ?
pub(crate) async fn answers(client: &BlockClient, addrs: &[Multiaddr]) -> bool {
    probe(client, [0; 32], addrs.to_vec(), Origin::Lan).await.is_some()
}

/// Adresses d'essai d'un Nœud : adresse locale annoncée par mDNS d'abord
/// (Nœud derrière la même box), puis adresses publiées (directe, relais).
fn addresses(node_id: &[u8; 32], envelope: &[u8], lan: &[FoundNode]) -> Vec<Multiaddr> {
    let mut out: Vec<Multiaddr> = lan
        .iter()
        .filter(|n| n.node_id == *node_id && !n.to_configure)
        .filter_map(|n| n.addr.parse().ok())
        .collect();
    out.extend(crate::daemon::node_candidates(node_id, envelope));
    let mut seen = HashSet::new();
    out.retain(|a| seen.insert(a.to_string()));
    out
}

async fn confirm(
    dht: &DhtClient,
    blocks: &BlockClient,
    peers: Vec<PeerId>,
    lan: &[FoundNode],
    origin: Origin,
    keep: impl Fn(&[u8]) -> bool,
) -> Vec<FoundNode> {
    let mut out = Vec::new();
    for peer in peers {
        let Some(node_id) = node_id_of(&peer) else { continue };
        let Ok(Some(env)) = dht.get(node_id.to_vec()).await else { continue };
        if !keep(&env) {
            continue;
        }
        if let Some(f) = probe(blocks, node_id, addresses(&node_id, &env, lan), origin).await {
            out.push(f);
        }
    }
    out
}

/// Nœuds de la même adresse IP publique (`network.decouverte-noeuds#meme-ip`) :
/// déclarés fournisseurs de `ip_key`, gardés si leur entrée Node publie bien
/// cette adresse.
pub async fn same_ip(dht: &DhtClient, blocks: &BlockClient, ip: IpAddr, lan: &[FoundNode]) -> Vec<FoundNode> {
    let key = s3m_protocol::network::ip_key(s3m_protocol::network::current(), &ip);
    let peers = dht.providers(key).await.unwrap_or_default();
    confirm(dht, blocks, peers, lan, Origin::SameIp, |env| entry_publishes_ip(env, &ip)).await
}

/// Les 20 Nœuds les plus proches de `pub_user` (`network.decouverte-noeuds#proches`).
pub async fn near(dht: &DhtClient, blocks: &BlockClient, pub_user: &[u8; 32], lan: &[FoundNode]) -> Vec<FoundNode> {
    let peers = dht.nearest(pub_user.to_vec()).await.unwrap_or_default();
    confirm(dht, blocks, peers, lan, Origin::Near, |_| true).await
}

/// Nœuds proposés, sans doublon (la première provenance l'emporte) :
/// réseau local (configurés), même adresse IP publique, puis proches.
pub async fn discover(dht: Option<&DhtClient>, pub_user: &[u8; 32], lan: &[FoundNode]) -> Vec<FoundNode> {
    let mut out: Vec<FoundNode> = lan.iter().filter(|n| !n.to_configure).cloned().collect();
    if let Some(dht) = dht {
        if let Ok(blocks) = BlockClient::start() {
            for ip in public_ips(dht).await {
                out.extend(same_ip(dht, &blocks, ip, lan).await);
            }
            out.extend(near(dht, &blocks, pub_user, lan).await);
        }
    }
    let mut seen = HashSet::new();
    out.retain(|n| seen.insert(n.node_id));
    out
}
