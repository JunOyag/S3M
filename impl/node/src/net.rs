//! Pile réseau unique du Nœud et traversée de NAT — id
//! `network.traversee-nat` (partie node). Réf. spec :
//! docs/01-network-dht/traversee-nat.md.
//!
//! Un seul swarm libp2p (identité `pub_node`) porte la DHT, l'échange de
//! blocs et la traversée de NAT : TCP + QUIC, Identify, AutoNAT, UPnP,
//! service de relais (circuit v2, limites prudentes), client de relais et
//! perçage DCUtR. Les poignées `DhtNode` et `BlockServer` habituelles en
//! sont des vues.
//!
//! mDNS (`mdns`, `network.bootstrap#reseau-local`) : annonce sur le réseau
//! local seulement ; les Nœuds découverts ainsi n'entrent pas dans la table
//! de routage. Aucune adresse de réseau local n'est publiée ni ajoutée à la
//! table de routage (`network.traversee-nat#annonce`).
//!
//! Réseau (`network.reseaux`) : prologue Noise et protocoles propres au
//! réseau ; une connexion sans Identify du même réseau sous
//! [`IDENTIFY_DEADLINE`] est fermée, un pair de l'autre réseau est refusé
//! pour la durée de la session.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::StreamExt;
use libp2p::kad::store::MemoryStore;
use libp2p::multiaddr::Protocol;
use libp2p::core::ConnectedPoint;
use libp2p::request_response::{self, ProtocolSupport, ResponseChannel};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{
    autonat, dcutr, identify, identity, kad, mdns, noise, relay, tcp, yamux, Multiaddr, PeerId,
    StreamProtocol, Swarm,
};
use s3m_protocol::network::{self as s3m_net, Network};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::dht_directory::{
    Command as DhtCommand, DhtLoop, DhtNode, SharedVdfVerifier,
};
use crate::reach6::{self, Asker, Change, Judge, ReachRequest, ReachResponse, Verdict};
use crate::exchange::{
    BlockServer, Cmd as BlockCmd, ExchangeLoop, FrameCodec, NodeService, RrHost,
};

/// Délai laissé à un pair pour présenter l'Identify du même réseau.
/// Pairs dont une caractéristique est retenue (relais refusé ou possible).
const MAX_REMEMBERED: usize = 4096;
pub const IDENTIFY_DEADLINE: Duration = Duration::from_secs(10);

/// Mise à niveau Noise liée au réseau (prologue `s3m/<réseau>/noise/v1`) :
/// deux réseaux différents font échouer la poignée de main.
pub fn noise_upgrade(
    n: Network,
) -> impl Fn(&identity::Keypair) -> Result<noise::Config, noise::Error> + Clone {
    let prologue = s3m_net::noise_prologue(n);
    move |k: &identity::Keypair| noise::Config::new(k).map(|c| c.with_prologue(prologue.clone()))
}

/// Comportement Identify du réseau `n` (version de protocole
/// `/s3m/<réseau>/id/1.0.0`).
pub fn identify_behaviour(key: &identity::Keypair, n: Network) -> identify::Behaviour {
    identify::Behaviour::new(
        identify::Config::new(s3m_net::identify_protocol(n).into(), key.public())
            .with_agent_version(format!("s3m-node/{}", env!("CARGO_PKG_VERSION"))),
    )
}
const RELAY_HOP: &str = "/libp2p/circuit/relay/0.2.0/hop";
/// Réservations de relais visées quand le Nœud est derrière un NAT.
pub const TARGET_RELAYS: usize = 2;

/// Limites du service de relais rendu aux Nœuds derrière un NAT.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelayLimits {
    pub max_reservations: usize,
    pub max_circuit_duration_s: u64,
    pub max_circuit_bytes: u64,
}

impl Default for RelayLimits {
    fn default() -> Self {
        Self {
            max_reservations: 16,
            max_circuit_duration_s: 600,
            max_circuit_bytes: 16 << 20,
        }
    }
}

/// Paramètres réseau.
pub struct NetConfig {
    /// Réseau (`network.reseaux`) : prologue Noise et protocoles.
    pub network: Network,
    pub node_seed: [u8; 32],
    /// Adresses d'écoute TCP ; l'équivalent QUIC (même port) est ajouté.
    pub listen: Vec<Multiaddr>,
    pub bootstrap: Vec<Multiaddr>,
    pub vdf: SharedVdfVerifier,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub service: Arc<crate::service_lock::ServiceLock<NodeService>>,
    pub upnp: bool,
    pub relay_server: bool,
    pub relay_limits: RelayLimits,
    /// Relais imposés (`…/p2p/<relais>`), sinon choisis automatiquement.
    pub relays: Vec<Multiaddr>,
    /// Réserver des relais même sans NAT détecté (tests, dépannage).
    pub force_relay: bool,
    /// Adresses externes déclarées (`public_ip`, `public_ip6` de la
    /// configuration) : publiées si publiques.
    pub external: Vec<Multiaddr>,
    /// Tests en boucle locale uniquement : adresses d'écoute tenues pour
    /// publiques et publiées, adresses privées admises. Jamais en production.
    pub assume_listen_public: bool,
    /// Annonce sur le réseau local (mDNS), jamais dans l'annuaire.
    pub mdns: bool,
    /// Entrées de l'annuaire gardées sur disque (`None` : en mémoire seule).
    pub records_file: Option<std::path::PathBuf>,
}

/// État de la traversée de NAT (dashboard, entrée Node).
#[derive(Debug, Clone, Default)]
pub struct NatState {
    /// `inconnu`, `public`, `derrière un NAT`.
    pub status: String,
    pub upnp: String,
    /// Joignabilité IPv6 (`network.traversee-nat#verification-ipv6`).
    pub ipv6: String,
    /// Adresses externes confirmées (avec `/p2p/<soi>`) : diagnostic et
    /// carte, jamais publiées (une adresse observée par un pair peut être
    /// celle d'un réseau local).
    pub external: Vec<String>,
    /// Adresses directes publiables (avec `/p2p/<soi>`) : `public_ip`
    /// déclarée, sinon adresse de la box et port ouverts par UPnP ; en IPv6,
    /// `public_ip6` déclarée, sinon adresses vérifiées par un autre Nœud.
    pub published: Vec<String>,
    /// Adresses via relais (avec `/p2p/<soi>`).
    pub relayed: Vec<String>,
    pub listen: Vec<String>,
    /// Adresses sur le réseau local (IPv4 privées, avec `/p2p/<soi>`) :
    /// affichage seulement, jamais publiées.
    pub lan: Vec<String>,
    pub hole_punch_ok: u64,
    pub hole_punch_failed: u64,
    pub relay_circuits_served: u64,
    /// Dernière erreur de réservation de relais.
    pub relay_error: Option<String>,
    /// Adresse publique de la box (UPnP), même si l'ouverture de port est
    /// refusée : localisation des pairs du réseau local sur la carte.
    pub public_ip: Option<String>,
    /// Tests en boucle locale : adresses privées admises à la publication.
    pub allow_private: bool,
}

impl NatState {
    fn publishable(&self, a: &str) -> bool {
        self.allow_private || a.parse::<Multiaddr>().is_ok_and(|m| is_public(&m))
    }

    /// Multiaddrs à publier (`network.traversee-nat#annonce`) : directes
    /// publiables (IPv4 puis IPv6, TCP puis QUIC), puis via relais d'adresse
    /// publique. Jamais d'adresse de réseau local.
    pub fn announced(&self) -> Vec<String> {
        let mut direct: Vec<String> = self
            .published
            .iter()
            .filter(|a| self.publishable(a))
            .cloned()
            .collect();
        direct.sort_by_key(|a| (a.starts_with("/ip6/"), a.contains("/quic")));
        direct.extend(self.relayed.iter().filter(|a| self.publishable(a)).cloned());
        let mut seen = std::collections::HashSet::new();
        direct.retain(|a| seen.insert(a.clone()));
        direct
    }

    /// Adresse TCP directe confirmée `(ip, port)` (diagnostic, carte).
    pub fn direct_tcp(&self) -> Option<(String, u16)> {
        self.external.iter().find_map(|a| tcp_of(a))
    }

    /// Adresse TCP directe publiable `(ip, port)`, IPv4 d'abord : `ip`/`port`
    /// de l'entrée Node.
    pub fn published_tcp(&self) -> Option<(String, u16)> {
        let mut all: Vec<_> = self.published.iter().filter(|a| self.publishable(a)).collect();
        all.sort_by_key(|a| a.starts_with("/ip6/"));
        all.into_iter().find_map(|a| tcp_of(a))
    }

    /// Joignable en IPv6 (adresse vérifiée ou paramétrée), sans adresse IPv4
    /// directe : des relais restent nécessaires pour les pairs en IPv4
    /// (`network.traversee-nat#ipv6`).
    pub fn only_ipv6(&self) -> bool {
        !self.direct_v4() && self.announced().iter().any(|a| a.starts_with("/ip6/") && !a.contains("/p2p-circuit"))
    }

    /// Une adresse IPv4 directe est-elle publiée ?
    fn direct_v4(&self) -> bool {
        self.published.iter().any(|a| a.starts_with("/ip4/") && self.publishable(a))
    }

    /// Relais différents en service (un relais peut donner deux adresses).
    fn relays(&self) -> usize {
        self.relayed.iter().filter_map(|a| relay_of(a)).collect::<HashSet<_>>().len()
    }

    pub fn add_published(&mut self, a: String) {
        if !self.published.contains(&a) {
            self.published.push(a);
        }
    }
}

/// Relais d'une adresse `…/p2p/<relais>/p2p-circuit/…`.
fn relay_of(a: &str) -> Option<String> {
    let (before, _) = a.split_once("/p2p-circuit")?;
    Some(before.rsplit_once("/p2p/")?.1.to_string())
}

/// Adresse du même relais dans l'autre famille d'adresses, prise dans celles
/// qu'il présente (`network.traversee-nat#ipv6`).
pub fn other_family(circuit: &Multiaddr, relay_addrs: &[Multiaddr], public: impl Fn(&Multiaddr) -> bool) -> Option<Multiaddr> {
    let v6 = matches!(circuit.iter().next()?, Protocol::Ip6(_));
    let relay = circuit.iter().find_map(|p| match p {
        Protocol::P2p(r) => Some(r),
        _ => None,
    })?;
    let quic = |a: &Multiaddr| a.iter().any(|p| matches!(p, Protocol::Udp(_)));
    let mut same: Vec<&Multiaddr> = relay_addrs
        .iter()
        .filter(|a| match a.iter().next() {
            Some(Protocol::Ip4(_)) => v6,
            Some(Protocol::Ip6(_)) => !v6,
            _ => false,
        })
        .filter(|a| !a.iter().any(|p| matches!(p, Protocol::P2pCircuit)) && public(a))
        .collect();
    same.sort_by_key(|a| quic(a));
    let mut a = (*same.first()?).clone();
    if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
        a.pop();
    }
    Some(a.with(Protocol::P2p(relay)).with(Protocol::P2pCircuit))
}

fn tcp_of(a: &str) -> Option<(String, u16)> {
    let m: Multiaddr = a.parse().ok()?;
    let mut ip = None;
    let mut port = None;
    for p in m.iter() {
        match p {
            Protocol::Ip4(v) => ip = Some(v.to_string()),
            Protocol::Ip6(v) => ip = Some(v.to_string()),
            Protocol::Tcp(v) => port = Some(v),
            Protocol::Udp(_) | Protocol::P2pCircuit => return None,
            _ => {}
        }
    }
    Some((ip?, port?))
}

pub(crate) use behaviour::NodeBehaviour;
use behaviour::NodeBehaviourEvent;

/// À part : `derive(NetworkBehaviour)` produit des branches inatteignables
/// pour un comportement sans message vers ses connexions (mDNS).
#[allow(unreachable_code)]
mod behaviour {
    use super::*;

    #[derive(NetworkBehaviour)]
    pub(crate) struct NodeBehaviour {
        pub(super) kad: kad::Behaviour<MemoryStore>,
        pub(super) rr: request_response::Behaviour<FrameCodec>,
        pub(super) identify: identify::Behaviour,
        pub(super) autonat: autonat::Behaviour,
        pub(super) relay_server: Toggle<relay::Behaviour>,
        pub(super) relay_client: relay::client::Behaviour,
        pub(super) dcutr: dcutr::Behaviour,
        pub(super) mdns: Toggle<mdns::tokio::Behaviour>,
        pub(super) reach: request_response::json::Behaviour<ReachRequest, ReachResponse>,
        pub(super) doors: crate::doors::Doors,
    }
}

impl RrHost for Swarm<NodeBehaviour> {
    fn rr(&mut self) -> &mut request_response::Behaviour<FrameCodec> {
        &mut self.behaviour_mut().rr
    }
    fn connected(&self, peer: &PeerId) -> bool {
        self.is_connected(peer)
    }
    fn dial_addr(&mut self, addr: Multiaddr) -> Result<(), String> {
        self.dial(new_port(addr)).map_err(|e| e.to_string())
    }
    fn listen_addr(&self) -> Option<Multiaddr> {
        first_direct(self)
    }
}

/// Connexion sortante sur un port neuf : Windows refuse la réutilisation du
/// port d'écoute (`SO_REUSEPORT` absent) ; le perçage passe alors par QUIC.
fn new_port(addr: Multiaddr) -> libp2p::swarm::dial_opts::DialOpts {
    libp2p::swarm::dial_opts::DialOpts::unknown_peer_id()
        .address(addr)
        .allocate_new_port()
        .build()
}

fn first_direct(sw: &Swarm<NodeBehaviour>) -> Option<Multiaddr> {
    // IPv4 d'abord : c'est l'adresse affichée et donnée aux essais.
    sw.listeners()
        .filter(|a| {
            !a.iter()
                .any(|p| matches!(p, Protocol::P2pCircuit | Protocol::Udp(_)))
        })
        .min_by_key(|a| matches!(a.iter().next(), Some(Protocol::Ip6(_))))
        .cloned()
}

fn quic_of(tcp: &Multiaddr) -> Option<Multiaddr> {
    let mut out = Multiaddr::empty();
    let mut seen_tcp = false;
    for p in tcp.iter() {
        match p {
            Protocol::Tcp(port) => {
                out.push(Protocol::Udp(port));
                out.push(Protocol::QuicV1);
                seen_tcp = true;
            }
            other => out.push(other),
        }
    }
    seen_tcp.then_some(out)
}

fn with_self(a: &Multiaddr, me: PeerId) -> String {
    if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
        a.to_string()
    } else {
        a.clone().with(Protocol::P2p(me)).to_string()
    }
}

/// Adresse sur un réseau local (IPv4 privée).
fn is_lan(a: &Multiaddr) -> bool {
    matches!(a.iter().next(), Some(Protocol::Ip4(v)) if v.is_private())
}

/// Adresse publiquement routable ([`is_public_ip`]).
pub fn is_public(a: &Multiaddr) -> bool {
    a.iter().all(|p| match p {
        Protocol::Ip4(v) => is_public_ip(&std::net::IpAddr::V4(v)),
        Protocol::Ip6(v) => is_public_ip(&std::net::IpAddr::V6(v)),
        _ => true,
    })
}

pub use s3m_protocol::network::is_public_ip;

/// Poignées sur la pile réseau du Nœud.
pub struct NodeNet {
    pub dht: DhtNode,
    pub blocks: BlockServer,
    pub nat: Arc<Mutex<NatState>>,
}

/// Démarre la pile réseau unique du Nœud.
pub async fn start(cfg: NetConfig) -> Result<NodeNet, String> {
    let net = |e: &dyn std::fmt::Display| e.to_string();
    let secret =
        identity::ed25519::SecretKey::try_from_bytes(cfg.node_seed).map_err(|e| net(&e))?;
    let keypair = identity::Keypair::from(identity::ed25519::Keypair::from(secret));
    let peer_id = keypair.public().to_peer_id();
    let limits = cfg.relay_limits;
    let (upnp_on, relay_on, mdns_on) = (cfg.upnp, cfg.relay_server, cfg.mdns);
    let n = cfg.network;
    let mut swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
        .with_tokio()
        .with_tcp(tcp::Config::default(), noise_upgrade(n), yamux::Config::default)
        .map_err(|e| net(&e))?
        .with_quic()
        .with_relay_client(noise_upgrade(n), yamux::Config::default)
        .map_err(|e| net(&e))?
        .with_behaviour(|key, relay_client| {
            let id = key.public().to_peer_id();
            let mut kcfg = kad::Config::new(StreamProtocol::new(s3m_net::kad_protocol(n)));
            kcfg.set_record_filtering(kad::StoreInserts::FilterBoth);
            kcfg.set_publication_interval(None);
            kcfg.set_record_ttl(None);
            kcfg.set_max_packet_size(s3m_protocol::dht::MAX_KAD_MESSAGE);
            // Index par adresse IP publique (`network.decouverte-noeuds`).
            kcfg.set_provider_record_ttl(Some(crate::dht_directory::PROVIDER_TTL));
            kcfg.set_provider_publication_interval(Some(crate::dht_directory::PROVIDER_REPUBLISH));
            let mut kad = kad::Behaviour::with_config(id, crate::dht_guard::open_store(id), kcfg);
            kad.set_mode(Some(kad::Mode::Server));
            let relay_cfg = relay::Config {
                max_reservations: limits.max_reservations,
                max_circuit_duration: Duration::from_secs(limits.max_circuit_duration_s),
                max_circuit_bytes: limits.max_circuit_bytes,
                ..Default::default()
            };
            NodeBehaviour {
                kad,
                rr: request_response::Behaviour::new(
                    [(StreamProtocol::new(s3m_net::blocks_protocol(n)), ProtocolSupport::Full)],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(30)),
                ),
                identify: identify_behaviour(key, n),
                autonat: autonat::Behaviour::new(id, autonat::Config::default()),
                relay_server: Toggle::from(relay_on.then(|| relay::Behaviour::new(id, relay_cfg))),
                relay_client,
                dcutr: dcutr::Behaviour::new(id),
                mdns: Toggle::from(
                    mdns_on
                        .then(|| mdns::tokio::Behaviour::new(mdns::Config::default(), id).ok())
                        .flatten(),
                ),
                reach: request_response::json::Behaviour::new(
                    [(StreamProtocol::try_from_owned(s3m_net::reach_protocol(n)).expect("protocole valide"), ProtocolSupport::Full)],
                    request_response::Config::default().with_request_timeout(2 * reach6::TRY),
                ),
                doors: crate::doors::Doors::new(crate::doors::NODE),
            }
        })
        .map_err(|e| net(&e))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    // Machine sans IPv6 : l'écoute IPv4 suffit (`network.traversee-nat#ipv6`).
    let has_v4 = cfg.listen.iter().any(|a| matches!(a.iter().next(), Some(Protocol::Ip4(_))));
    let mut v6_listen = false;
    for a in &cfg.listen {
        let any_v6 = matches!(a.iter().next(), Some(Protocol::Ip6(v)) if v.is_unspecified());
        match swarm.listen_on(a.clone()) {
            Ok(_) => v6_listen |= matches!(a.iter().next(), Some(Protocol::Ip6(_))),
            Err(_) if any_v6 && has_v4 => continue,
            Err(e) => return Err(net(&e)),
        }
        if let Some(q) = quic_of(a) {
            let _ = swarm.listen_on(q);
        }
    }
    for a in &cfg.external {
        swarm.add_external_address(a.clone());
    }
    // Amorçage (`network.bootstrap#amorcage-noeud`) : rejoindre le réseau,
    // jamais une adresse de ce Nœud.
    for addr in &cfg.bootstrap {
        if let Some(Protocol::P2p(peer)) = addr.iter().last() {
            swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
            let _ = swarm.dial(new_port(addr.clone()));
        }
    }
    if !cfg.bootstrap.is_empty() {
        let _ = swarm.behaviour_mut().kad.bootstrap();
    }
    let nat = Arc::new(Mutex::new(NatState {
        status: "inconnu".into(),
        upnp: if upnp_on {
            "recherche de la box…".into()
        } else {
            "désactivé".into()
        },
        ipv6: if v6_listen { "aucune adresse IPv6 publique" } else { "désactivé" }.into(),
        published: cfg
            .external
            .iter()
            .filter(|a| cfg.assume_listen_public || is_public(a))
            .map(|a| with_self(a, peer_id))
            .collect(),
        allow_private: cfg.assume_listen_public,
        ..Default::default()
    }));
    let (dtx, drx) = mpsc::channel(64);
    let (btx, brx) = mpsc::channel(64);
    // UPnP : adresses externes ouvertes sur la box (`upnp.rs`).
    let (utx, urx) = mpsc::channel(16);
    if upnp_on {
        let ports: Vec<u16> = cfg
            .listen
            .iter()
            .filter_map(|a| {
                a.iter().find_map(|p| match p {
                    Protocol::Tcp(port) if port != 0 => Some(port),
                    _ => None,
                })
            })
            .collect();
        crate::upnp::spawn(ports, nat.clone(), utx);
    } else {
        drop(utx);
    }
    let mut dl = DhtLoop::new(peer_id, cfg.vdf, cfg.clock.clone());
    if let Some(path) = &cfg.records_file {
        let n = crate::dht_directory::load_records(
            swarm.behaviour_mut().kad.store_mut(),
            &mut dl.guard,
            path,
            (cfg.clock)(),
        );
        if n > 0 {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("annuaire : {n} entrée(s) rechargée(s) depuis le disque")));
        }
    }
    let records = cfg.records_file.clone().map(|p| (p, cfg.clock.clone()));
    // Entrées rechargées du disque : relues sur le réseau à la première
    // requête d'amorçage réussie, la plus récente l'emporte.
    if !cfg.bootstrap.is_empty() {
        dl.refresh_after_bootstrap();
    }
    let el = ExchangeLoop::new(peer_id, Some(cfg.service), cfg.clock);
    let declared = |v6: bool| {
        cfg.external.iter().any(|a| {
            matches!(a.iter().next(), Some(Protocol::Ip6(_))) == v6 && (cfg.assume_listen_public || is_public(a))
        })
    };
    let opts = RunOpts {
        static_relays: cfg.relays,
        force_relay: cfg.force_relay,
        assume_listen_public: cfg.assume_listen_public,
        upnp_addrs: urx,
        records,
        network: n,
        declared: declared(false),
        ask_v6: v6_listen && !declared(true),
    };
    if declared(true) {
        nat.lock().unwrap().ipv6 = "adresse IPv6 paramétrée".into();
    }
    tokio::spawn(run(swarm, drx, brx, dl, el, nat.clone(), opts));
    Ok(NodeNet {
        dht: DhtNode::from_parts(peer_id, dtx),
        blocks: BlockServer::from_parts(peer_id, btx),
        nat,
    })
}

/// Publie ou retire une adresse IPv6 selon l'essai.
fn apply_v6(
    swarm: &mut Swarm<NodeBehaviour>,
    nat: &Mutex<NatState>,
    me: PeerId,
    changes: impl IntoIterator<Item = Change>,
) {
    for c in changes {
        match c {
            Change::Publish(a) => {
                nat.lock().unwrap().add_published(with_self(&a, me));
                swarm.add_external_address(a);
            }
            Change::Withdraw(a) => {
                let s = with_self(&a, me);
                nat.lock().unwrap().published.retain(|b| *b != s);
                swarm.remove_external_address(&a);
            }
        }
    }
}

struct RunOpts {
    static_relays: Vec<Multiaddr>,
    force_relay: bool,
    assume_listen_public: bool,
    /// Adresses externes ouvertes sur la box (`upnp.rs`).
    upnp_addrs: mpsc::Receiver<Multiaddr>,
    /// Fichier des entrées de l'annuaire, sauvegardé toutes les minutes.
    records: Option<(std::path::PathBuf, Arc<dyn Fn() -> u64 + Send + Sync>)>,
    network: Network,
    /// Adresse IPv4 publique paramétrée : prioritaire, l'adresse UPnP n'est
    /// alors pas publiée.
    declared: bool,
    /// Faire vérifier les adresses IPv6 de la machine (aucune paramétrée).
    ask_v6: bool,
}

async fn run(
    mut swarm: Swarm<NodeBehaviour>,
    mut drx: mpsc::Receiver<DhtCommand>,
    mut brx: mpsc::Receiver<BlockCmd>,
    mut dl: DhtLoop,
    mut el: ExchangeLoop,
    nat: Arc<Mutex<NatState>>,
    opts: RunOpts,
) {
    let RunOpts {
        static_relays,
        force_relay,
        assume_listen_public,
        upnp_addrs: mut urx,
        records,
        network,
        declared,
        ask_v6,
    } = opts;
    // Joignabilité IPv6 (`reach6.rs`) : adresses écoutées, pairs capables de
    // faire l'essai, essais en cours pour d'autres.
    let mut v6_listened: Vec<Multiaddr> = Vec::new();
    let mut asker = Asker::default();
    let mut judge = Judge::default();
    let mut helpers: HashSet<PeerId> = HashSet::new();
    let mut trying: HashMap<ConnectionId, (ResponseChannel<ReachResponse>, std::time::Instant)> = HashMap::new();
    // Joint en IPv4 selon AutoNAT : aucun relais nécessaire.
    let mut v4_public = false;
    // Réponses servies hors de cette boucle (`ExchangeLoop::on_done`).
    let mut done = el.take_done();
    // Pairs identifiés sur ce réseau, en attente d'Identify, refusés.
    let mut identified: HashSet<PeerId> = HashSet::new();
    let mut awaiting: HashMap<PeerId, std::time::Instant> = HashMap::new();
    let mut refused: HashSet<PeerId> = HashSet::new();
    let mut ident_tick = tokio::time::interval(Duration::from_secs(2));
    let mut save_tick = tokio::time::interval(Duration::from_secs(60));
    let me = *swarm.local_peer_id();
    // Pairs capables de relayer, avec leurs adresses (Identify).
    let mut relay_capable: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    let mut relays_requested: HashSet<PeerId> = HashSet::new();
    // Relais choisis, en attente de connexion avant la réservation.
    let mut relays_pending: HashMap<PeerId, Multiaddr> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(20));
    let mut private = false;
    let mut read_tick = tokio::time::interval(crate::dht_directory::READ_TICK);
    loop {
        tokio::select! {
            _ = read_tick.tick(), if dl.reading() => dl.on_tick(&mut swarm.behaviour_mut().kad),
            cmd = drx.recv() => match cmd {
                None => return,
                Some(c) => {
                    let listen = first_direct(&swarm);
                    // Même connexion directe qu'au démarrage (`start`).
                    if let DhtCommand::AddPeers(addrs) = &c {
                        for a in addrs {
                            let _ = swarm.dial(new_port(a.clone()));
                        }
                    }
                    dl.on_cmd(&mut swarm.behaviour_mut().kad, listen, c);
                }
            },
            cmd = brx.recv() => match cmd {
                None => return,
                Some(c) => el.on_cmd(&mut swarm, c),
            },
            Some(d) = done.recv() => el.on_done(&mut swarm, d),
            Some(a) = urx.recv() => {
                // Adresse de la box ouverte par UPnP : publiée à défaut
                // d'adresse publique paramétrée.
                if !declared && (assume_listen_public || is_public(&a)) {
                    nat.lock().unwrap().add_published(with_self(&a, me));
                }
                swarm.add_external_address(a);
            }
            _ = save_tick.tick(), if records.is_some() => {
                if let Some((path, clock)) = &records {
                    crate::dht_directory::save_records(swarm.behaviour_mut().kad.store_mut(), &mut dl.guard, path, clock());
                }
            }
            _ = ident_tick.tick() => {
                // Aucun Identify du même réseau dans le délai : fermée.
                let late: Vec<PeerId> = awaiting
                    .iter()
                    .filter(|(_, at)| at.elapsed() >= IDENTIFY_DEADLINE)
                    .map(|(p, _)| *p)
                    .collect();
                for p in late {
                    awaiting.remove(&p);
                    let _ = swarm.disconnect_peer_id(p);
                }
                // Essais faits pour d'autres : délai dépassé.
                let over: Vec<ConnectionId> = trying
                    .iter()
                    .filter(|(_, (_, at))| at.elapsed() >= reach6::TRY)
                    .map(|(c, _)| *c)
                    .collect();
                for c in over {
                    if let Some((ch, _)) = trying.remove(&c) {
                        let _ = swarm.behaviour_mut().reach.send_response(ch, ReachResponse { result: Verdict::Failed });
                    }
                }
                if ask_v6 {
                    let now = std::time::Instant::now();
                    let ready: Vec<PeerId> = helpers.iter().filter(|p| swarm.is_connected(p)).copied().collect();
                    if let Some((peer, addr)) = asker.next(&ready, now) {
                        swarm.behaviour_mut().reach.send_request(&peer, ReachRequest { addr: addr.to_string() });
                    }
                    nat.lock().unwrap().ipv6 = asker.summary().into();
                }
            }
            _ = tick.tick() => {
                if ask_v6 && !v6_listened.is_empty() {
                    let c = reach6::candidates(&v6_listened, &reach6::system_flags(), assume_listen_public);
                    let gone = asker.set(c, std::time::Instant::now());
                    apply_v6(&mut swarm, &nat, me, gone);
                }
                // Derrière un NAT (ou forcé), ou joignable en IPv6 seulement :
                // réservations chez des relais.
                let (active, only_ipv6) = {
                    let n = nat.lock().unwrap();
                    (n.relays(), n.only_ipv6())
                };
                if (private || force_relay || only_ipv6 && !v4_public) && active < TARGET_RELAYS && relays_requested.len() < TARGET_RELAYS + 2 {
                    let mut candidates: Vec<Multiaddr> = static_relays.clone();
                    let families = s3m_net::Families::of_this_machine();
                    for (peer, addrs) in &relay_capable {
                        if relays_requested.contains(peer) {
                            continue;
                        }
                        let mut addrs = addrs.clone();
                        families.usable_first(&mut addrs);
                        let best = addrs.iter().find(|a| is_public(a) && !a.iter().any(|p| matches!(p, Protocol::P2pCircuit)))
                            .or_else(|| addrs.iter().find(|a| !a.iter().any(|p| matches!(p, Protocol::P2pCircuit) )));
                        if let Some(a) = best {
                            candidates.push(a.clone().with(Protocol::P2p(*peer)));
                        }
                    }
                    for c in candidates {
                        let Some(Protocol::P2p(peer)) = c.iter().last() else { continue };
                        if peer == me || !relays_requested.insert(peer) {
                            continue;
                        }
                        if swarm.is_connected(&peer) {
                            let _ = swarm.listen_on(c.with(Protocol::P2pCircuit));
                        } else {
                            relays_pending.insert(peer, c.clone());
                            let _ = swarm.dial(new_port(c));
                        }
                        if relays_requested.len() >= TARGET_RELAYS + active {
                            break;
                        }
                    }
                }
            },
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                    if refused.contains(&peer_id) {
                        let _ = swarm.disconnect_peer_id(peer_id);
                        continue;
                    }
                    if !identified.contains(&peer_id) {
                        awaiting.entry(peer_id).or_insert_with(std::time::Instant::now);
                    }
                    el.on_connected(&mut swarm, peer_id, endpoint.get_remote_address());
                    // Essai demandé par ce pair : son adresse répond.
                    if let Some((ch, _)) = trying.remove(&connection_id) {
                        let _ = swarm.behaviour_mut().reach.send_response(ch, ReachResponse { result: Verdict::Ok });
                    }
                    if let ConnectedPoint::Listener { send_back_addr, .. } = &endpoint {
                        if reach6::ip6_of(send_back_addr).is_some() {
                            let c = asker.on_inbound(&peer_id, std::time::Instant::now());
                            apply_v6(&mut swarm, &nat, me, c);
                        }
                    }
                    if let Some(c) = relays_pending.remove(&peer_id) {
                        let _ = swarm.listen_on(c.with(Protocol::P2pCircuit));
                    }
                }
                // Rien n'est gardé d'un pair parti : une identité est gratuite.
                SwarmEvent::ConnectionClosed { peer_id, num_established: 0, .. } => {
                    el.on_gone(&peer_id);
                    identified.remove(&peer_id);
                    awaiting.remove(&peer_id);
                    helpers.remove(&peer_id);
                }
                // Essai fait pour un autre Nœud : son échec ne dit rien de nos
                // échanges avec lui.
                SwarmEvent::OutgoingConnectionError { connection_id, .. } if trying.contains_key(&connection_id) => {
                    if let Some((ch, _)) = trying.remove(&connection_id) {
                        let _ = swarm.behaviour_mut().reach.send_response(ch, ReachResponse { result: Verdict::Failed });
                    }
                }
                SwarmEvent::OutgoingConnectionError { peer_id: Some(p), error, .. } => {
                    el.on_dial_error(p, error.to_string());
                    if relays_pending.remove(&p).is_some() {
                        relays_requested.remove(&p); // nouvel essai au prochain tour
                    }
                }
                SwarmEvent::NewListenAddr { address, .. } => {
                    let circuit = address.iter().any(|p| matches!(p, Protocol::P2pCircuit));
                    {
                        let mut n = nat.lock().unwrap();
                        if circuit {
                            let twin = address
                                .iter()
                                .find_map(|p| match p {
                                    Protocol::P2p(r) => relay_capable.get(&r),
                                    _ => None,
                                })
                                .and_then(|known| other_family(&address, known, |a| assume_listen_public || is_public(a)));
                            for a in [Some(address.clone()), twin].into_iter().flatten() {
                                let a = with_self(&a, me);
                                if !n.relayed.contains(&a) {
                                    n.relayed.push(a);
                                }
                            }
                        } else {
                            if reach6::ip6_of(&address).is_some() {
                                v6_listened.push(address.clone());
                            }
                            n.listen.push(address.to_string());
                            if is_lan(&address) {
                                n.lan.push(with_self(&address, me));
                            }
                        }
                    }
                    if ask_v6 && reach6::ip6_of(&address).is_some() {
                        let c = reach6::candidates(&v6_listened, &reach6::system_flags(), assume_listen_public);
                        let gone = asker.set(c, std::time::Instant::now());
                        apply_v6(&mut swarm, &nat, me, gone);
                    }
                    // Écoute directe sur une adresse publique : joignable tel
                    // quel (diagnostic) ; publiée seulement en essai local.
                    if !circuit && (assume_listen_public || is_public(&address)) {
                        // IPv6 : seulement une fois vérifiée, en essai aussi.
                        let v6 = ask_v6 && reach6::ip6_of(&address).is_some();
                        if assume_listen_public && !v6 {
                            nat.lock().unwrap().add_published(with_self(&address, me));
                        }
                        swarm.add_external_address(address);
                    }
                }
                SwarmEvent::ListenerClosed { addresses, reason: Err(e), .. } => {
                    if addresses.iter().any(|a| a.iter().any(|p| matches!(p, Protocol::P2pCircuit))) || addresses.is_empty() {
                        nat.lock().unwrap().relay_error = Some(e.to_string());
                    }
                }
                SwarmEvent::ListenerError { error, .. } => {
                    nat.lock().unwrap().relay_error = Some(error.to_string());
                }
                SwarmEvent::ExpiredListenAddr { address, .. } => {
                    let s = with_self(&address, me);
                    v6_listened.retain(|a| *a != address);
                    // Adresse IPv6 disparue de la machine : plus annoncée.
                    if ask_v6 && reach6::ip6_of(&address).is_some() {
                        let c = reach6::candidates(&v6_listened, &reach6::system_flags(), assume_listen_public);
                        let gone = asker.set(c, std::time::Instant::now());
                        apply_v6(&mut swarm, &nat, me, gone);
                    }
                    let mut n = nat.lock().unwrap();
                    // Relais perdu : ses deux adresses.
                    if let Some(r) = relay_of(&s) {
                        n.relayed.retain(|a| relay_of(a).as_ref() != Some(&r));
                    }
                    n.lan.retain(|a| *a != s);
                    n.listen.retain(|a| *a != address.to_string());
                }
                SwarmEvent::ExternalAddrConfirmed { address } => {
                    let s = with_self(&address, me);
                    let mut n = nat.lock().unwrap();
                    if !n.external.contains(&s) {
                        n.external.push(s);
                    }
                }
                SwarmEvent::ExternalAddrExpired { address } => {
                    let s = with_self(&address, me);
                    nat.lock().unwrap().external.retain(|a| *a != s);
                }
                SwarmEvent::Behaviour(ev) => match ev {
                    NodeBehaviourEvent::Kad(e) => dl.on_event(&mut swarm.behaviour_mut().kad, e, &|p| el.ip_of(p)),
                    NodeBehaviourEvent::Rr(e) => el.on_event(&mut swarm, e),
                    NodeBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. }) => {
                        // Réseau du pair (`network.reseaux`) : l'autre réseau
                        // est refusé aussitôt.
                        if info.protocol_version != s3m_net::identify_protocol(network) {
                            awaiting.remove(&peer_id);
                            if s3m_net::is_foreign_identify(&info.protocol_version, network) {
                                if refused.len() >= MAX_REMEMBERED {
                                    refused.clear();
                                }
                                refused.insert(peer_id);
                            }
                            let _ = swarm.disconnect_peer_id(peer_id);
                            continue;
                        }
                        awaiting.remove(&peer_id);
                        identified.insert(peer_id);
                        // Table de routage : adresses publiques seulement
                        // (découverte de proche en proche sans adresse de
                        // réseau local).
                        if info.protocols.iter().any(|p| p.as_ref() == s3m_net::kad_protocol(network)) {
                            for a in info
                                .listen_addrs
                                .iter()
                                .filter(|a| assume_listen_public || is_public(a))
                            {
                                swarm.behaviour_mut().kad.add_address(&peer_id, a.clone());
                            }
                        }
                        // Peut vérifier nos adresses IPv6 : il en a une lui-même.
                        if info.protocols.iter().any(|p| p.as_ref() == s3m_net::reach_protocol(network))
                            && info.listen_addrs.iter().any(|a| {
                                reach6::ip6_of(a).is_some() && (assume_listen_public || is_public(a))
                            })
                        {
                            helpers.insert(peer_id);
                        } else {
                            helpers.remove(&peer_id);
                        }
                        let room = relay_capable.len() < MAX_REMEMBERED || relay_capable.contains_key(&peer_id);
                        if room && info.protocols.iter().any(|p| p.as_ref() == RELAY_HOP) {
                            relay_capable.insert(peer_id, info.listen_addrs.clone());
                        }
                        // Adresse vue par un pair distant : adresse publique
                        // de la box, à défaut d'UPnP.
                        if let Some(Protocol::Ip4(v)) = info.observed_addr.iter().next() {
                            if is_public_ip(&std::net::IpAddr::V4(v)) {
                                nat.lock().unwrap().public_ip.get_or_insert(v.to_string());
                            }
                        }
                    }
                    NodeBehaviourEvent::Autonat(autonat::Event::StatusChanged { new, .. }) => {
                        let mut n = nat.lock().unwrap();
                        match new {
                            // Joint par la famille de la connexion : IPv6
                            // seulement ne dit rien de l'IPv4.
                            autonat::NatStatus::Public(a) => {
                                n.status = "public".into();
                                v4_public = reach6::ip6_of(&a).is_none();
                                private = false;
                            }
                            autonat::NatStatus::Private => {
                                n.status = "derrière un NAT".into();
                                v4_public = false;
                                private = true;
                            }
                            autonat::NatStatus::Unknown => n.status = "inconnu".into(),
                        }
                    }
                    NodeBehaviourEvent::RelayClient(relay::client::Event::ReservationReqAccepted { relay_peer_id, .. }) => {
                        nat.lock().unwrap().relay_error = None;
                        let _ = relay_peer_id;
                    }
                    NodeBehaviourEvent::RelayServer(relay::Event::CircuitReqAccepted { .. }) => {
                        nat.lock().unwrap().relay_circuits_served += 1;
                    }
                    NodeBehaviourEvent::Reach(request_response::Event::Message { peer, message, .. }) => match message {
                        request_response::Message::Request { request, channel, .. } => {
                            let now = std::time::Instant::now();
                            let able = v6_listened.iter().any(|a| assume_listen_public || is_public(a));
                            let ok = able && identified.contains(&peer);
                            match ok.then(|| judge.admit(&peer, &request.addr, assume_listen_public, now)).flatten() {
                                Some(a) => {
                                    let opts = DialOpts::peer_id(peer)
                                        .addresses(vec![a])
                                        .condition(PeerCondition::Always)
                                        .allocate_new_port()
                                        .build();
                                    let id = opts.connection_id();
                                    match swarm.dial(opts) {
                                        Ok(()) => {
                                            trying.insert(id, (channel, now));
                                        }
                                        Err(_) => {
                                            let r = ReachResponse { result: Verdict::Failed };
                                            let _ = swarm.behaviour_mut().reach.send_response(channel, r);
                                        }
                                    }
                                }
                                None => {
                                    let r = ReachResponse { result: Verdict::Refused };
                                    let _ = swarm.behaviour_mut().reach.send_response(channel, r);
                                }
                            }
                        }
                        request_response::Message::Response { response, .. } => {
                            let c = asker.on_reply(&peer, Some(response.result), std::time::Instant::now());
                            apply_v6(&mut swarm, &nat, me, c);
                        }
                    },
                    NodeBehaviourEvent::Reach(request_response::Event::OutboundFailure { peer, .. }) => {
                        let c = asker.on_reply(&peer, None, std::time::Instant::now());
                        apply_v6(&mut swarm, &nat, me, c);
                    }
                    // Nœuds du réseau local : jamais dans la table de routage.
                    NodeBehaviourEvent::Mdns(_) => {}
                    NodeBehaviourEvent::Dcutr(e) => {
                        let mut n = nat.lock().unwrap();
                        if e.result.is_ok() {
                            n.hole_punch_ok += 1;
                        } else {
                            n.hole_punch_failed += 1;
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }
}
