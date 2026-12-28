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
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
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
use crate::exchange::{
    BlockServer, Cmd as BlockCmd, ExchangeLoop, FrameCodec, NodeService, RrHost,
};

/// Délai laissé à un pair pour présenter l'Identify du même réseau.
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
    /// Adresses externes déclarées (`public_ip` de la configuration) :
    /// publiées si publiques.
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
    /// Adresses externes confirmées (avec `/p2p/<soi>`) : diagnostic et
    /// carte, jamais publiées (une adresse observée par un pair peut être
    /// celle d'un réseau local).
    pub external: Vec<String>,
    /// Adresses directes publiables (avec `/p2p/<soi>`) : `public_ip`
    /// déclarée, sinon adresse de la box et port ouverts par UPnP.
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
    /// publiables (TCP puis QUIC), puis via relais d'adresse publique.
    /// Jamais d'adresse de réseau local.
    pub fn announced(&self) -> Vec<String> {
        let mut direct: Vec<String> = self
            .published
            .iter()
            .filter(|a| self.publishable(a))
            .cloned()
            .collect();
        direct.sort_by_key(|a| a.contains("/quic"));
        direct.extend(self.relayed.iter().filter(|a| self.publishable(a)).cloned());
        let mut seen = std::collections::HashSet::new();
        direct.retain(|a| seen.insert(a.clone()));
        direct
    }

    /// Adresse TCP directe confirmée `(ip, port)` (diagnostic, carte).
    pub fn direct_tcp(&self) -> Option<(String, u16)> {
        self.external.iter().find_map(|a| tcp_of(a))
    }

    /// Adresse TCP directe publiable `(ip, port)` : `ip`/`port` de l'entrée
    /// Node.
    pub fn published_tcp(&self) -> Option<(String, u16)> {
        self.published
            .iter()
            .filter(|a| self.publishable(a))
            .find_map(|a| tcp_of(a))
    }

    fn add_published(&mut self, a: String) {
        if !self.published.contains(&a) {
            self.published.push(a);
        }
    }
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

#[derive(NetworkBehaviour)]
pub(crate) struct NodeBehaviour {
    kad: kad::Behaviour<MemoryStore>,
    rr: request_response::Behaviour<FrameCodec>,
    identify: identify::Behaviour,
    autonat: autonat::Behaviour,
    relay_server: Toggle<relay::Behaviour>,
    relay_client: relay::client::Behaviour,
    dcutr: dcutr::Behaviour,
    mdns: Toggle<mdns::tokio::Behaviour>,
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
    sw.listeners()
        .find(|a| {
            !a.iter()
                .any(|p| matches!(p, Protocol::P2pCircuit | Protocol::Udp(_)))
        })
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

/// Adresse publiquement routable : hors réseaux privés, boucle locale,
/// lien local, adresses partagées (CGNAT 100.64.0.0/10) et IPv6 locales.
pub fn is_public(a: &Multiaddr) -> bool {
    a.iter().all(|p| match p {
        Protocol::Ip4(v) => is_public_ip(&std::net::IpAddr::V4(v)),
        Protocol::Ip6(v) => is_public_ip(&std::net::IpAddr::V6(v)),
        _ => true,
    })
}

/// Adresse IP publiquement routable (voir [`is_public`]).
pub fn is_public_ip(ip: &std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v) => {
            let s = v.segments()[0];
            !(v.is_loopback()
                || v.is_unspecified()
                || (s & 0xfe00) == 0xfc00
                || (s & 0xffc0) == 0xfe80)
        }
    }
}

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
            let mut kad = kad::Behaviour::with_config(id, MemoryStore::new(id), kcfg);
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
            }
        })
        .map_err(|e| net(&e))?
        .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();
    for a in &cfg.listen {
        swarm.listen_on(a.clone()).map_err(|e| net(&e))?;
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
    if let Some(path) = &cfg.records_file {
        let n = crate::dht_directory::load_records(
            swarm.behaviour_mut().kad.store_mut(),
            path,
            (cfg.clock)(),
        );
        if n > 0 {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("annuaire : {n} entrée(s) rechargée(s) depuis le disque")));
        }
    }
    let records = cfg.records_file.clone().map(|p| (p, cfg.clock.clone()));
    let mut dl = DhtLoop::new(cfg.vdf, cfg.clock.clone());
    // Entrées rechargées du disque : relues sur le réseau à la première
    // requête d'amorçage réussie, la plus récente l'emporte.
    if !cfg.bootstrap.is_empty() {
        dl.refresh_after_bootstrap();
    }
    let el = ExchangeLoop::new(peer_id, Some(cfg.service), cfg.clock);
    let opts = RunOpts {
        static_relays: cfg.relays,
        force_relay: cfg.force_relay,
        assume_listen_public: cfg.assume_listen_public,
        upnp_addrs: urx,
        records,
        network: n,
        declared: cfg.external.iter().any(|a| cfg.assume_listen_public || is_public(a)),
    };
    tokio::spawn(run(swarm, drx, brx, dl, el, nat.clone(), opts));
    Ok(NodeNet {
        dht: DhtNode::from_parts(peer_id, dtx),
        blocks: BlockServer::from_parts(peer_id, btx),
        nat,
    })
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
    /// Adresse publique paramétrée : prioritaire, l'adresse UPnP n'est
    /// alors pas publiée.
    declared: bool,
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
    } = opts;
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
    loop {
        tokio::select! {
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
                    crate::dht_directory::save_records(swarm.behaviour_mut().kad.store_mut(), path, clock());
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
            }
            _ = tick.tick() => {
                // Derrière un NAT (ou forcé) : réservations chez des relais.
                let active = nat.lock().unwrap().relayed.len();
                if (private || force_relay) && active < TARGET_RELAYS && relays_requested.len() < TARGET_RELAYS + 2 {
                    let mut candidates: Vec<Multiaddr> = static_relays.clone();
                    for (peer, addrs) in &relay_capable {
                        if relays_requested.contains(peer) {
                            continue;
                        }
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
                SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                    if refused.contains(&peer_id) {
                        let _ = swarm.disconnect_peer_id(peer_id);
                        continue;
                    }
                    if !identified.contains(&peer_id) {
                        awaiting.entry(peer_id).or_insert_with(std::time::Instant::now);
                    }
                    el.on_connected(&mut swarm, peer_id, endpoint.get_remote_address());
                    if let Some(c) = relays_pending.remove(&peer_id) {
                        let _ = swarm.listen_on(c.with(Protocol::P2pCircuit));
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
                            n.relayed.push(with_self(&address, me));
                        } else {
                            n.listen.push(address.to_string());
                            if is_lan(&address) {
                                n.lan.push(with_self(&address, me));
                            }
                        }
                    }
                    // Écoute directe sur une adresse publique : joignable tel
                    // quel (diagnostic) ; publiée seulement en essai local.
                    if !circuit && (assume_listen_public || is_public(&address)) {
                        if assume_listen_public {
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
                    let mut n = nat.lock().unwrap();
                    n.relayed.retain(|a| *a != s);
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
                    NodeBehaviourEvent::Kad(e) => dl.on_event(&mut swarm.behaviour_mut().kad, e),
                    NodeBehaviourEvent::Rr(e) => el.on_event(&mut swarm, e),
                    NodeBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. }) => {
                        // Réseau du pair (`network.reseaux`) : l'autre réseau
                        // est refusé aussitôt.
                        if info.protocol_version != s3m_net::identify_protocol(network) {
                            awaiting.remove(&peer_id);
                            if s3m_net::is_foreign_identify(&info.protocol_version, network) {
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
                        if info.protocols.iter().any(|p| p.as_ref() == RELAY_HOP) {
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
                            autonat::NatStatus::Public(_) => {
                                n.status = "public".into();
                                private = false;
                            }
                            autonat::NatStatus::Private => {
                                n.status = "derrière un NAT".into();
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
