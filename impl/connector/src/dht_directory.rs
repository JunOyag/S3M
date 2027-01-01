//! Adaptateur Kademlia du Connecteur — id `network.dht-directory`, component
//! `connector` (spec V3). Réf. spec : docs/01-network-dht/dht-directory.md.
//!
//! - **Client uniquement** : aucune adresse d'écoute (« le Connecteur
//!   n'accepte aucune connexion entrante »), mode Kademlia `Client` — il ne
//!   stocke ni ne sert d'enregistrement pour les autres.
//! - **Identité libp2p éphémère**, tirée au hasard à chaque démarrage :
//!   le `PeerId` ne révèle jamais `pub_user`.
//! - Connexions sortantes vers les Nœuds d'amorçage (TCP + Noise + Yamux).
//! - Toute entrée lue ou publiée est vérifiée par
//!   `s3m_protocol::dht::accept_record`, la règle du Nœud.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::StreamExt;
use libp2p::kad::store::{MemoryStore, RecordStore};
use libp2p::kad::{self, GetRecordOk, QueryResult, Quorum, Record, RecordKey};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identity, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm};
use s3m_core::vdf::VdfProof;
use s3m_core::CoreError;
use s3m_protocol::dht::{accept_record, DhtError, Reading};
use tokio::sync::{mpsc, oneshot};

// Protocole Kademlia : `s3m_protocol::network::kad_protocol` (`network.reseaux`).

/// Vérificateur VDF partagé (`chiavdf` en production).
pub type SharedVdfVerifier =
    Arc<dyn Fn(&[u8; 33], &VdfProof) -> Result<bool, CoreError> + Send + Sync>;

/// Vérificateur de production : `chiavdf` (feature `vdf` de `impl/core`).
pub fn chiavdf_verifier() -> SharedVdfVerifier {
    Arc::new(s3m_core::vdf::verify_identity_proof)
}

/// Horloge Unix (secondes), injectable pour les tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Horloge système.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

/// Configuration du client DHT.
pub struct DhtClientConfig {
    /// Nœuds d'amorçage `/ip4/…/tcp/…/p2p/<PeerId>` (au moins un).
    pub bootstrap: Vec<Multiaddr>,
    pub vdf: SharedVdfVerifier,
    pub clock: Clock,
}

/// Erreurs du client.
#[derive(Debug, thiserror::Error)]
pub enum DhtClientError {
    #[error("entrée rejetée : {0}")]
    Rejected(#[from] DhtError),
    #[error("réseau : {0}")]
    Network(String),
    #[error("aucun Nœud d'amorçage configuré")]
    NoBootstrap,
    #[error("client arrêté")]
    Stopped,
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    kad: kad::Behaviour<MemoryStore>,
    /// Identify du réseau : sans lui, le Nœud ferme la connexion.
    identify: libp2p::identify::Behaviour,
}

enum Command {
    Put(
        Vec<u8>,
        Vec<u8>,
        oneshot::Sender<Result<(), DhtClientError>>,
    ),
    Get(Vec<u8>, oneshot::Sender<Option<Vec<u8>>>),
    Listeners(oneshot::Sender<usize>),
    Closest(Vec<u8>, oneshot::Sender<Vec<PeerId>>),
    /// Seuls les pairs les plus proches (distance XOR), dans l'ordre.
    Nearest(Vec<u8>, oneshot::Sender<Vec<PeerId>>),
    /// Fournisseurs déclarés d'une clé (index par IP publique).
    Providers(Vec<u8>, oneshot::Sender<Vec<PeerId>>),
    AddPeers(Vec<Multiaddr>),
    Known(oneshot::Sender<Vec<Multiaddr>>),
    /// Nombre de pairs de l'annuaire connectés.
    Connected(oneshot::Sender<usize>),
}

type PendingGets = HashMap<kad::QueryId, PendingGet>;

/// Attente d'une réponse du réseau quand une copie locale existe.
const LOCAL_FALLBACK: Duration = Duration::from_secs(5);

/// Lecture en cours.
struct PendingGet {
    reading: Reading,
    reply: oneshot::Sender<Option<Vec<u8>>>,
    /// Entrée publiée par cette session, rendue si le réseau n'en a aucune.
    local: Option<Vec<u8>>,
    since: Instant,
}

impl PendingGet {
    /// Rend la plus récente des entrées, celle de cette session comprise.
    fn end(mut self, now: u64, vdf: &SharedVdfVerifier) {
        if let Some(l) = self.local.take() {
            self.reading.offer(&l, now, &|id, p| vdf(id, p));
        }
        let _ = self.reply.send(self.reading.best());
    }
}
type PendingPuts = HashMap<kad::QueryId, oneshot::Sender<Result<(), DhtClientError>>>;

/// Poignée sur le client DHT.
#[derive(Clone)]
pub struct DhtClient {
    peer_id: PeerId,
    tx: mpsc::Sender<Command>,
    /// Adresse IP publique du Connecteur vue par les pairs (Identify).
    observed: std::sync::Arc<std::sync::Mutex<Option<std::net::IpAddr>>>,
}

impl DhtClient {
    /// Démarre le client : identité éphémère, connexions aux Nœuds
    /// d'amorçage, boucle réseau.
    pub async fn start(config: DhtClientConfig) -> Result<Self, DhtClientError> {
        if config.bootstrap.is_empty() {
            return Err(DhtClientError::NoBootstrap);
        }
        Self::start_without_peers(config).await
    }

    /// Comme [`Self::start`], points d'entrée ajoutés plus tard
    /// ([`Self::add_peers`]) : Nœuds d'amorçage tous désignés par un nom
    /// (`network.bootstrap#noms`).
    pub async fn start_without_peers(config: DhtClientConfig) -> Result<Self, DhtClientError> {
        let net = |e: &dyn std::fmt::Display| DhtClientError::Network(e.to_string());
        let mut seed = [0u8; 32];
        getrandom::getrandom(&mut seed).map_err(|e| net(&e))?;
        let secret = identity::ed25519::SecretKey::try_from_bytes(seed).map_err(|e| net(&e))?;
        let keypair = identity::Keypair::from(identity::ed25519::Keypair::from(secret));
        let peer_id = keypair.public().to_peer_id();
        let n = s3m_protocol::network::current();
        let mut swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                crate::exchange::noise_upgrade(n),
                yamux::Config::default,
            )
            .map_err(|e| net(&e))?
            .with_behaviour(|key| {
                let id = key.public().to_peer_id();
                let mut cfg =
                    kad::Config::new(StreamProtocol::new(s3m_protocol::network::kad_protocol(n)));
                cfg.set_record_filtering(kad::StoreInserts::FilterBoth);
                cfg.set_publication_interval(None);
                cfg.set_record_ttl(None);
                cfg.set_max_packet_size(s3m_protocol::dht::MAX_KAD_MESSAGE);
                let mut kad = kad::Behaviour::with_config(id, MemoryStore::new(id), cfg);
                kad.set_mode(Some(kad::Mode::Client));
                Behaviour {
                    kad,
                    identify: crate::exchange::identify_behaviour(key, n),
                }
            })
            .map_err(|e| net(&e))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        for addr in &config.bootstrap {
            if let Some(Protocol::P2p(peer)) = addr.iter().last() {
                swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
            }
        }
        let _ = swarm.behaviour_mut().kad.bootstrap();
        let (tx, rx) = mpsc::channel(64);
        let observed = std::sync::Arc::new(std::sync::Mutex::new(None));
        tokio::spawn(run(observed.clone(), swarm, rx, config.vdf, config.clock));
        Ok(Self { peer_id, tx, observed })
    }

    /// `PeerId` éphémère de la session.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Nombre d'adresses d'écoute (toujours 0 : client uniquement).
    pub async fn listener_count(&self) -> Result<usize, DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Listeners(tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)
    }

    /// Publie une enveloppe sous `key`, après vérification locale.
    pub async fn put(&self, key: Vec<u8>, envelope: Vec<u8>) -> Result<(), DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Put(key, envelope, tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)?
    }

    /// Pairs (Nœuds) les plus proches de `key` au sens Kademlia, complétés
    /// par la table de routage.
    pub async fn closest_peers(&self, key: Vec<u8>) -> Result<Vec<PeerId>, DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Closest(key, tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)
    }

    /// Ajoute des points d'entrée (`/…/p2p/<PeerId>`) et relance
    /// l'amorçage : Nœuds vus auparavant ou trouvés sur le réseau local,
    /// quand le seul Nœud d'amorçage configuré est injoignable.
    pub async fn add_peers(&self, addrs: Vec<Multiaddr>) -> Result<(), DhtClientError> {
        self.tx
            .send(Command::AddPeers(addrs))
            .await
            .map_err(|_| DhtClientError::Stopped)
    }

    /// Nombre de pairs de l'annuaire connectés à cet instant.
    pub async fn connected_peers(&self) -> Result<usize, DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Connected(tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)
    }

    /// Adresses des Nœuds de la table de routage (`/…/p2p/<PeerId>`).
    pub async fn known_peers(&self) -> Result<Vec<Multiaddr>, DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Known(tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)
    }

    /// Les pairs (Nœuds) les plus proches de `key` au sens XOR, au plus 20,
    /// du plus proche au plus lointain (`network.decouverte-noeuds#proches`).
    pub async fn nearest(&self, key: Vec<u8>) -> Result<Vec<PeerId>, DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Nearest(key, tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)
    }

    /// Nœuds déclarés fournisseurs de `key` (`network.decouverte-noeuds#meme-ip`) :
    /// déclarations non signées, à vérifier par l'entrée Node.
    pub async fn providers(&self, key: Vec<u8>) -> Result<Vec<PeerId>, DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Providers(key, tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)
    }

    /// Adresse IPv4 publique de ce Connecteur vue par un pair (Identify), si
    /// elle est publique.
    pub fn observed_ip(&self) -> Option<std::net::IpAddr> {
        *self.observed.lock().unwrap()
    }

    /// Lit sur le réseau la plus récente des enveloppes valides publiées sous
    /// `key` ([`Reading`]). Celle que cette session a publiée ne répond pas
    /// seule : un autre appareil a pu la remplacer depuis.
    pub async fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>, DhtClientError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Get(key, tx))
            .await
            .map_err(|_| DhtClientError::Stopped)?;
        rx.await.map_err(|_| DhtClientError::Stopped)
    }
}

async fn run(
    observed: std::sync::Arc<std::sync::Mutex<Option<std::net::IpAddr>>>,
    mut swarm: Swarm<Behaviour>,
    mut rx: mpsc::Receiver<Command>,
    vdf: SharedVdfVerifier,
    clock: Clock,
) {
    let mut gets: PendingGets = HashMap::new();
    let mut puts: PendingPuts = HashMap::new();
    let mut closest: HashMap<kad::QueryId, oneshot::Sender<Vec<PeerId>>> = HashMap::new();
    let mut nearest: HashMap<kad::QueryId, oneshot::Sender<Vec<PeerId>>> = HashMap::new();
    let mut providers: HashMap<kad::QueryId, (Vec<PeerId>, oneshot::Sender<Vec<PeerId>>)> =
        HashMap::new();
    let check = |key: &[u8], env: &[u8], prev: Option<&[u8]>, now| {
        accept_record(key, env, prev, now, &|id, p| vdf(id, p))
    };
    let mut overdue = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = overdue.tick(), if !gets.is_empty() => {
                let late: Vec<kad::QueryId> = gets
                    .iter()
                    .filter(|(_, g)| g.reading.waited() || (g.local.is_some() && g.since.elapsed() >= LOCAL_FALLBACK))
                    .map(|(id, _)| *id)
                    .collect();
                for id in late {
                    if let Some(g) = gets.remove(&id) { g.end(clock(), &vdf); }
                    if let Some(mut q) = swarm.behaviour_mut().kad.query_mut(&id) { q.finish(); }
                }
            }
            cmd = rx.recv() => match cmd {
                None => return,
                Some(Command::Listeners(reply)) => {
                    let _ = reply.send(swarm.listeners().count());
                }
                Some(Command::Put(key, env, reply)) => {
                    let now = clock();
                    let rkey = RecordKey::new(&key);
                    let prev = swarm.behaviour_mut().kad.store_mut().get(&rkey).map(|r| r.value.clone());
                    match check(&key, &env, prev.as_deref(), now) {
                        Err(e) => { let _ = reply.send(Err(e.into())); }
                        Ok(exp) => {
                            let mut record = Record::new(rkey, env);
                            record.expires = Some(Instant::now() + s3m_protocol::dht::remaining_life(exp, now));
                            match swarm.behaviour_mut().kad.put_record(record, Quorum::One) {
                                Ok(id) => { puts.insert(id, reply); }
                                Err(e) => { let _ = reply.send(Err(DhtClientError::Network(e.to_string()))); }
                            }
                        }
                    }
                }
                Some(Command::Get(key, reply)) => {
                    let id = swarm.behaviour_mut().kad.get_record(RecordKey::new(&key));
                    gets.insert(id, PendingGet { reading: Reading::new(key), reply, local: None, since: Instant::now() });
                }
                Some(Command::AddPeers(addrs)) => {
                    for addr in addrs {
                        if let Some(Protocol::P2p(peer)) = addr.iter().last() {
                            swarm.behaviour_mut().kad.add_address(&peer, addr);
                        }
                    }
                    let _ = swarm.behaviour_mut().kad.bootstrap();
                }
                Some(Command::Connected(reply)) => {
                    let n = swarm
                        .behaviour_mut()
                        .kad
                        .kbuckets()
                        .map(|b| b.iter().filter(|e| matches!(e.status, kad::NodeStatus::Connected)).count())
                        .sum();
                    let _ = reply.send(n);
                }
                Some(Command::Known(reply)) => {
                    let mut out = Vec::new();
                    for b in swarm.behaviour_mut().kad.kbuckets() {
                        for e in b.iter() {
                            let peer = *e.node.key.preimage();
                            for a in e.node.value.iter() {
                                let mut a = a.clone();
                                if !matches!(a.iter().last(), Some(Protocol::P2p(_))) {
                                    a.push(Protocol::P2p(peer));
                                }
                                out.push(a);
                            }
                        }
                    }
                    let _ = reply.send(out);
                }
                Some(Command::Closest(key, reply)) => {
                    let id = swarm.behaviour_mut().kad.get_closest_peers(key);
                    closest.insert(id, reply);
                }
                Some(Command::Nearest(key, reply)) => {
                    let id = swarm.behaviour_mut().kad.get_closest_peers(key);
                    nearest.insert(id, reply);
                }
                Some(Command::Providers(key, reply)) => {
                    let id = swarm.behaviour_mut().kad.get_providers(RecordKey::new(&key));
                    providers.insert(id, (Vec::new(), reply));
                }
            },
            event = swarm.select_next_some() => {
                // Adresse IP publique vue par un pair (`network.decouverte-noeuds`).
                if let SwarmEvent::Behaviour(BehaviourEvent::Identify(libp2p::identify::Event::Received { info, .. })) = &event {
                    if let Some(ip) = info.observed_addr.iter().find_map(|p| match p {
                        Protocol::Ip4(v) => Some(std::net::IpAddr::V4(v)),
                        _ => None,
                    }) {
                        if crate::discovery::is_public_ip(&ip) {
                            *observed.lock().unwrap() = Some(ip);
                        }
                    }
                    continue;
                }
                let SwarmEvent::Behaviour(BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed { id, result, step, .. })) = event else { continue };
                if let Some(reply) = nearest.remove(&id) {
                    let peers: Vec<PeerId> = match &result {
                        QueryResult::GetClosestPeers(Ok(ok)) => ok.peers.iter().map(|p| p.peer_id).collect(),
                        QueryResult::GetClosestPeers(Err(kad::GetClosestPeersError::Timeout { peers, .. })) => {
                            peers.iter().map(|p| p.peer_id).collect()
                        }
                        _ => Vec::new(),
                    };
                    let _ = reply.send(peers.into_iter().take(20).collect());
                    continue;
                }
                if let QueryResult::GetProviders(r) = &result {
                    if let Some((found, _)) = providers.get_mut(&id) {
                        if let Ok(kad::GetProvidersOk::FoundProviders { providers: p, .. }) = r {
                            found.extend(p.iter().copied());
                        }
                    }
                    if step.last {
                        if let Some((mut found, reply)) = providers.remove(&id) {
                            found.sort();
                            found.dedup();
                            let _ = reply.send(found);
                        }
                    }
                    continue;
                }
                match result {
                    QueryResult::GetRecord(Ok(GetRecordOk::FoundRecord(found))) => {
                        let enough = gets.get_mut(&id).is_some_and(|g| match found.peer {
                            Some(_) => g.reading.answer(&found.record.value, clock(), &|id, p| vdf(id, p)),
                            None => {
                                if check(g.reading.key(), &found.record.value, None, clock()).is_ok() {
                                    g.local = Some(found.record.value);
                                }
                                false
                            }
                        });
                        if enough || step.last {
                            if let Some(g) = gets.remove(&id) { g.end(clock(), &vdf); }
                            if let Some(mut q) = swarm.behaviour_mut().kad.query_mut(&id) { q.finish(); }
                        }
                    }
                    QueryResult::GetRecord(_) if step.last => {
                        if let Some(g) = gets.remove(&id) { g.end(clock(), &vdf); }
                    }
                    QueryResult::GetClosestPeers(r) => {
                        if let Some(reply) = closest.remove(&id) {
                            let mut peers: Vec<PeerId> = match r {
                                Ok(ok) => ok.peers.iter().map(|p| p.peer_id).collect(),
                                Err(kad::GetClosestPeersError::Timeout { peers, .. }) => {
                                    peers.iter().map(|p| p.peer_id).collect()
                                }
                            };
                            for b in swarm.behaviour_mut().kad.kbuckets() {
                                peers.extend(b.iter().map(|e| *e.node.key.preimage()));
                            }
                            peers.sort();
                            peers.dedup();
                            let _ = reply.send(peers);
                        }
                    }
                    QueryResult::PutRecord(r) => {
                        if let Some(reply) = puts.remove(&id) {
                            let _ = reply.send(r.map(|_| ()).map_err(|e| DhtClientError::Network(e.to_string())));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}
