//! Adaptateur Kademlia du Nœud — id `network.dht-directory`, component
//! `node` (spec V3). Réf. spec : docs/01-network-dht/dht-directory.md.
//!
//! - Transport : TCP + Noise + Yamux (libp2p). L'identité libp2p du Nœud est
//!   sa clé Ed25519 `priv_node` : `PeerId` dérive de `pub_node`.
//! - Amorçage : liste d'adresses `/ip4/…/tcp/…/p2p/<PeerId>` fournie par la
//!   configuration (le mécanisme complet relève de `network.bootstrap`).
//! - **Tout enregistrement est vérifié avant stockage**, qu'il vienne d'un
//!   pair (`StoreInserts::FilterBoth`) ou d'un `put` local, et à nouveau à la
//!   lecture : règles de `s3m_protocol::dht::verify_envelope`.
//! - Pas de suppression ; l'expiration suit le TTL du type d'entrée ; la
//!   republication est à la charge du propriétaire (pas de republication
//!   automatique Kademlia).

use std::net::IpAddr;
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
use s3m_protocol::dht::{accept_record, in_place, DhtError, Reading};
use tokio::sync::{mpsc, oneshot};

use crate::dht_guard::{open_store, source_of, Guard};

// Protocole Kademlia : `s3m_protocol::network::kad_protocol` (propre au
// réseau, `network.reseaux`).

/// Vérificateur VDF partagé entre tâches (`chiavdf` en production).
pub type SharedVdfVerifier =
    Arc<dyn Fn(&[u8; 33], &VdfProof) -> Result<bool, CoreError> + Send + Sync>;

/// Vérificateur de production : `chiavdf` (feature `vdf` de `impl/core`), qui
/// retient les preuves reconnues. Un seul par Nœud.
pub fn chiavdf_verifier() -> SharedVdfVerifier {
    crate::vdf_guard::remembering(Arc::new(s3m_core::vdf::verify_identity_proof))
}

/// Configuration de l'adaptateur.
pub struct DhtConfig {
    /// Graine Ed25519 du Nœud (`priv_node`).
    pub node_seed: [u8; 32],
    /// Adresse d'écoute, ex. `/ip4/0.0.0.0/tcp/4001`.
    pub listen: Multiaddr,
    /// Pairs d'amorçage `/ip4/…/tcp/…/p2p/<PeerId>`.
    pub bootstrap: Vec<Multiaddr>,
    /// Vérificateur VDF.
    pub vdf: SharedVdfVerifier,
    /// Horloge Unix (secondes) — injectable pour les tests.
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// Horloge système.
pub fn system_clock() -> Arc<dyn Fn() -> u64 + Send + Sync> {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

/// Erreurs de l'adaptateur.
#[derive(Debug, thiserror::Error)]
pub enum DhtNodeError {
    #[error("entrée rejetée : {0}")]
    Rejected(#[from] DhtError),
    #[error("réseau : {0}")]
    Network(String),
    #[error("adaptateur arrêté")]
    Stopped,
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    kad: kad::Behaviour<MemoryStore>,
    /// Identify du réseau : sans lui, la pile du Nœud ferme la connexion.
    identify: libp2p::identify::Behaviour,
}

/// Durée de vie d'une déclaration de fournisseur (`network.decouverte-noeuds`).
pub const PROVIDER_TTL: Duration = Duration::from_secs(3 * 3600);
/// Republication des déclarations de fournisseur.
pub const PROVIDER_REPUBLISH: Duration = Duration::from_secs(3600);

pub(crate) enum Command {
    Put(Vec<u8>, Vec<u8>, oneshot::Sender<Result<(), DhtNodeError>>),
    /// Se déclarer fournisseur de la clé (index par IP publique).
    Provide(Vec<u8>),
    /// Cesser de fournir la clé.
    Unprovide(Vec<u8>),
    Get(Vec<u8>, oneshot::Sender<Option<Vec<u8>>>),
    ListenAddr(oneshot::Sender<Option<Multiaddr>>),
    /// Pairs les plus proches d'une clé (découverte de partenaires).
    Closest(Vec<u8>, oneshot::Sender<Vec<PeerId>>),
    /// Points d'entrée ajoutés en marche (`network.bootstrap#noms`).
    AddPeers(Vec<Multiaddr>),
    /// Nombre de pairs de l'annuaire connectés.
    Connected(oneshot::Sender<usize>),
}

/// Poignée sur l'adaptateur DHT (la boucle réseau tourne dans une tâche tokio).
#[derive(Clone)]
pub struct DhtNode {
    peer_id: PeerId,
    tx: mpsc::Sender<Command>,
}

impl DhtNode {
    /// Démarre l'adaptateur : écoute, ajoute les pairs d'amorçage, lance la
    /// boucle réseau.
    pub async fn start(config: DhtConfig) -> Result<Self, DhtNodeError> {
        let net = |e: &dyn std::fmt::Display| DhtNodeError::Network(e.to_string());
        let secret =
            identity::ed25519::SecretKey::try_from_bytes(config.node_seed).map_err(|e| net(&e))?;
        let keypair = identity::Keypair::from(identity::ed25519::Keypair::from(secret));
        let peer_id = keypair.public().to_peer_id();
        let n = s3m_protocol::network::current();
        let mut swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(tcp::Config::default(), crate::net::noise_upgrade(n), yamux::Config::default)
            .map_err(|e| net(&e))?
            .with_behaviour(|key| {
                let id = key.public().to_peer_id();
                let mut cfg =
                    kad::Config::new(StreamProtocol::new(s3m_protocol::network::kad_protocol(n)));
                cfg.set_record_filtering(kad::StoreInserts::FilterBoth);
                cfg.set_publication_interval(None);
                cfg.set_record_ttl(None);
                cfg.set_max_packet_size(s3m_protocol::dht::MAX_KAD_MESSAGE);
                let mut kad = kad::Behaviour::with_config(id, open_store(id), cfg);
                kad.set_mode(Some(kad::Mode::Server));
                Behaviour {
                    kad,
                    identify: crate::net::identify_behaviour(key, n),
                }
            })
            .map_err(|e| net(&e))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        swarm
            .listen_on(config.listen.clone())
            .map_err(|e| net(&e))?;
        for addr in &config.bootstrap {
            if let Some(Protocol::P2p(peer)) = addr.iter().last() {
                swarm.behaviour_mut().kad.add_address(&peer, addr.clone());
            }
        }
        if !config.bootstrap.is_empty() {
            let _ = swarm.behaviour_mut().kad.bootstrap();
        }
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(run(swarm, rx, config.vdf, config.clock));
        Ok(Self { peer_id, tx })
    }

    /// Poignée sur une boucle réseau existante (`crate::net`).
    pub(crate) fn from_parts(peer_id: PeerId, tx: mpsc::Sender<Command>) -> Self {
        Self { peer_id, tx }
    }

    /// `PeerId` libp2p (dérivé de `pub_node`).
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Première adresse d'écoute effective, suffixée de `/p2p/<PeerId>`.
    pub async fn listen_addr(&self) -> Option<Multiaddr> {
        for _ in 0..50 {
            let (tx, rx) = oneshot::channel();
            self.tx.send(Command::ListenAddr(tx)).await.ok()?;
            if let Some(a) = rx.await.ok()? {
                return Some(a.with(Protocol::P2p(self.peer_id)));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        None
    }

    /// Publie une enveloppe sous `key`, après vérification locale.
    pub async fn put(&self, key: Vec<u8>, envelope: Vec<u8>) -> Result<(), DhtNodeError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Put(key, envelope, tx))
            .await
            .map_err(|_| DhtNodeError::Stopped)?;
        rx.await.map_err(|_| DhtNodeError::Stopped)?
    }

    /// Pairs serveurs les plus proches d'une clé, table de routage comprise
    /// (`protocols.partenariat-automatique` § Découverte).
    pub async fn closest_peers(&self, key: Vec<u8>) -> Result<Vec<PeerId>, DhtNodeError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Closest(key, tx))
            .await
            .map_err(|_| DhtNodeError::Stopped)?;
        rx.await.map_err(|_| DhtNodeError::Stopped)
    }

    /// Ajoute des Nœuds d'amorçage (`/ip4/…/p2p/<PeerId>`) et relance
    /// l'amorçage (`network.bootstrap#noms`).
    pub async fn add_peers(&self, addrs: Vec<Multiaddr>) -> Result<(), DhtNodeError> {
        self.tx.send(Command::AddPeers(addrs)).await.map_err(|_| DhtNodeError::Stopped)
    }

    /// Nombre de pairs de l'annuaire connectés à cet instant.
    pub async fn connected_peers(&self) -> Result<usize, DhtNodeError> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Command::Connected(tx)).await.map_err(|_| DhtNodeError::Stopped)?;
        rx.await.map_err(|_| DhtNodeError::Stopped)
    }

    /// Se déclare fournisseur de `key` (`network.decouverte-noeuds#meme-ip`),
    /// republié automatiquement toutes les heures.
    pub async fn provide(&self, key: Vec<u8>) -> Result<(), DhtNodeError> {
        self.tx.send(Command::Provide(key)).await.map_err(|_| DhtNodeError::Stopped)
    }

    /// Cesse de fournir `key` (adresse publiée changée).
    pub async fn unprovide(&self, key: Vec<u8>) -> Result<(), DhtNodeError> {
        self.tx.send(Command::Unprovide(key)).await.map_err(|_| DhtNodeError::Stopped)
    }

    /// Lit l'enveloppe valide publiée sous `key` (locale ou réseau).
    pub async fn get(&self, key: Vec<u8>) -> Result<Option<Vec<u8>>, DhtNodeError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(Command::Get(key, tx))
            .await
            .map_err(|_| DhtNodeError::Stopped)?;
        rx.await.map_err(|_| DhtNodeError::Stopped)
    }
}

/// Règle d'acceptation : `s3m_protocol::dht::accept_record`.
fn accept(
    key: &[u8],
    envelope: &[u8],
    previous: Option<&[u8]>,
    vdf: &SharedVdfVerifier,
    now: u64,
) -> Result<u64, DhtError> {
    accept_record(key, envelope, previous, now, &|id, p| vdf(id, p))
}

/// Entrée de l'annuaire gardée sur disque (`dht_records.json`) :
/// `(clé, enveloppe, expiration Unix, origine)`, les deux premières en
/// hexadécimal.
#[derive(serde::Serialize, serde::Deserialize)]
struct SavedRecord {
    k: String,
    v: String,
    exp: u64,
    #[serde(default)]
    s: String,
}

/// Recharge les entrées gardées sur disque (vérifiées à leur réception),
/// sauf celles expirées ou rangées sous une clé qui n'est pas la leur. Rend le
/// nombre d'entrées rechargées.
pub fn load_records(store: &mut MemoryStore, guard: &mut Guard, path: &std::path::Path, now: u64) -> usize {
    let Ok(bytes) = std::fs::read(path) else {
        return 0;
    };
    let Ok(list) = serde_json::from_slice::<Vec<SavedRecord>>(&bytes) else {
        return 0;
    };
    let mut n = 0;
    for r in list.into_iter().filter(|r| r.exp > now) {
        let (Ok(k), Ok(v)) = (hex::decode(&r.k), hex::decode(&r.v)) else {
            continue;
        };
        if !in_place(&k, &v) {
            continue;
        }
        let key = RecordKey::new(&k);
        guard.restored(&key, &v, r.s);
        let mut rec = Record::new(key, v);
        rec.expires = Some(expiry_instant(r.exp, now));
        if store.put(rec).is_ok() {
            n += 1;
        }
    }
    n
}

/// Écrit les entrées détenues par ce Nœud sur disque (remplacement
/// atomique) : un redémarrage, même de tout le réseau, ne les perd pas. Rien
/// n'est écrit si l'annuaire n'a pas changé.
pub fn save_records(store: &mut MemoryStore, guard: &mut Guard, path: &std::path::Path, now: u64) {
    if !guard.changed {
        return;
    }
    let at = Instant::now();
    let list: Vec<SavedRecord> = store
        .records()
        .map(|r| SavedRecord {
            k: hex::encode(r.key.as_ref()),
            v: hex::encode(&r.value),
            exp: r
                .expires
                .map(|e| now + e.saturating_duration_since(at).as_secs())
                .unwrap_or(now + 15_552_000),
            s: guard.source(&r.key).to_string(),
        })
        .filter(|r| r.exp > now)
        .collect();
    let Ok(json) = serde_json::to_vec(&list) else {
        return;
    };
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, path)).is_ok() {
        guard.changed = false;
    }
}

fn expiry_instant(expires_at: u64, now: u64) -> Instant {
    Instant::now() + s3m_protocol::dht::remaining_life(expires_at, now)
}

/// Contrôle des lectures en cours.
pub(crate) const READ_TICK: Duration = Duration::from_millis(250);

type PendingGets =
    std::collections::HashMap<kad::QueryId, (Reading, oneshot::Sender<Option<Vec<u8>>>)>;
type PendingClosest = std::collections::HashMap<kad::QueryId, oneshot::Sender<Vec<PeerId>>>;
type PendingPuts =
    std::collections::HashMap<kad::QueryId, oneshot::Sender<Result<(), DhtNodeError>>>;

/// Machine d'état de l'adaptateur DHT, indépendante du swarm qui la porte
/// (swarm dédié, ou swarm unique du Nœud : `crate::net`).
pub(crate) struct DhtLoop {
    vdf: SharedVdfVerifier,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// Place des entrées reçues d'autrui.
    pub(crate) guard: Guard,
    /// Preuves VDF fausses reçues.
    false_proofs: crate::vdf_guard::Failures,
    pending_get: PendingGets,
    pending_put: PendingPuts,
    pending_closest: PendingClosest,
    /// Rafraîchissement de l'annuaire local attendu à la prochaine requête
    /// d'amorçage réussie (`network.bootstrap#amorcage-noeud`).
    refresh_pending: bool,
    /// Rafraîchissement déjà demandé une fois depuis le démarrage.
    refresh_armed: bool,
    /// Relectures en cours des entrées locales.
    refreshing: std::collections::HashSet<kad::QueryId>,
}

impl DhtLoop {
    pub(crate) fn new(local: PeerId, vdf: SharedVdfVerifier, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        Self {
            vdf,
            clock,
            guard: Guard::new(local),
            false_proofs: Default::default(),
            pending_get: Default::default(),
            pending_put: Default::default(),
            pending_closest: Default::default(),
            refresh_pending: false,
            refresh_armed: false,
            refreshing: Default::default(),
        }
    }

    /// Demande, à la première requête d'amorçage réussie, la relecture sur
    /// le réseau de chaque entrée détenue localement (rechargée du disque) :
    /// la version la plus récente remplace la copie locale.
    pub(crate) fn refresh_after_bootstrap(&mut self) {
        self.refresh_pending = true;
        self.refresh_armed = true;
    }

    fn start_refresh(&mut self, kad: &mut kad::Behaviour<MemoryStore>) {
        self.refresh_pending = false;
        let keys: Vec<RecordKey> = kad.store_mut().records().map(|r| r.key.clone()).collect();
        for k in keys {
            let id = kad.get_record(k);
            self.refreshing.insert(id);
        }
    }

    /// Résultat d'une relecture : une entrée distante remplace la copie
    /// locale seulement si elle est valide et plus récente (`seq`
    /// strictement croissant, horodatage jamais antérieur).
    fn on_refresh(
        &mut self,
        kad: &mut kad::Behaviour<MemoryStore>,
        id: kad::QueryId,
        result: &QueryResult,
        last: bool,
    ) {
        if let QueryResult::GetRecord(Ok(GetRecordOk::FoundRecord(found))) = result {
            if found.peer.is_some() {
                let now = (self.clock)();
                let store = kad.store_mut();
                let local = store.get(&found.record.key).map(|r| r.value.clone());
                if local.as_deref() != Some(&found.record.value[..]) {
                    if let Ok(exp) = accept(
                        found.record.key.as_ref(),
                        &found.record.value,
                        local.as_deref(),
                        &self.vdf,
                        now,
                    ) {
                        let mut r = Record::new(found.record.key.clone(), found.record.value.clone());
                        r.expires = Some(expiry_instant(exp, now));
                        if self.guard.admit(store, &r.key, &r.value, "") {
                            let _ = store.put(r);
                        }
                    }
                }
            }
        }
        if last {
            self.refreshing.remove(&id);
        }
    }

    /// Commande d'une poignée `DhtNode` ; `listen` : adresse d'écoute.
    pub(crate) fn on_cmd(
        &mut self,
        kad: &mut kad::Behaviour<MemoryStore>,
        listen: Option<Multiaddr>,
        cmd: Command,
    ) {
        match cmd {
            Command::ListenAddr(reply) => {
                let _ = reply.send(listen);
            }
            Command::Provide(key) => {
                let _ = kad.start_providing(RecordKey::new(&key));
            }
            Command::Unprovide(key) => kad.stop_providing(&RecordKey::new(&key)),
            Command::AddPeers(addrs) => {
                for a in addrs {
                    if let Some(Protocol::P2p(peer)) = a.iter().last() {
                        kad.add_address(&peer, a.clone());
                    }
                }
                // Nœuds d'amorçage tous nommés : rafraîchissement demandé ici.
                if !self.refresh_armed {
                    self.refresh_after_bootstrap();
                }
                let _ = kad.bootstrap();
            }
            Command::Connected(reply) => {
                let n = kad
                    .kbuckets()
                    .map(|b| b.iter().filter(|e| matches!(e.status, kad::NodeStatus::Connected)).count())
                    .sum();
                let _ = reply.send(n);
            }
            Command::Closest(key, reply) => {
                let id = kad.get_closest_peers(key);
                self.pending_closest.insert(id, reply);
            }
            Command::Put(key, env, reply) => {
                let now = (self.clock)();
                let rkey = RecordKey::new(&key);
                let previous = kad.store_mut().get(&rkey).map(|r| r.value.clone());
                match accept(&key, &env, previous.as_deref(), &self.vdf, now) {
                    Err(e) => {
                        let _ = reply.send(Err(e.into()));
                    }
                    Ok(exp) => {
                        self.guard.own(&rkey);
                        let mut record = Record::new(rkey, env);
                        record.expires = Some(expiry_instant(exp, now));
                        match kad.put_record(record, Quorum::One) {
                            Ok(id) => {
                                self.pending_put.insert(id, reply);
                            }
                            Err(e) => {
                                let _ = reply.send(Err(DhtNodeError::Network(e.to_string())));
                            }
                        }
                    }
                }
            }
            Command::Get(key, reply) => {
                let rkey = RecordKey::new(&key);
                let now = (self.clock)();
                let local = kad.store_mut().get(&rkey).map(|r| r.value.clone());
                if let Some(v) = local.filter(|v| accept(&key, v, None, &self.vdf, now).is_ok()) {
                    let _ = reply.send(Some(v));
                } else {
                    let id = kad.get_record(rkey);
                    self.pending_get.insert(id, (Reading::new(key), reply));
                }
            }
        }
    }

    /// Lectures en cours : la boucle qui porte l'annuaire appelle alors
    /// [`Self::on_tick`] régulièrement.
    pub(crate) fn reading(&self) -> bool {
        !self.pending_get.is_empty()
    }

    pub(crate) fn on_tick(&mut self, kad: &mut kad::Behaviour<MemoryStore>) {
        let late: Vec<kad::QueryId> = self.pending_get.iter().filter(|(_, (r, _))| r.waited()).map(|(id, _)| *id).collect();
        for id in late {
            self.end_reading(kad, &id);
        }
    }

    fn end_reading(&mut self, kad: &mut kad::Behaviour<MemoryStore>, id: &kad::QueryId) {
        if let Some((r, reply)) = self.pending_get.remove(id) {
            let _ = reply.send(r.best());
        }
        if let Some(mut q) = kad.query_mut(id) {
            q.finish();
        }
    }

    /// Événement Kademlia. `ip` : adresse d'un pair connecté, si elle est
    /// connue.
    pub(crate) fn on_event(
        &mut self,
        kad: &mut kad::Behaviour<MemoryStore>,
        ev: kad::Event,
        ip: &dyn Fn(&PeerId) -> Option<IpAddr>,
    ) {
        if let kad::Event::OutboundQueryProgressed {
            id, result, step, ..
        } = &ev
        {
            if self.refreshing.contains(id) {
                self.on_refresh(kad, *id, result, step.last);
                return;
            }
            if self.refresh_pending
                && step.last
                && matches!(result, QueryResult::Bootstrap(Ok(_)))
                && kad.kbuckets().any(|b| b.num_entries() > 0)
            {
                self.start_refresh(kad);
                return;
            }
        }
        let (vdf, clock) = (&self.vdf, &self.clock);
        match ev {
            kad::Event::OutboundQueryProgressed {
                id,
                result: QueryResult::GetClosestPeers(r),
                ..
            } => {
                if let Some(reply) = self.pending_closest.remove(&id) {
                    let mut peers: Vec<PeerId> = match r {
                        Ok(ok) => ok.peers.iter().map(|p| p.peer_id).collect(),
                        Err(kad::GetClosestPeersError::Timeout { peers, .. }) => {
                            peers.iter().map(|p| p.peer_id).collect()
                        }
                    };
                    for b in kad.kbuckets() {
                        peers.extend(b.iter().map(|e| *e.node.key.preimage()));
                    }
                    peers.sort();
                    peers.dedup();
                    let _ = reply.send(peers);
                }
            }
            // Déclaration de fournisseur reçue (`StoreInserts::FilterBoth`) :
            // gardée ; le lecteur la vérifie par l'entrée Node signée
            // (`network.decouverte-noeuds#meme-ip`).
            kad::Event::InboundRequest {
                request:
                    kad::InboundRequest::AddProvider {
                        record: Some(record),
                    },
            } => {
                // Le déclarant est celui qui parle (règle de Kademlia).
                let from = source_of(ip(&record.provider));
                if self.guard.admit_provider(&record.key, &from, Instant::now()) {
                    let _ = kad.store_mut().add_provider(record);
                }
            }
            // Enregistrement poussé par un pair : vérifié avant stockage.
            kad::Event::InboundRequest {
                request:
                    kad::InboundRequest::PutRecord {
                        source,
                        record: Some(record),
                        ..
                    },
            } => {
                let now = clock();
                let from = source_of(ip(&source));
                if !self.false_proofs.allowed(&from, now) {
                    return;
                }
                let store = kad.store_mut();
                let previous = store.get(&record.key).map(|r| r.value.clone());
                match accept(record.key.as_ref(), &record.value, previous.as_deref(), vdf, now) {
                    Ok(exp) => {
                        let mut r = record;
                        r.expires = Some(expiry_instant(exp, now));
                        if self.guard.admit(store, &r.key, &r.value, &from) {
                            let _ = store.put(r);
                        }
                    }
                    Err(DhtError::InvalidVdf) => self.false_proofs.failed(&from),
                    Err(_) => {}
                }
            }
            kad::Event::OutboundQueryProgressed {
                id, result, step, ..
            } => match result {
                QueryResult::GetRecord(Ok(GetRecordOk::FoundRecord(peer_record))) => {
                    let enough = self.pending_get.get_mut(&id).is_some_and(|(r, _)| {
                        r.answer(&peer_record.record.value, clock(), &|id, p| vdf(id, p))
                    });
                    if enough || step.last {
                        self.end_reading(kad, &id);
                    }
                }
                QueryResult::GetRecord(_) => {
                    if step.last {
                        self.end_reading(kad, &id);
                    }
                }
                QueryResult::PutRecord(_) => {
                    // Stocké localement dans tous les cas ; l'échec de
                    // réplication (aucun pair joignable) n'est pas fatal.
                    if let Some(reply) = self.pending_put.remove(&id) {
                        let _ = reply.send(Ok(()));
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

async fn run(
    mut swarm: Swarm<Behaviour>,
    mut rx: mpsc::Receiver<Command>,
    vdf: SharedVdfVerifier,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) {
    let mut dl = DhtLoop::new(*swarm.local_peer_id(), vdf, clock);
    let mut read_tick = tokio::time::interval(READ_TICK);
    loop {
        tokio::select! {
            _ = read_tick.tick(), if dl.reading() => dl.on_tick(&mut swarm.behaviour_mut().kad),
            cmd = rx.recv() => match cmd {
                None => return,
                Some(c) => {
                    let listen = swarm.listeners().next().cloned();
                    dl.on_cmd(&mut swarm.behaviour_mut().kad, listen, c);
                }
            },
            event = swarm.select_next_some() => {
                if let SwarmEvent::Behaviour(BehaviourEvent::Kad(ev)) = event {
                    dl.on_event(&mut swarm.behaviour_mut().kad, ev, &|_| None);
                }
            }
        }
    }
}

/// Suppression explicite d'une entrée DispersalManifest
/// (`protocols.suppression-dispersal`) — réservée au Nœud : seul ce
/// composant expose la fonction ; le Connecteur n'en a pas.
pub async fn delete_dispersal_entry(
    node: &DhtNode,
    dht_key: Vec<u8>,
    sig_priv_dispersal: &[u8; 32],
    now: u64,
) -> Result<(), DhtNodeError> {
    let env = s3m_protocol::dht::dispersal_deletion_envelope(sig_priv_dispersal, now);
    node.put(dht_key, env).await
}
