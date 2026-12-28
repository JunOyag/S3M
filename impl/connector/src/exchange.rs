//! Protocole d'échange de blocs — id `protocols.echange-blocs`, partie
//! `connector` : client libp2p (identité éphémère, aucune écoute), session
//! authentifiée auprès du Nœud, lecture de secours chez les partenaires,
//! délégation, et branchements réseau de `BlockSource` / `ReplaySink`.
//! Réf. spec : docs/04-protocols/echange-blocs.md.

use std::collections::HashMap;
use std::time::Duration;

use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, OutboundRequestId, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{identity, noise, tcp, yamux, Multiaddr, PeerId, StreamProtocol, Swarm};
use s3m_protocol::network::{self as s3m_net, Network};

/// Mise à niveau Noise liée au réseau (prologue `s3m/<réseau>/noise/v1`,
/// `network.reseaux`) : un pair de l'autre réseau fait échouer la poignée
/// de main.
pub fn noise_upgrade(
    n: Network,
) -> impl Fn(&identity::Keypair) -> Result<noise::Config, noise::Error> + Clone {
    let prologue = s3m_net::noise_prologue(n);
    move |k: &identity::Keypair| noise::Config::new(k).map(|c| c.with_prologue(prologue.clone()))
}

/// Identify du réseau `n` : sans lui, le Nœud ferme la connexion.
pub fn identify_behaviour(key: &identity::Keypair, n: Network) -> libp2p::identify::Behaviour {
    libp2p::identify::Behaviour::new(libp2p::identify::Config::new(
        s3m_net::identify_protocol(n).into(),
        key.public(),
    ))
}
use s3m_core::k_attach::derive_k_attach_as_user;
use s3m_core::CoreError;
use s3m_protocol::exchange::*;
use tokio::sync::{mpsc, oneshot};

use crate::integrity::{BlockHash, BlockSource};
use crate::mfa::Factor;
use s3m_protocol::mfa::{MfaOperation, Registration};

use crate::write_queue::{Op, Queued, ReplaySink};

/// Erreurs du client.
#[derive(Debug, thiserror::Error)]
pub enum ExchangeError {
    #[error("réseau : {0}")]
    Network(String),
    #[error("clé du Nœud absente ou non signée par lui")]
    NodeKeys,
    #[error("adresse sans /p2p/<PeerId>")]
    NoPeerId,
    #[error("refus : {0}")]
    Refused(#[from] Refusal),
    #[error("réponse inattendue")]
    Unexpected,
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error("client arrêté")]
    Stopped,
    /// L'Utilisateur a migré vers un autre Nœud : `SignedMigrationNotice`
    /// (`protocols.migration-noeud#bascule`).
    #[error("identité partie vers un autre Nœud")]
    Migrated(Vec<u8>),
    /// Preuve calculée sous un sel d'attachement remplacé : le sel courant
    /// (`securite.rotation-attachement#transition`).
    #[error("clé d'attachement renouvelée")]
    SaltRotated(Vec<u8>),
    /// Espace bloqué après une modification massive
    /// (`protocols.historique-versions#blocage`).
    #[error("espace bloqué après une modification massive")]
    SpaceFrozen(s3m_protocol::exchange::MassChangeAlert),
}

// ------------------------------------------------------------------ codec

#[derive(Debug, Clone)]
enum Frame {
    Data(Vec<u8>),
    TooLarge,
}

#[derive(Debug, Clone, Default)]
struct FrameCodec;

async fn read_frame<T: futures::AsyncRead + Unpin + Send>(io: &mut T) -> std::io::Result<Frame> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let n = u32::from_be_bytes(len) as usize;
    if n > MAX_MESSAGE_BYTES {
        return Ok(Frame::TooLarge);
    }
    let mut buf = vec![0u8; n];
    io.read_exact(&mut buf).await?;
    Ok(Frame::Data(buf))
}

async fn write_frame<T: futures::AsyncWrite + Unpin + Send>(
    io: &mut T,
    f: Frame,
) -> std::io::Result<()> {
    let Frame::Data(d) = f else {
        return Err(std::io::ErrorKind::InvalidInput.into());
    };
    io.write_all(&(d.len() as u32).to_be_bytes()).await?;
    io.write_all(&d).await?;
    io.close().await
}

#[async_trait::async_trait]
impl request_response::Codec for FrameCodec {
    type Protocol = StreamProtocol;
    type Request = Frame;
    type Response = Frame;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<Frame>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_frame(io).await
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<Frame>
    where
        T: futures::AsyncRead + Unpin + Send,
    {
        read_frame(io).await
    }

    async fn write_request<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        f: Frame,
    ) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_frame(io, f).await
    }

    async fn write_response<T>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        f: Frame,
    ) -> std::io::Result<()>
    where
        T: futures::AsyncWrite + Unpin + Send,
    {
        write_frame(io, f).await
    }
}

// ----------------------------------------------------------------- client

/// Réponse et taille de sa trame (o).
type Reply = oneshot::Sender<(Result<Response, ExchangeError>, u64)>;
/// Pile du client : échange de blocs, client de relais, perçage DCUtR et
/// Identify (`network.traversee-nat`) — aucune écoute.
#[derive(libp2p::swarm::NetworkBehaviour)]
struct Behaviour {
    rr: request_response::Behaviour<FrameCodec>,
    relay_client: libp2p::relay::client::Behaviour,
    dcutr: libp2p::dcutr::Behaviour,
    identify: libp2p::identify::Behaviour,
}

/// Connexion sortante sur un port neuf (Windows : pas de réutilisation).
fn new_port(addr: Multiaddr) -> libp2p::swarm::dial_opts::DialOpts {
    libp2p::swarm::dial_opts::DialOpts::unknown_peer_id()
        .address(addr)
        .allocate_new_port()
        .build()
}

/// Client d'échange : identité **éphémère** tirée au démarrage, mode
/// sortant seul (le Connecteur n'accepte aucune connexion entrante).
#[derive(Clone)]
pub struct BlockClient {
    peer_id: PeerId,
    tx: mpsc::Sender<Box<(Multiaddr, Vec<u8>, Reply)>>,
    /// Mesures de flux de cet appareil (`protocols.mesures-flux#connecteur`).
    meter: std::sync::Arc<std::sync::Mutex<crate::usage::Meter>>,
}

impl BlockClient {
    pub fn start() -> Result<Self, ExchangeError> {
        Self::start_with(identity::Keypair::generate_ed25519())
    }

    /// Client sous une identité donnée (appareil stable vis-à-vis du Nœud).
    pub fn start_with(keypair: identity::Keypair) -> Result<Self, ExchangeError> {
        let net = |e: &dyn std::fmt::Display| ExchangeError::Network(e.to_string());
        let peer_id = keypair.public().to_peer_id();
        let n = s3m_net::current();
        let swarm = libp2p::SwarmBuilder::with_existing_identity(keypair)
            .with_tokio()
            .with_tcp(tcp::Config::default(), noise_upgrade(n), yamux::Config::default)
            .map_err(|e| net(&e))?
            .with_quic()
            .with_relay_client(noise_upgrade(n), yamux::Config::default)
            .map_err(|e| net(&e))?
            .with_behaviour(|key, relay_client| Behaviour {
                rr: request_response::Behaviour::<FrameCodec>::new(
                    [(StreamProtocol::new(s3m_net::blocks_protocol(n)), ProtocolSupport::Outbound)],
                    request_response::Config::default()
                        .with_request_timeout(Duration::from_secs(30)),
                ),
                relay_client,
                dcutr: libp2p::dcutr::Behaviour::new(key.public().to_peer_id()),
                identify: identify_behaviour(key, n),
            })
            .map_err(|e| net(&e))?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(60)))
            .build();
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(run(swarm, rx));
        Ok(Self { peer_id, tx, meter: Default::default() })
    }

    /// Mesures de flux de ce client.
    pub fn meter(&self) -> std::sync::Arc<std::sync::Mutex<crate::usage::Meter>> {
        self.meter.clone()
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Envoie une requête (`addr` suffixée de `/p2p/<PeerId>`).
    pub async fn request(&self, addr: Multiaddr, req: Request) -> Result<Response, ExchangeError> {
        let kind = crate::usage::Kind::of(&req);
        let node = peer_of(&addr).as_ref().and_then(crate::usage::node_id_of);
        let bytes = encode_request(&req);
        let sent = bytes.len() as u64;
        let (r, rx) = oneshot::channel();
        let start = std::time::Instant::now();
        self.tx
            .send(Box::new((addr, bytes, r)))
            .await
            .map_err(|_| ExchangeError::Stopped)?;
        let (res, got) = rx.await.map_err(|_| ExchangeError::Stopped)?;
        if let (Some(n), true) = (node, kind != crate::usage::Kind::Other) {
            let rtt = res.is_ok().then(|| start.elapsed().as_millis().min(u32::MAX as u128) as u32);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let sent = if matches!(&res, Err(ExchangeError::Network(_))) && got == 0 { 0 } else { sent };
            self.meter.lock().unwrap().record(&n, kind, now, sent, got, rtt);
        }
        match res? {
            Response::Failure(e) => Err(e.into()),
            r => Ok(r),
        }
    }
}

fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    match addr.iter().last() {
        Some(Protocol::P2p(p)) => Some(p),
        _ => None,
    }
}

/// Nœud (`pub_node`) désigné par une adresse `…/p2p/<PeerId>`.
pub fn node_of(addr: &Multiaddr) -> Option<[u8; 32]> {
    crate::usage::node_id_of(&peer_of(addr)?)
}

/// Suite d'un changement d'identité demandé au Nœud.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RotateOutcome {
    /// Fait ; succession signée par le Nœud (`protocols.partage#apres-rotation`).
    Done(Vec<u8>),
    /// Programmé, sans 2FA.
    Deferred { id: u64, due_at: u64 },
}

async fn run(
    mut swarm: Swarm<Behaviour>,
    mut rx: mpsc::Receiver<Box<(Multiaddr, Vec<u8>, Reply)>>,
) {
    let mut waiting: HashMap<PeerId, Vec<(Vec<u8>, Reply)>> = HashMap::new();
    let mut inflight: HashMap<OutboundRequestId, Reply> = HashMap::new();
    loop {
        tokio::select! {
            cmd = rx.recv() => {
                let Some(b) = cmd else { return };
                let (addr, bytes, reply) = *b;
                let Some(peer) = peer_of(&addr) else {
                    let _ = reply.send((Err(ExchangeError::NoPeerId), 0));
                    continue;
                };
                if bytes.len() > MAX_MESSAGE_BYTES {
                    let _ = reply.send((Err(Refusal::TooLarge.into()), 0));
                    continue;
                }
                if swarm.is_connected(&peer) {
                    let id = swarm.behaviour_mut().rr.send_request(&peer, Frame::Data(bytes));
                    inflight.insert(id, reply);
                } else {
                    let first = !waiting.contains_key(&peer);
                    waiting.entry(peer).or_default().push((bytes, reply));
                    if first {
                        if let Err(e) = swarm.dial(new_port(addr)) {
                            for (_, r) in waiting.remove(&peer).unwrap_or_default() {
                                let _ = r.send((Err(ExchangeError::Network(e.to_string())), 0));
                            }
                        }
                    }
                }
            },
            event = swarm.select_next_some() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                    for (bytes, r) in waiting.remove(&peer_id).unwrap_or_default() {
                        let id = swarm.behaviour_mut().rr.send_request(&peer_id, Frame::Data(bytes));
                        inflight.insert(id, r);
                    }
                }
                SwarmEvent::OutgoingConnectionError { peer_id: Some(p), error, .. } => {
                    for (_, r) in waiting.remove(&p).unwrap_or_default() {
                        let _ = r.send((Err(ExchangeError::Network(error.to_string())), 0));
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Rr(request_response::Event::Message {
                    message: request_response::Message::Response { request_id, response },
                    ..
                })) => {
                    if let Some(r) = inflight.remove(&request_id) {
                        let _ = r.send(match response {
                            Frame::TooLarge => (Err(Refusal::TooLarge.into()), 0),
                            Frame::Data(d) => (decode_response(&d).map_err(Into::into), d.len() as u64),
                        });
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Rr(request_response::Event::OutboundFailure { request_id, error, .. })) => {
                    if let Some(r) = inflight.remove(&request_id) {
                        let _ = r.send((Err(ExchangeError::Network(error.to_string())), 0));
                    }
                }
                _ => {}
            }
        }
    }
}

// --------------------------------------------------------- session Nœud

/// Clé ML-KEM du Nœud et ce qui en découle pour un attachement.
#[derive(Clone)]
struct Attached {
    node_keys: Vec<u8>,
    k_attach: [u8; 32],
    /// `sel ‖ kem_ciphertext`, remis au Nœud.
    attachment: Vec<u8>,
}

/// Clé ML-KEM du Nœud gardée sur l'appareil : `clé ‖ SHA-256(clé)`.
fn node_keys_file(dir: &std::path::Path, pub_node: &[u8; 32]) -> std::path::PathBuf {
    dir.join(format!("node-keys-{}.bin", hex::encode(&pub_node[..8])))
}

/// Garde la clé ML-KEM d'un Nœud, déjà vérifiée ou lue dans l'entrée User
/// (`agilite.k-attach-kem#re-derivation`).
pub fn save_node_keys(dir: &std::path::Path, pub_node: &[u8; 32], keys: &[u8]) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let (path, tmp) = (node_keys_file(dir, pub_node), node_keys_file(dir, pub_node).with_extension("tmp"));
    std::fs::write(&tmp, [keys, &s3m_core::symmetric_suite::hash_sha256(keys)].concat())?;
    std::fs::rename(tmp, path)
}

/// Clé ML-KEM des clés retenues d'un Nœud.
pub fn kem_of(keys: &[u8]) -> Result<&[u8], ExchangeError> {
    s3m_protocol::exchange::split_node_keys(keys).map(|(k, _)| k).ok_or(ExchangeError::NodeKeys)
}

fn load_node_keys(dir: &std::path::Path, pub_node: &[u8; 32]) -> Option<Vec<u8>> {
    let mut b = std::fs::read(node_keys_file(dir, pub_node)).ok()?;
    let sum = b.split_off(b.len().checked_sub(32)?);
    (s3m_core::symmetric_suite::hash_sha256(&b)[..] == sum).then_some(b)
}

/// Session authentifiée Connecteur → Nœud (`UserCredential`).
/// Racine connue `(racine, sel, version)`.
type KnownRoot = (BlockHash, [u8; 16], u16);
/// `(racine, descripteur scellé)` renvoyé par le Nœud.
type RootSeal = (Vec<u8>, Vec<u8>);

/// MFA de l'Utilisateur et opérations différées, lus chez le Nœud.
#[derive(Debug, Clone, Default)]
pub struct Security {
    pub active: bool,
    /// Application d'authentification activée.
    pub totp: bool,
    pub keys: Vec<s3m_protocol::mfa::KeyInfo>,
    pub ops: Vec<s3m_protocol::exchange::PendingOp>,
}

#[derive(Clone)]
pub struct NodeSession {
    client: BlockClient,
    node_addr: std::sync::Arc<std::sync::Mutex<Multiaddr>>,
    pub_user: [u8; 32],
    pub_node: [u8; 32],
    salt: Vec<u8>,
    /// Calculé dès que la clé ML-KEM du Nœud est connue : gardée sur
    /// l'appareil, sinon demandée au Nœud à la première requête.
    attached: std::sync::Arc<std::sync::OnceLock<Attached>>,
    /// Dossier où cette clé est gardée.
    keys_dir: Option<std::path::PathBuf>,
    /// Dernier `(quota, occupé)` communiqué par le Nœud (`RootState`).
    space: std::sync::Arc<std::sync::Mutex<Option<(u64, u64)>>>,
    priv_user: [u8; 32],
    /// Racines connues de cet appareil `(racine, sel, version)`, pour
    /// sceller leur descripteur (`crypto.k-self#k-root`).
    roots: std::sync::Arc<std::sync::Mutex<Vec<KnownRoot>>>,
    /// Dernier `(racine, descripteur)` renvoyé par le Nœud.
    last_seal: std::sync::Arc<std::sync::Mutex<Option<RootSeal>>>,
    keys_supported: std::sync::Arc<std::sync::Mutex<Option<bool>>>,
    /// Dernier échec réseau : pendant [`DOWN_HOLD`], les requêtes échouent
    /// aussitôt au lieu d'attendre l'abandon de la connexion (Nœud arrêté) ;
    /// la sonde ([`NodeSession::probe`]) continue de tester le Nœud.
    down: std::sync::Arc<std::sync::Mutex<Option<std::time::Instant>>>,
    /// Dernier avis de migration reçu de ce Nœud (`Failure` `Migrated`).
    migrated: std::sync::Arc<std::sync::Mutex<Option<Vec<u8>>>>,
    /// Blocage de l'espace d'après la dernière réponse du Nœud
    /// (`protocols.historique-versions#blocage`).
    guard: std::sync::Arc<std::sync::Mutex<SpaceGuard>>,
    /// Le Nœud juge ce logiciel trop ancien
    /// (`agilite.migration-vehicule#information`).
    outdated: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// Blocage de l'espace vu par ce Connecteur (`RootState`, `SpaceFrozen`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpaceGuard {
    /// Blocage en cours.
    pub alert: Option<s3m_protocol::exchange::MassChangeAlert>,
    /// Dernière racine massive acceptée par l'Utilisateur.
    pub approved_root: Vec<u8>,
    /// La modification retenue ici est validée par l'Utilisateur.
    pub held_approved: bool,
}

/// Durée pendant laquelle un Nœud injoignable n'est plus appelé.
pub const DOWN_HOLD: Duration = Duration::from_secs(60);

impl NodeSession {
    /// `node_addr` suffixée de `/p2p/<PeerId>` ; `pub_node` et `salt` de
    /// l'attachement (`crypto.k-attach`).
    pub fn new(
        client: BlockClient,
        node_addr: Multiaddr,
        priv_user: &[u8; 32],
        pub_user: &[u8; 32],
        pub_node: &[u8; 32],
        salt: &[u8],
    ) -> Result<Self, ExchangeError> {
        peer_of(&node_addr).ok_or(ExchangeError::NoPeerId)?;
        Ok(Self {
            client,
            node_addr: std::sync::Arc::new(std::sync::Mutex::new(node_addr)),
            pub_user: *pub_user,
            pub_node: *pub_node,
            salt: salt.to_vec(),
            attached: Default::default(),
            keys_dir: None,
            space: Default::default(),
            priv_user: *priv_user,
            roots: Default::default(),
            last_seal: Default::default(),
            keys_supported: Default::default(),
            down: Default::default(),
            migrated: Default::default(),
            guard: Default::default(),
            outdated: Default::default(),
        })
    }

    /// Garde la clé ML-KEM du Nœud dans `dir`, et l'y relit : `K_attach` est
    /// alors connu même Nœud éteint.
    pub fn with_keys_dir(mut self, dir: &std::path::Path) -> Self {
        self.keys_dir = Some(dir.to_path_buf());
        if let Some(keys) = load_node_keys(dir, &self.pub_node) {
            let _ = self.set_node_keys(keys);
        }
        self
    }

    /// Reprend la clé du Nœud d'une autre session vers le même Nœud.
    pub fn with_keys_of(self, other: &NodeSession) -> Self {
        if let Some(a) = other.attached.get().filter(|_| other.pub_node == self.pub_node) {
            let _ = self.set_node_keys(a.node_keys.clone());
        }
        self
    }

    /// Clé publiée par un autre appareil, si celui-ci ne l'a pas encore.
    pub fn adopt_node_keys(&self, keys: &[u8]) {
        if self.attached.get().is_none() && self.set_node_keys(keys.to_vec()).is_ok() {
            if let Some(d) = &self.keys_dir {
                let _ = save_node_keys(d, &self.pub_node, keys);
            }
        }
    }

    fn set_node_keys(&self, node_keys: Vec<u8>) -> Result<(), ExchangeError> {
        let (k_attach, attachment) = derive_k_attach_as_user(&self.priv_user, &self.pub_node, kem_of(&node_keys)?, &self.salt)?;
        let _ = self.attached.set(Attached { node_keys, k_attach, attachment });
        Ok(())
    }

    /// Clé ML-KEM du Nœud, demandée et vérifiée si elle manque.
    async fn attached(&self) -> Result<Attached, ExchangeError> {
        if let Some(a) = self.attached.get() {
            return Ok(a.clone());
        }
        let addr = self.node_addr.lock().unwrap().clone();
        let Response::NodeKeys { keys, signature } = self.client.request(addr, Request { credential: None, body: Body::NodeKeys }).await? else {
            return Err(ExchangeError::Unexpected);
        };
        let keys = s3m_protocol::exchange::verify_node_keys(&self.pub_node, &keys, &signature).ok_or(ExchangeError::NodeKeys)?;
        if let Some(Err(e)) = self.keys_dir.as_ref().map(|d| save_node_keys(d, &self.pub_node, &keys)) {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("clé du Nœud non enregistrée : {e}")));
        }
        self.set_node_keys(keys)?;
        self.attached.get().cloned().ok_or(ExchangeError::Unexpected)
    }

    /// Clé de signature hybride retenue de ce Nœud
    /// (`agilite.signature-mldsa#identites`).
    pub fn node_signer(&self) -> Option<Id> {
        s3m_protocol::exchange::split_node_keys(&self.attached.get()?.node_keys).map(|(_, s)| s)
    }

    /// Clés du Nœud, si elles sont connues (publiées avec l'attachement).
    pub fn node_keys(&self) -> Option<Vec<u8>> {
        self.attached.get().map(|a| a.node_keys.clone())
    }

    /// Le Nœud a-t-il échoué récemment (requêtes court-circuitées) ?
    pub fn is_down(&self) -> bool {
        self.down.lock().unwrap().is_some_and(|t| t.elapsed() < DOWN_HOLD)
    }

    /// Racine connue de cet appareil : son descripteur scellé accompagnera
    /// sa validation (`crypto.k-self#k-root`).
    pub fn note_root(&self, root: &BlockHash, salt: &[u8; 16], key_version: u16) {
        if *root == [0; 32] {
            return;
        }
        let mut r = self.roots.lock().unwrap();
        r.retain(|(h, _, _)| h != root);
        r.push((*root, *salt, key_version));
        let n = r.len();
        if n > 16 {
            r.drain(..n - 16);
        }
    }

    fn seal_for(&self, root: &BlockHash) -> Vec<u8> {
        let known = self.roots.lock().unwrap().iter().find(|(h, _, _)| h == root).copied();
        let Some((_, salt, version)) = known else {
            return Vec::new();
        };
        let mut nonce = [0u8; 12];
        if getrandom::getrandom(&mut nonce).is_err() {
            return Vec::new();
        }
        s3m_core::k_self::seal_root_descriptor(&self.priv_user, root, &salt, version, &nonce)
            .unwrap_or_default()
    }

    /// Ouvre le descripteur scellé `seal` de `root` (`crypto.k-self#k-root`).
    pub fn open_seal(&self, root: &BlockHash, seal: &[u8]) -> Option<([u8; 16], u16)> {
        s3m_core::k_self::open_root_descriptor(&self.priv_user, root, seal)
    }

    /// Versions passées de la racine et durée de conservation du Nœud
    /// (`protocols.historique-versions`).
    pub async fn list_roots(
        &self,
    ) -> Result<(Vec<s3m_protocol::exchange::RootVersion>, u64), ExchangeError> {
        match self.call(Body::ListRoots).await? {
            Response::RootList {
                versions,
                retention_s,
            } => Ok((versions, retention_s)),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// `(détenu, pas encore dispersé)` pour chaque hash
    /// (`protocols.dispersion-transactionnelle#copie-locale`).
    pub async fn block_status(
        &self,
        hashes: &[BlockHash],
    ) -> Result<Vec<(bool, bool)>, ExchangeError> {
        match self
            .call(Body::BlockStatus {
                hashes: hashes.concat(),
            })
            .await?
        {
            Response::BlockStatusAnswer { present, pending } => {
                let bit = |v: &[u8], i: usize| v.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0);
                Ok((0..hashes.len())
                    .map(|i| (bit(&present, i), bit(&pending, i)))
                    .collect())
            }
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Défi du Nœud pour une clé de sécurité (`securite.mfa#utilisateur`).
    /// `Malformed` : Nœud antérieur aux clés.
    pub async fn mfa_challenge(&self, operation: MfaOperation, binding: [u8; 32]) -> Result<Vec<u8>, ExchangeError> {
        let r = self.call(Body::GetMfaChallenge { operation, binding }).await;
        match r {
            Ok(Response::MfaChallenge { nonce, .. }) => {
                self.set_keys_supported(true);
                Ok(nonce)
            }
            Ok(_) => Err(ExchangeError::Unexpected),
            Err(e) => {
                if matches!(e, ExchangeError::Refused(Refusal::Malformed)) {
                    self.set_keys_supported(false);
                }
                Err(e)
            }
        }
    }

    /// Le Nœud accepte les clés de sécurité ; `None` : pas encore demandé.
    pub fn keys_supported(&self) -> Option<bool> {
        *self.keys_supported.lock().unwrap()
    }

    fn set_keys_supported(&self, yes: bool) {
        *self.keys_supported.lock().unwrap() = Some(yes);
    }

    pub async fn add_security_key(&self, r: Registration, name: &str, recovery: Vec<u8>, f: &Factor) -> Result<(), ExchangeError> {
        match self
            .call(Body::AddSecurityKey {
                nonce: r.nonce,
                attestation_object: r.attestation_object,
                client_data_json: r.client_data_json,
                name: name.into(),
                recovery,
                code: f.code.clone(),
                assertion: f.assertion.clone(),
            })
            .await?
        {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    pub async fn remove_security_key(&self, credential_id: &[u8], f: &Factor) -> Result<(), ExchangeError> {
        match self
            .call(Body::RemoveSecurityKey { credential_id: credential_id.to_vec(), code: f.code.clone(), assertion: f.assertion.clone() })
            .await?
        {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Transfère le compte à une nouvelle identité et révoque celle-ci
    /// (`securite.incidents-compromissions#rotation-user`).
    pub async fn rotate_user(
        &self,
        (new_priv, new_user): (&[u8; 32], &[u8; 32]),
        new_salt: &[u8],
        f: &Factor,
        envelopes: Vec<s3m_protocol::rotation::RotationEnvelope>,
    ) -> Result<RotateOutcome, ExchangeError> {
        let keys = self.attached().await?.node_keys;
        let (_, new_salt) = derive_k_attach_as_user(new_priv, &self.pub_node, kem_of(&keys)?, new_salt)?;
        match self
            .call(Body::RotateUser {
                new_user_id: new_user.to_vec(),
                new_salt,
                code: f.code.clone(),
                assertion: f.assertion.clone(),
                envelopes,
            })
            .await?
        {
            Response::UserSuccession(s) => Ok(RotateOutcome::Done(s)),
            Response::Ack { .. } => Ok(RotateOutcome::Done(Vec::new())),
            Response::Deferred { id, due_at } => Ok(RotateOutcome::Deferred { id, due_at }),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Identité remplacée depuis un autre appareil ? `Ok(Some)` : enveloppe
    /// de cet appareil ; `Ok(None)` : remplacée, sans enveloppe pour lui ;
    /// `Refused(Unauthorized)` : pas remplacée
    /// (`securite.incidents-compromissions#autres-appareils`).
    pub async fn fetch_rotation(&self) -> Result<Option<s3m_protocol::rotation::RotationEnvelope>, ExchangeError> {
        match self.call(Body::FetchRotation).await? {
            Response::RotationEnvelope(e) => Ok(Some(e)),
            Response::UserSuccession(_) => Ok(None),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Succession signée de l'ancienne identité vers l'actuelle, demandée
    /// sous l'ancienne une fois l'enveloppe reçue. Vide si le Nœud refuse.
    pub async fn fetch_succession(&self) -> Result<Vec<u8>, ExchangeError> {
        match self.call(Body::FetchRotation).await {
            Ok(Response::UserSuccession(s)) => Ok(s),
            Ok(_) => Err(ExchangeError::Unexpected),
            Err(ExchangeError::Refused(_)) => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }

    /// Active ou remplace le TOTP (`securite.incidents-compromissions#2fa`) ;
    /// `current` : facteur exigé si le MFA est déjà actif.
    pub async fn set_2fa(&self, secret: &[u8], code: &str, recovery: Vec<u8>, current: &Factor) -> Result<(), ExchangeError> {
        match self
            .call(Body::Set2fa { secret: secret.to_vec(), code: code.into(), recovery, current: current.code.clone(), assertion: current.assertion.clone() })
            .await?
        {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Retire le MFA, ou le TOTP seul : `Ok(None)` fait ; différé sans facteur.
    pub async fn remove_2fa(&self, f: &Factor, totp_only: bool) -> Result<Option<(u64, u64)>, ExchangeError> {
        match self.call(Body::Remove2fa { code: f.code.clone(), assertion: f.assertion.clone(), totp_only }).await? {
            Response::Ack { .. } => Ok(None),
            Response::Deferred { id, due_at } => Ok(Some((id, due_at))),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// MFA et opérations différées.
    pub async fn list_pending(&self) -> Result<Security, ExchangeError> {
        match self.call(Body::ListPending).await? {
            // Type d'opération reçu en clé : relu en français pour la
            // logique locale (le tableau de bord le traduit à la sortie).
            Response::PendingList { twofa, mut ops, keys, totp } => {
                for o in &mut ops {
                    o.kind = s3m_protocol::i18n::render_fr(&o.kind);
                }
                Ok(Security { active: twofa, totp: twofa && totp, keys, ops })
            }
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Dernière connexion de chacun de mes appareils, vue par le Nœud.
    pub async fn list_devices(&self) -> Result<Vec<s3m_protocol::exchange::DeviceSeen>, ExchangeError> {
        match self.call(Body::ListDevices).await? {
            Response::DeviceList { devices } => Ok(devices),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    pub async fn cancel_pending(&self, id: u64) -> Result<(), ExchangeError> {
        match self.call(Body::CancelPending { id }).await? {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Oublie les versions remplacées avant `before` (0 : toutes).
    /// `Ok(None)` : fait ; `Ok(Some((id, échéance)))` : différé sans 2FA.
    pub async fn purge_roots(&self, before: u64, f: &Factor) -> Result<Option<(u64, u64)>, ExchangeError> {
        match self.call(Body::PurgeRoots { before, code: f.code.clone(), assertion: f.assertion.clone() }).await? {
            Response::Ack { .. } => Ok(None),
            Response::Deferred { id, due_at } => Ok(Some((id, due_at))),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// `(sel, version)` de `root` d'après le descripteur gardé par le Nœud
    /// (dernière réponse `RootState`) ; `None` s'il manque ou ne s'ouvre pas.
    pub fn root_from_node(&self, root: &BlockHash) -> Option<([u8; 16], u16)> {
        let last = self.last_seal.lock().unwrap().clone()?;
        if last.0 != root.to_vec() {
            return None;
        }
        s3m_core::k_self::open_root_descriptor(&self.priv_user, root, &last.1)
    }

    /// Changement d'identité, avant que l'ancienne clé soit oubliée : la
    /// racine courante peut venir d'un autre appareil, son descripteur est
    /// alors scellé par l'ancienne identité. `self`, session de la nouvelle,
    /// le scelle pour elle (`securite.incidents-compromissions#rotation-user`).
    pub async fn carry_root(&self, old: &NodeSession) -> Result<(), ExchangeError> {
        let (_, cur) = self.commit_root(&[0; 32], &[0; 32]).await?;
        let Ok(cur) = BlockHash::try_from(cur.as_slice()) else { return Ok(()) };
        if cur == [0; 32] || self.root_from_node(&cur).is_some() {
            return Ok(());
        }
        let seal = self.last_seal.lock().unwrap().clone().map(|s| s.1).unwrap_or_default();
        let Some((salt, version)) = old.open_seal(&cur, &seal) else { return Ok(()) };
        self.note_root(&cur, &salt, version);
        self.commit_root(&cur, &cur).await.map(|_| ())
    }

    /// Client d'échange de la session (requêtes vers d'autres Nœuds).
    pub fn client(&self) -> &BlockClient {
        &self.client
    }

    /// `K_attach` de l'attachement (clés de secours).
    /// Erreur tant que le Nœud n'a jamais été joint.
    pub fn k_attach(&self) -> Result<[u8; 32], ExchangeError> {
        self.attached.get().map(|a| a.k_attach).ok_or(ExchangeError::NodeKeys)
    }

    /// `(quota, occupé)` en octets, s'il a été communiqué par le Nœud.
    pub fn space(&self) -> Option<(u64, u64)> {
        *self.space.lock().unwrap()
    }

    async fn call(&self, body: Body) -> Result<Response, ExchangeError> {
        if self.is_down() {
            return Err(ExchangeError::Network("Nœud injoignable (nouvel essai sous peu)".into()));
        }
        self.call_now(body).await
    }

    async fn request_as_user(&self, body: Body) -> Result<Response, ExchangeError> {
        let k = self.attached().await?.k_attach;
        let addr = self.node_addr.lock().unwrap().clone();
        let node_peer = peer_of(&addr).ok_or(ExchangeError::NoPeerId)?;
        let proof = connector_proof(&k, &self.client.peer_id().to_bytes(), &node_peer.to_bytes());
        let credential = Some(Credential::User { user_id: self.pub_user.to_vec(), proof: proof.to_vec() });
        self.client.request(addr, Request { credential, body }).await
    }

    /// Requête sans court-circuit ; mémorise l'état du Nœud.
    async fn call_now(&self, body: Body) -> Result<Response, ExchangeError> {
        let r = self.request_as_user(body).await;
        *self.down.lock().unwrap() = match &r {
            Err(ExchangeError::Network(_)) => Some(std::time::Instant::now()),
            _ => None,
        };
        // Nœud muet : dernier état connu gardé.
        if matches!(r, Ok(_) | Err(ExchangeError::Refused(_))) {
            let refused = matches!(r, Err(ExchangeError::Refused(Refusal::UpgradeRequired)));
            self.outdated.store(refused, std::sync::atomic::Ordering::Relaxed);
        }
        if let Ok(Response::Migrated { notice }) = &r {
            *self.migrated.lock().unwrap() = Some(notice.clone());
            return Err(ExchangeError::Migrated(notice.clone()));
        }
        if let Ok(Response::SaltRotated { new_salt }) = &r {
            return Err(ExchangeError::SaltRotated(new_salt.clone()));
        }
        match &r {
            Ok(Response::SpaceFrozen(a)) => {
                self.guard.lock().unwrap().alert = Some(a.clone());
                return Err(ExchangeError::SpaceFrozen(a.clone()));
            }
            Ok(Response::RootState { alert, approved_root, held_approved, .. }) => {
                *self.guard.lock().unwrap() = SpaceGuard { alert: alert.clone(), approved_root: approved_root.clone(), held_approved: *held_approved };
            }
            _ => {}
        }
        r
    }

    /// Dernière réponse du Nœud : ce logiciel est trop ancien pour lui.
    pub fn update_required(&self) -> bool {
        self.outdated.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Blocage de l'espace d'après la dernière réponse du Nœud.
    pub fn space_guard(&self) -> SpaceGuard {
        self.guard.lock().unwrap().clone()
    }

    /// Demande le blocage de l'espace (`protocols.historique-versions#blocage`) :
    /// `suspect` racine jugée massive, `None` : modification retenue ici.
    pub async fn freeze_space(&self, suspect: Option<&BlockHash>, changed: u32) -> Result<SpaceGuard, ExchangeError> {
        let body = Body::FreezeSpace { suspect_root: suspect.map(|h| h.to_vec()).unwrap_or_default(), changed };
        match self.call(body).await? {
            Response::RootState { .. } => Ok(self.space_guard()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Lève le blocage ; `approve` : la modification est acceptée.
    pub async fn unfreeze_space(&self, approve: bool) -> Result<SpaceGuard, ExchangeError> {
        match self.call(Body::UnfreezeSpace { approve }).await? {
            Response::RootState { .. } => Ok(self.space_guard()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Avis de migration reçu de ce Nœud, s'il y en a un.
    pub fn migrated_notice(&self) -> Option<Vec<u8>> {
        self.migrated.lock().unwrap().clone()
    }

    async fn ack(&self, body: Body) -> Result<u64, ExchangeError> {
        match self.call_now(body).await? {
            Response::Ack { freed } => Ok(freed),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    async fn progress(&self, body: Body) -> Result<s3m_protocol::migration::Progress, ExchangeError> {
        match self.call_now(body).await? {
            Response::MigrationProgress(p) => Ok(p),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Nouveau Nœud : démarre la migration ou renouvelle son autorisation
    /// (`protocols.migration-noeud#deroule`).
    pub async fn start_migration(
        &self,
        grant: s3m_protocol::migration::SignedGrant,
        old_node_addrs: Vec<String>,
    ) -> Result<s3m_protocol::migration::Progress, ExchangeError> {
        self.progress(Body::StartMigration { grant, old_node_addrs }).await
    }

    pub async fn migration_status(&self) -> Result<s3m_protocol::migration::Progress, ExchangeError> {
        self.progress(Body::MigrationStatus).await
    }

    /// Nouveau Nœud : catalogue de l'ancien attachement
    /// (`protocols.migration-noeud#reconstruction`).
    pub async fn handoff_dispersal(&self, pointer: Vec<u8>, k_dispersal_content: [u8; 32]) -> Result<(), ExchangeError> {
        self.ack(Body::HandoffDispersal {
            dispersal_root_pointer: pointer,
            k_dispersal_content: k_dispersal_content.to_vec(),
        })
        .await
        .map(|_| ())
    }

    /// Nouveau Nœud : abandon ; ancien Nœud : autorisation révoquée, gel levé.
    pub async fn cancel_migration(&self, migration_id: &[u8; 16]) -> Result<(), ExchangeError> {
        self.ack(Body::CancelMigration { migration_id: migration_id.to_vec() }).await.map(|_| ())
    }

    /// Nouveau sel d'attachement (`securite.rotation-attachement`).
    pub async fn rotate_attachment(&self, new_salt: &[u8; 16]) -> Result<(), ExchangeError> {
        let keys = self.attached().await?.node_keys;
        let (_, new_salt) = derive_k_attach_as_user(&self.priv_user, &self.pub_node, kem_of(&keys)?, new_salt)?;
        self.ack(Body::RotateAttachment { new_salt }).await.map(|_| ())
    }

    /// Ancien Nœud : gel des écritures, avec l'avis signé.
    pub async fn freeze_for_migration(&self, notice: Vec<u8>) -> Result<(), ExchangeError> {
        self.ack(Body::FreezeForMigration { notice }).await.map(|_| ())
    }

    /// Ancien Nœud : libération des blocs ; rend leur nombre.
    pub async fn conclude_migration(&self, migration_id: &[u8; 16]) -> Result<u64, ExchangeError> {
        self.ack(Body::ConcludeMigration { migration_id: migration_id.to_vec() }).await
    }

    /// Sonde du Nœud (hash nul : `NotFound` prouve qu'il répond), jamais
    /// court-circuitée.
    pub async fn probe(&self) -> Result<Vec<u8>, ExchangeError> {
        match self.call_now(Body::GetBlock { hash: vec![0; 32] }).await? {
            Response::BlockData(d) => Ok(d),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Adresse courante du Nœud.
    pub fn node_addr(&self) -> Multiaddr {
        self.node_addr.lock().unwrap().clone()
    }

    /// `node_id` du Nœud de cette session (d'après son `PeerId`).
    pub fn node_id(&self) -> Option<[u8; 32]> {
        peer_of(&self.node_addr()).as_ref().and_then(crate::usage::node_id_of)
    }

    /// Change l'adresse du Nœud (même identité : la preuve reste valable).
    pub fn set_node_addr(&self, addr: Multiaddr) {
        *self.node_addr.lock().unwrap() = addr;
    }

    pub async fn get_block(&self, hash: &BlockHash) -> Result<Vec<u8>, ExchangeError> {
        match self
            .call(Body::GetBlock {
                hash: hash.to_vec(),
            })
            .await?
        {
            Response::BlockData(d) => Ok(d),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Rend le hash calculé par le Nœud.
    pub async fn put_block(&self, data: Vec<u8>) -> Result<Vec<u8>, ExchangeError> {
        match self.call(Body::PutBlock { data }).await? {
            Response::Stored(h) => Ok(h),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// `Ok((committed, current_root))`.
    pub async fn commit_root(
        &self,
        base: &BlockHash,
        new: &BlockHash,
    ) -> Result<(bool, Vec<u8>), ExchangeError> {
        let body = Body::CommitRoot {
            base_root: base.to_vec(),
            new_root: new.to_vec(),
            root_seal: self.seal_for(new),
        };
        match self.call(body).await? {
            Response::RootState {
                committed,
                current_root,
                quota_bytes,
                used_bytes,
                current_root_seal,
                ..
            } => {
                if quota_bytes > 0 {
                    *self.space.lock().unwrap() = Some((quota_bytes, used_bytes));
                }
                *self.last_seal.lock().unwrap() = Some((current_root.clone(), current_root_seal));
                Ok((committed, current_root))
            }
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Retire un partage chez son Nœud (`protocols.partage#retrait`).
    /// Libère des blocs de l'Utilisateur (`protocols.echange-blocs`
    /// § Libération) ; rend le nombre libéré.
    pub async fn release_blocks(&self, hashes: &[BlockHash]) -> Result<u64, ExchangeError> {
        match self
            .call(Body::ReleaseBlocks {
                hashes: hashes.concat(),
            })
            .await?
        {
            Response::Ack { freed } => Ok(freed),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Blocs de l'Utilisateur encore comptés, après `after` ; `(page, encore)`.
    pub async fn list_blocks(
        &self,
        after: &[u8],
        limit: u32,
    ) -> Result<(Vec<BlockHash>, bool), ExchangeError> {
        match self
            .call(Body::ListBlocks {
                after: after.to_vec(),
                limit,
            })
            .await?
        {
            Response::BlockList { hashes, more } => Ok((
                hashes
                    .chunks(32)
                    .filter_map(|c| c.try_into().ok())
                    .collect(),
                more,
            )),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    pub async fn revoke_share(&self, share_id: &[u8; 32]) -> Result<(), ExchangeError> {
        match self
            .call(Body::RevokeShare {
                share_id: share_id.to_vec(),
            })
            .await?
        {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Messages du Nœud de `seq` supérieur (`protocols.canal-noeud`) et nom
    /// actuel du Nœud (`deploiement.pseudos`).
    pub async fn read_messages(
        &self,
        since_info: u64,
        since_alert: u64,
    ) -> Result<(Vec<s3m_protocol::message::Signed>, Option<String>), ExchangeError> {
        match self
            .call(Body::ReadMessages {
                since_info,
                since_alert,
            })
            .await?
        {
            Response::Messages {
                messages,
                node_name,
            } => Ok((messages, node_name)),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Mesures du Nœud pour cet Utilisateur (`protocols.mesures-flux#getusage`),
    /// avec la latence que cet appareil mesure vers lui.
    pub async fn get_usage(
        &self,
        subject: s3m_protocol::exchange::UsageSubject,
    ) -> Result<s3m_protocol::exchange::UsageReport, ExchangeError> {
        let node = peer_of(&self.node_addr()).as_ref().and_then(crate::usage::node_id_of);
        let latency_ms = node.map_or(0, |n| self.client.meter.lock().unwrap().host_latency(&n));
        match self.call(Body::GetUsage { subject, latency_ms }).await? {
            Response::Usage(r) => Ok(r),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Message de l'Utilisateur à son Nœud.
    pub async fn post_message(&self, text: &str) -> Result<(), ExchangeError> {
        match self
            .call(Body::PostMessage {
                text: text.to_string(),
            })
            .await?
        {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    pub async fn report_incident(&self, hash: &BlockHash) -> Result<(), ExchangeError> {
        match self
            .call(Body::ReportIncident {
                hash: hash.to_vec(),
            })
            .await?
        {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    pub async fn renew_grant(&self, grant_pub: &Id) -> Result<SignedGrant, ExchangeError> {
        let body = Body::RenewGrant {
            grant_pub: grant_pub.to_vec(),
        };
        match self.call(body).await? {
            Response::GrantIssued(g) => Ok(g),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Rattachement automatique (`protocols.partenariat-automatique`) :
    /// rend le quota attribué et, si l'Utilisateur était déjà rattaché sous
    /// un autre sel, ce sel (`#sel-retrouve`) ; vide sinon.
    pub async fn attach(
        &self,
        sig_pub_user: &Id,
        proof: &s3m_core::vdf::VdfProof,
        signature: Vec<u8>,
    ) -> Result<(u64, Vec<u8>), ExchangeError> {
        let body = Body::Attach {
            salt: self.attached().await?.attachment,
            sig_pub_user: sig_pub_user.to_vec(),
            vdf_y: proof.y.clone(),
            vdf_pi: proof.pi.clone(),
            signature,
        };
        match self.call(body).await? {
            Response::Attached { quota_bytes, salt } => Ok((quota_bytes, salt)),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Rattachement sans preuve d'identité : accepté si l'opérateur a déjà
    /// ajouté cet Utilisateur, ou si le Nœud le connaît sous un autre sel,
    /// alors rendu (`protocols.partenariat-automatique#manuel`).
    pub async fn attach_known(&self) -> Result<(u64, Vec<u8>), ExchangeError> {
        let none = s3m_core::vdf::VdfProof { y: Vec::new(), pi: Vec::new() };
        self.attach(&[0; 32], &none, Vec::new()).await
    }

    /// Remet une délégation au (nouveau) Nœud de cette session.
    pub async fn delegate(&self, d: Delegation) -> Result<(), ExchangeError> {
        match self.call(Body::Delegate(d)).await? {
            Response::Ack { .. } => Ok(()),
            _ => Err(ExchangeError::Unexpected),
        }
    }
}

// ------------------------------------------------ autorisation de secours

/// Clé anonyme de l'appareil et autorisation de secours courante.
pub struct GrantKeeper {
    grant_priv: [u8; 32],
    pub grant: Option<SignedGrant>,
}

impl GrantKeeper {
    /// `grant_priv` : 32 o aléatoires propres à l'appareil, jamais dérivés
    /// de l'identité User.
    pub fn new(grant_priv: [u8; 32]) -> Self {
        Self {
            grant_priv,
            grant: None,
        }
    }

    pub fn grant_pub(&self) -> Id {
        s3m_protocol::dht::signer_id(&self.grant_priv)
    }

    /// À renouveler s'il reste moins de la moitié de la durée de validité.
    pub fn needs_renewal(&self, now: u64) -> bool {
        match self.grant.as_ref().and_then(|g| open_grant(g, now).ok()) {
            None => true,
            Some(g) => g.expires_at.saturating_sub(now) < GRANT_TTL_SECONDS / 2,
        }
    }

    /// Renouvelle auprès du Nœud si nécessaire.
    pub async fn refresh(&mut self, node: &NodeSession, now: u64) -> Result<(), ExchangeError> {
        if self.needs_renewal(now) {
            self.grant = Some(node.renew_grant(&self.grant_pub()).await?);
        }
        Ok(())
    }

    /// Lecture de secours d'un fragment chez un partenaire (Nœud injoignable).
    pub async fn fetch_fragment(
        &self,
        client: &BlockClient,
        partner_addr: Multiaddr,
        hash: &BlockHash,
    ) -> Result<Vec<u8>, ExchangeError> {
        let grant = self.grant.clone().ok_or(Refusal::Unauthorized)?;
        let partner = peer_of(&partner_addr).ok_or(ExchangeError::NoPeerId)?;
        let proof = rescue_session_proof(
            &self.grant_priv,
            &client.peer_id().to_bytes(),
            &partner.to_bytes(),
        );
        let req = Request {
            credential: Some(Credential::Rescue { grant, proof }),
            body: Body::FetchFragment {
                hash: hash.to_vec(),
            },
        };
        match client.request(partner_addr, req).await? {
            Response::BlockData(d) => Ok(d),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Challenge d'un fragment chez un partenaire de son Nœud
    /// (`securite.audit-dispersion`) : `SHA-256(fragment ‖ nonce)` rendu.
    pub async fn challenge_fragment(
        &self,
        client: &BlockClient,
        partner_addr: Multiaddr,
        hash: &BlockHash,
        nonce: &[u8; 32],
    ) -> Result<Vec<u8>, ExchangeError> {
        let grant = self.grant.clone().ok_or(Refusal::Unauthorized)?;
        let partner = peer_of(&partner_addr).ok_or(ExchangeError::NoPeerId)?;
        let proof = rescue_session_proof(
            &self.grant_priv,
            &client.peer_id().to_bytes(),
            &partner.to_bytes(),
        );
        let req = Request {
            credential: Some(Credential::Rescue { grant, proof }),
            body: Body::Challenge {
                hash: hash.to_vec(),
                nonce: nonce.to_vec(),
            },
        };
        match client.request(partner_addr, req).await? {
            Response::ChallengeResponse(r) => Ok(r),
            _ => Err(ExchangeError::Unexpected),
        }
    }

    /// Délégation au nouveau Nœud `new_node_id` (perte de l'ancien).
    pub fn delegate_to(&self, new_node_id: &Id, expires_at: u64) -> Result<Delegation, Refusal> {
        let grant = self.grant.clone().ok_or(Refusal::Unauthorized)?;
        Ok(delegate(&self.grant_priv, grant, new_node_id, expires_at))
    }
}

// ------------------------------------------- branchements synchrones

fn block_on<F: std::future::Future>(rt: &tokio::runtime::Handle, f: F) -> F::Output {
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::block_in_place(|| rt.block_on(f))
    } else {
        rt.block_on(f)
    }
}

/// Reconstruction depuis la parité (indexée par l'appelant, qui connaît la
/// stripe et ses partenaires).
pub type Reconstructor = Box<dyn Fn(&BlockHash) -> Option<Vec<u8>> + Send + Sync>;

/// `BlockSource` réseau : chemin normal = `GetBlock` au Nœud.
pub struct NetBlockSource {
    pub session: NodeSession,
    pub runtime: tokio::runtime::Handle,
    pub reconstructor: Reconstructor,
}

impl BlockSource for NetBlockSource {
    fn fetch_from_node(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        block_on(&self.runtime, self.session.get_block(hash)).ok()
    }

    fn reconstruct(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        (self.reconstructor)(hash)
    }
}

/// Lecture locale d'un bloc chiffré en attente d'envoi.
pub type BlockLoader = Box<dyn Fn(&BlockHash) -> Option<Vec<u8>> + Send>;
/// Application locale d'une entrée : `(racine de base, nouvelle racine)`.
pub type RootBuilder = Box<dyn FnMut(&Queued) -> Option<(BlockHash, BlockHash)> + Send>;

/// `ReplaySink` réseau : `WriteBlock` → `PutBlock` (hash vérifié) ;
/// `UpdateEntry` / `DeleteEntry` → nouvelle racine construite localement
/// puis `CommitRoot` (refus = conflit).
pub struct NetReplaySink {
    pub session: NodeSession,
    pub runtime: tokio::runtime::Handle,
    pub load_block: BlockLoader,
    pub build_root: RootBuilder,
}

impl ReplaySink for NetReplaySink {
    fn apply(&mut self, m: &Queued) -> bool {
        match &m.op {
            Op::WriteBlock { block_hash } => {
                let Some(data) = (self.load_block)(block_hash) else {
                    return false;
                };
                block_on(&self.runtime, self.session.put_block(data))
                    .is_ok_and(|h| h == block_hash.to_vec())
            }
            Op::UpdateEntry { .. } | Op::DeleteEntry { .. } => {
                let Some((base, new)) = (self.build_root)(m) else {
                    return false;
                };
                block_on(&self.runtime, self.session.commit_root(&base, &new))
                    .is_ok_and(|(committed, _)| committed)
            }
        }
    }
}
