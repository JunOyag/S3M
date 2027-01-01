//! Exécutable du Nœud — id `deploiement.packaging` (partie node).
//! Réf. spec : docs/07-deploiement/packaging.md.
//!
//! Assemble : identité depuis la phrase de récupération, stockage physique,
//! adaptateur DHT, serveur d'échange de blocs, état persistant (JSON),
//! tâches périodiques (pointeurs de migration, purge des Nœuds silencieux,
//! sauvegarde) et API locale du dashboard.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libp2p::Multiaddr;
use s3m_core::identity_derivation::{derive_identity_seed, mnemonic_to_seed, IdentityRole};
use s3m_protocol::exchange::{
    decode_request, encode_request, Body, Delegation, Request, SILENT_NODE_RETENTION_SECONDS,
};
use s3m_protocol::phrase_backup::{self, Backup, Owner};
use s3m_protocol::phrase_history::{path_of, History as PhraseHistory, Kind};
use s3m_protocol::{mfa, webauthn};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::dht_directory::{chiavdf_verifier, system_clock};
use crate::dispersal_engine::{
    reconcile, run_cycle, CycleReport, DispersalState, EngineConfig, NetFabric,
};
use crate::exchange::{refresh_successors, NodeService, PartnerState, UserAccount};
use crate::exchange::{AttachPolicy, PartnerPolicy, VdfCheck};
use crate::geo::Geo;
use crate::local_http::{ActionFn, Asset, StatusFn};
use crate::schedule::{self, DueInputs, History, Job, Recorder, Step, Wait, Why};
use crate::net::{NatState, NetConfig, RelayLimits};
use crate::partnering::{excluded, run_partnering, score, Net, PartneringConfig, PartneringReport};
use crate::publish::{ensure_node_proof, publish_entry, NodeEntryState};
use crate::recovery::{ConfigOutcome, RestoreState, SnapshotOutcome, UserOrigin};
use crate::snapshot_engine::run_snapshot;
use crate::tombstones::PartnerLedger;
use crate::upkeep::{run_upkeep, UpkeepConfig, UpkeepReport};
use crate::VolumeConfig;

/// Erreurs de l'exécutable.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("configuration : {0}")]
    Config(String),
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),
    #[error("démarrage : {0}")]
    Start(String),
}

/// Réglages de la surveillance de la base du stockage.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreCheck {
    /// Redémarrer le Nœud après l'alerte « base du stockage corrompue »
    /// (sinon : alerte seule, l'opérateur redémarre).
    #[serde(default)]
    pub auto_restart: bool,
}

/// Volume de stockage déclaré.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VolumeSpec {
    pub volume_id: u32,
    pub mount_path: PathBuf,
    pub max_capacity_bytes: u64,
    /// En vidage avant retrait (`protocols.gestion-volumes`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub draining: bool,
}

/// Fichier de configuration (JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Fichier contenant la phrase de récupération (BIP-39) du Nœud.
    pub seed_file: PathBuf,
    #[serde(default)]
    pub identity_index: u32,
    /// Répertoire de la base SQLite et de l'état.
    pub data_dir: PathBuf,
    pub volumes: Vec<VolumeSpec>,
    /// Adresse d'écoute de la pile réseau unique (DHT, échange de blocs,
    /// traversée de NAT ; QUIC sur le même port).
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Anciens réglages (deux ports) : s'ils sont présents, ils remplacent
    /// `listen` — les configurations existantes restent valides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dht_listen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks_listen: Option<String>,
    #[serde(default)]
    pub bootstrap: Vec<String>,
    /// Liste d'amorçage de confiance du réseau, inscrite dans le code
    /// (`network.reseaux#amorcage`), ajoutée à `bootstrap`. Désactivable
    /// (essais isolés, tests).
    #[serde(default = "default_true")]
    pub trusted_bootstrap: bool,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    /// Paramètres de dispersion (k, coef, délai de padding, délai de grâce).
    #[serde(default)]
    pub dispersal: EngineConfig,
    /// Contrôles PoS, analyse de volatilité, scrubbing.
    #[serde(default)]
    pub upkeep: UpkeepConfig,
    /// Adresse publique annoncée dans l'entrée DHT Node (IP joignable par
    /// les Connecteurs et partenaires). Absente : adresse de la box ouverte
    /// par UPnP, sinon aucune adresse directe. Une adresse de réseau local
    /// n'est jamais publiée (`network.traversee-nat#annonce`).
    #[serde(default)]
    pub public_ip: Option<String>,
    /// Port public de l'échange de blocs (défaut : port d'écoute).
    #[serde(default)]
    pub public_port: Option<u16>,
    /// Adresse IPv6 publique déclarée, publiée sans vérification. Absente :
    /// adresses de la machine, publiées une fois vérifiées par un autre Nœud
    /// (`network.traversee-nat#ipv6`).
    #[serde(default)]
    pub public_ip6: Option<String>,
    /// Écoute IPv6 en plus de l'IPv4, même port.
    #[serde(default = "default_true")]
    pub ipv6: bool,
    /// Partenariats automatiques (découverte, score, recrutement, retrait).
    #[serde(default)]
    pub partnering: PartneringConfig,
    /// Acceptation des propositions de partenariat.
    #[serde(default)]
    pub partner_policy: PartnerPolicy,
    /// Rattachement automatique des Utilisateurs (valeur initiale ; modifiable
    /// depuis le dashboard).
    #[serde(default)]
    pub attach: AttachPolicy,
    /// Enregistrer l'adresse IP des Utilisateurs (carte du dashboard).
    #[serde(default = "default_true")]
    pub record_user_ips: bool,
    /// Conservation des versions passées des fichiers (jours ; 0 : aucune,
    /// `protocols.historique-versions`).
    #[serde(default = "default_history_days")]
    pub history_days: u64,
    /// Conservation du journal (jours ; `deploiement.packaging#journal`).
    #[serde(default = "default_journal_days")]
    pub journal_days: u64,
    /// Alertes critiques hors tableau de bord (`deploiement.packaging#alertes`) :
    /// lues ici si elles y sont encore, puis gardées dans les secrets chiffrés
    /// (`crate::secrets`), jamais réécrites en clair.
    #[serde(default, skip_serializing)]
    pub alerts: crate::alerts::AlertConfig,
    /// Surveillance de la base du stockage
    /// (`protocols.stockage-physique#surveillance-base`).
    #[serde(default)]
    pub store_check: StoreCheck,
    /// Seuils d'alerte de la machine (`deploiement.monitoring#seuils`).
    #[serde(default)]
    pub monitoring: crate::monitoring::Thresholds,
    /// Seuils propres à un disque, par point de montage.
    #[serde(default)]
    pub disk_thresholds: crate::monitoring::DiskThresholds,
    /// Ouverture automatique du port sur la box (UPnP). Désactivée dans la
    /// configuration initiale, activée dès l'identité fixée
    /// (`crate::setup::on_identity_fixed`).
    #[serde(default = "default_true")]
    pub upnp: bool,
    /// Service de relais rendu aux Nœuds derrière un NAT.
    #[serde(default = "default_true")]
    pub relay_server: bool,
    #[serde(default)]
    pub relay_limits: RelayLimits,
    /// Relais imposés (`/ip4/…/tcp/…/p2p/<PeerId>`) ; sinon choix automatique.
    #[serde(default)]
    pub relays: Vec<String>,
    /// Réserver des relais même sans NAT détecté.
    #[serde(default)]
    pub force_relay: bool,
    /// Annonce sur le réseau local (mDNS), activée par défaut : le
    /// Connecteur trouve ce Nœud, à configurer ou configuré
    /// (`network.bootstrap#reseau-local`). Jamais dans l'annuaire.
    #[serde(default = "default_true")]
    pub mdns: bool,
    /// Administration à distance par le canal `/s3m/admin/1`
    /// (deploiement.appairage-admin).
    #[serde(default = "default_true")]
    pub remote_admin: bool,
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    /// Série du TOTP dérivé d'une version antérieure : lue pour la
    /// conversion (`crate::secrets::open`), puis retirée du fichier.
    #[serde(default, skip_serializing)]
    pub admin_totp_serial: u32,
    /// Fichier d'origine (modification depuis le dashboard) ; non sérialisé.
    #[serde(skip)]
    pub source: Option<PathBuf>,
}

fn default_journal_days() -> u64 {
    90
}

fn default_history_days() -> u64 {
    crate::exchange::HISTORY_DAYS
}

fn default_true() -> bool {
    true
}

pub fn default_listen() -> String {
    "/ip4/0.0.0.0/tcp/4001".into()
}

pub fn default_admin_listen() -> String {
    format!("/ip4/0.0.0.0/tcp/{}", s3m_protocol::admin::DEFAULT_PORT)
}

fn default_api_port() -> u16 {
    8765
}

impl Config {
    /// Adresses d'écoute effectives : anciens réglages s'ils sont présents
    /// (échange de blocs en premier), sinon `listen`.
    pub fn listen_addrs(&self) -> Vec<String> {
        let mut out: Vec<String> = [&self.blocks_listen, &self.dht_listen]
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        out.dedup();
        if out.is_empty() {
            out.push(self.listen.clone());
        }
        out
    }

    /// Dossiers propres au réseau (`network.reseaux#stockage`) : données dans
    /// `<data_dir>/<réseau>/`, volumes dans `<mount_path>/<réseau>/`.
    pub fn for_network(mut self, n: s3m_protocol::network::Network) -> Self {
        self.data_dir = self.data_dir.join(n.name());
        for v in &mut self.volumes {
            v.mount_path = v.mount_path.join(n.name());
        }
        self
    }

    pub fn load(path: &Path) -> Result<Self, DaemonError> {
        let s = std::fs::read_to_string(path)?;
        let mut c: Config =
            serde_json::from_str(&s).map_err(|e| DaemonError::Config(e.to_string()))?;
        // Chemins relatifs : relatifs au fichier de configuration.
        let base = path.parent().unwrap_or(Path::new("."));
        let abs = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        abs(&mut c.seed_file);
        abs(&mut c.data_dir);
        for v in &mut c.volumes {
            abs(&mut v.mount_path);
        }
        // Publications du catalogue : 60 s au moins
        // (`protocols.dispersion-transactionnelle#orchestration`).
        c.dispersal.publish_interval_s = c.dispersal.publish_interval_s.max(60);
        c.source = Some(path.to_path_buf());
        Ok(c)
    }
}

/// Graine `priv_node` depuis la phrase de récupération.
pub fn node_seed_from_mnemonic(mnemonic: &str, index: u32) -> Result<[u8; 32], DaemonError> {
    let words = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    bip39::Mnemonic::parse_normalized(&words)
        .map_err(|e| DaemonError::Config(format!("phrase de récupération : {e}")))?;
    let seed = mnemonic_to_seed(&words, "").map_err(|e| DaemonError::Config(e.to_string()))?;
    derive_identity_seed(&seed, IdentityRole::Node, index)
        .map_err(|e| DaemonError::Config(e.to_string()))
}

/// `pub_node_recovery` (`m/0x703270'/2'/<index>'`) depuis la phrase.
pub fn node_recovery_pub(mnemonic: &str, index: u32) -> Result<[u8; 32], DaemonError> {
    let words = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    let seed = mnemonic_to_seed(&words, "").map_err(|e| DaemonError::Config(e.to_string()))?;
    let k = derive_identity_seed(&seed, IdentityRole::NodeRecovery, index)
        .map_err(|e| DaemonError::Config(e.to_string()))?;
    Ok(s3m_protocol::dht::signer_id(&k))
}

/// Adresse TCP directe publiée (`network.traversee-nat#annonce`) :
/// adresse et port publics paramétrés, sinon adresse de la box et port
/// ouverts par UPnP, sinon aucune. Jamais une adresse de réseau local, ni
/// une adresse observée par un pair ou celle d'un Nœud d'amorçage.
pub fn announced_direct(c: &Config, nat: &NatState) -> Option<(String, u16)> {
    announced_addr(c).or_else(|| nat.published_tcp())
}

/// Adresses externes déclarées par `public_ip` et `public_ip6` (TCP et QUIC,
/// même port).
pub fn declared_external(c: &Config) -> Vec<Multiaddr> {
    announced_addr(c)
        .into_iter()
        .chain(announced_addr6(c))
        .flat_map(|(ip, port)| {
            let proto = if ip.contains(':') { "ip6" } else { "ip4" };
            [
                format!("/{proto}/{ip}/tcp/{port}"),
                format!("/{proto}/{ip}/udp/{port}/quic-v1"),
            ]
        })
        .filter_map(|a| a.parse().ok())
        .collect()
}

/// Adresse IPv6 paramétrée (`public_ip6`), avec le port d'écoute : aucune
/// traduction de port en IPv6.
pub fn announced_addr6(c: &Config) -> Option<(String, u16)> {
    let ip: std::net::Ipv6Addr = c.public_ip6.as_deref()?.trim().parse().ok()?;
    let port = listen_port(c);
    (port != 0 && c.ipv6 && crate::net::is_public_ip(&ip.into())).then(|| (ip.to_string(), port))
}

/// IP des adresses directes publiées, sans doublon.
pub fn published_ips(direct: Option<&(String, u16)>, addrs: &[String]) -> Vec<std::net::IpAddr> {
    let mut out: Vec<std::net::IpAddr> = Vec::new();
    let of_addrs = addrs.iter().filter_map(|a| crate::partnering::ip_of(a));
    for ip in direct.map(|(ip, _)| ip.clone()).into_iter().chain(of_addrs) {
        if let Ok(ip) = ip.parse() {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    out
}

/// Port TCP de la première adresse d'écoute (0 : choisi au hasard).
fn listen_port(c: &Config) -> u16 {
    c.listen_addrs()
        .first()
        .and_then(|l| l.parse::<Multiaddr>().ok())
        .and_then(|m| {
            m.iter().find_map(|p| match p {
                libp2p::multiaddr::Protocol::Tcp(v) => Some(v),
                _ => None,
            })
        })
        .unwrap_or(0)
}

/// Adresse publique paramétrée : `public_ip` (adresse publique seulement)
/// et `public_port`, à défaut port d'écoute.
pub fn announced_addr(c: &Config) -> Option<(String, u16)> {
    let ip = c.public_ip.clone()?;
    if !ip
        .parse::<std::net::IpAddr>()
        .is_ok_and(|a| crate::net::is_public_ip(&a))
    {
        return None;
    }
    let port = c.public_port.unwrap_or_else(|| listen_port(c));
    (port != 0).then_some((ip, port))
}

/// Réseau des données (`network.reseaux#stockage`) : fichier `network` du
/// dossier de données, écrit au premier démarrage ; des données d'un autre
/// réseau font refuser le démarrage.
pub fn check_network(data_dir: &Path, n: s3m_protocol::network::Network) -> Result<(), DaemonError> {
    let marker = data_dir.join("network");
    match std::fs::read_to_string(&marker) {
        Ok(s) if s.trim() == n.name() => Ok(()),
        Ok(s) => Err(DaemonError::Config(format!(
            "données du réseau {net} : lancez le Nœud avec --net {net}",
            net = s.trim()
        ))),
        Err(_) => {
            std::fs::create_dir_all(data_dir)?;
            std::fs::write(&marker, n.name())?;
            Ok(())
        }
    }
}

/// Nouvelle phrase de récupération de 24 mots.
pub fn generate_mnemonic() -> Result<String, DaemonError> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy).map_err(|e| DaemonError::Start(e.to_string()))?;
    bip39::Mnemonic::from_entropy(&entropy)
        .map(|m| m.to_string())
        .map_err(|e| DaemonError::Start(e.to_string()))
}

// --------------------------------------------------------- état persistant

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn unhex32(s: &str) -> Result<[u8; 32], String> {
    hex::decode(s)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "32 octets attendus".to_string())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedUser {
    pub user_id: String,
    pub salt: String,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub root: String,
    /// Descripteur scellé de la racine (`crypto.k-self#k-root`).
    #[serde(default)]
    pub root_seal: String,
    /// Dernière activité (`protocols.partenariat-automatique#inactivite`).
    #[serde(default)]
    pub last_active: u64,
    /// Durée d'inactivité propre (jours, 0 : éternel).
    #[serde(default)]
    pub inactivity_days: Option<u64>,
    /// Versions passées `(racine, descripteur, validée le, remplacée le)`.
    #[serde(default)]
    pub history: Vec<(String, String, u64, u64)>,
    /// `PeerId` (hex) qui a validé chaque version de `history`, dans le même
    /// ordre (`protocols.historique-versions#blocage`).
    #[serde(default)]
    pub history_by: Vec<String>,
    #[serde(default)]
    pub root_since: u64,
    /// `PeerId` (hex) qui a validé la racine courante.
    #[serde(default)]
    pub root_by: String,
    /// 2FA (`securite.incidents-compromissions#2fa`) : gardé dans les secrets
    /// chiffrés ; présent ici seulement dans un fichier d'une version antérieure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twofa: Option<crate::user2fa::TwoFa>,
    /// Opérations différées.
    #[serde(default)]
    pub pending: Vec<crate::user2fa::Pending>,
    /// Appareils vus `(PeerId hex, première connexion)`.
    #[serde(default)]
    pub devices: Vec<(String, u64)>,
    /// Dernière connexion de chaque appareil `(PeerId hex, instant, IP)`.
    #[serde(default)]
    pub device_seen: Vec<(String, u64, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedPartner {
    pub node_id: String,
    #[serde(default)]
    pub addr: Option<String>,
    pub hosted_for_partner: u64,
    pub hosted_by_partner: u64,
    pub last_tombstone_at: u64,
    pub last_seen: u64,
    /// Échange sur l'offre (`node.PartnerAccount#equilibre`).
    #[serde(default)]
    pub quota: u64,
    #[serde(default)]
    pub trust: u64,
    #[serde(default)]
    pub trust_since: u64,
    #[serde(default)]
    pub proved_at: u64,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub suspended_until: u64,
    /// Début de la dernière maintenance qu'il a déclarée.
    #[serde(default)]
    pub maint_since: u64,
    /// Clé de signature hybride retenue (hex) ; vide : aucune encore.
    #[serde(default)]
    pub signer: String,
}

/// État du service hors blocs (les blocs sont dans le stockage physique).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SavedState {
    /// Le MFA des Utilisateurs est dans `secrets.bin` : son absence est une
    /// perte, jamais « pas de MFA ».
    #[serde(default)]
    pub mfa_in_secrets: bool,
    pub users: Vec<SavedUser>,
    pub partners: Vec<SavedPartner>,
    pub previous_node_ids: Vec<String>,
    pub incidents: Vec<String>,
    /// Délégations reçues, encodées comme requêtes `Delegate`.
    pub delegations: Vec<String>,
    /// Politique de rattachement automatique modifiée depuis le dashboard.
    #[serde(default)]
    pub attach_policy: Option<AttachPolicy>,
    #[serde(default)]
    pub auto_attached: Vec<String>,
    #[serde(default)]
    pub used_attach_identities: Vec<String>,
    /// `(user_id, ip)` de la dernière connexion.
    #[serde(default)]
    pub user_ips: Vec<(String, String)>,
    /// Réserve de secours (limites et déposants accueillis).
    #[serde(default)]
    pub emergency: Option<crate::emergency::EmergencyReserve>,
    /// Canal Nœud ↔ Utilisateurs (clé d'annonce, messages).
    #[serde(default)]
    pub channel: Option<crate::channel::Channel>,
    /// Nom publié du Nœud (`deploiement.pseudos`).
    #[serde(default)]
    pub name: Option<String>,
    /// `(user_id, étiquette)` locales.
    #[serde(default)]
    pub user_labels: Vec<(String, String)>,
    /// Partages retirés (`protocols.partage#retrait`) : propriétaire puis
    /// partage, accolés en hexadécimal ; partage seul avant le 2026-12-31.
    #[serde(default)]
    pub revoked_shares: Vec<String>,
    /// Blocs libérés par leur Utilisateur : `(utilisateur, hash, instant)`.
    #[serde(default)]
    pub released: Vec<(String, String, u64)>,
    /// Instant de l'enregistrement (temps d'arrêt rendu aux Utilisateurs).
    #[serde(default)]
    pub saved_at: u64,
    /// Identités révoquées après rotation.
    #[serde(default)]
    pub revoked_users: Vec<String>,
    /// Rotations d'identité, par ancienne identité (hex).
    #[serde(default)]
    pub rotations: std::collections::BTreeMap<String, crate::rotation::Rotated>,
    /// Gel des suppressions après un saut d'horloge.
    #[serde(default)]
    pub clock_freeze: Option<crate::clock_guard::Freeze>,
    /// Dernière purge des partenaires silencieux.
    #[serde(default)]
    pub last_silent_purge: u64,
    /// Dernier contrôle quotidien de la base du stockage.
    #[serde(default)]
    pub last_store_check: u64,
    /// Migrations sortantes et entrantes (`protocols.migration-noeud`).
    #[serde(default)]
    pub migrations: crate::migration::MigrationBook,
    /// Rotations du sel d'attachement (`securite.rotation-attachement`).
    #[serde(default)]
    pub salts: crate::salt_rotation::SaltBook,
}

impl SavedState {
    pub fn capture(s: &NodeService, addrs: &HashMap<[u8; 32], String>) -> Self {
        let mut users: Vec<SavedUser> = s
            .users
            .iter()
            .map(|(id, u)| SavedUser {
                user_id: hx(id),
                salt: hx(&u.salt),
                quota_bytes: u.quota_bytes,
                used_bytes: u.used_bytes,
                root: hx(&u.root),
                root_seal: s.root_seals.get(id).map(|v| hx(v)).unwrap_or_default(),
                last_active: s.last_active.get(id).copied().unwrap_or(0),
                inactivity_days: s.inactivity_days.get(id).copied(),
                history: s
                    .root_history
                    .get(id)
                    .map(|h| {
                        h.iter()
                            .map(|v| (hx(&v.root), hx(&v.root_seal), v.valid_from, v.replaced_at))
                            .collect()
                    })
                    .unwrap_or_default(),
                history_by: s
                    .root_history
                    .get(id)
                    .map(|h| h.iter().map(|v| hx(&v.committed_by)).collect())
                    .unwrap_or_default(),
                root_since: s.root_since.get(id).copied().unwrap_or(0),
                root_by: s.root_by.get(id).map(|v| hx(v)).unwrap_or_default(),
                twofa: s.twofa.get(id).cloned(),
                pending: s.pending_ops.get(id).cloned().unwrap_or_default(),
                devices: s.devices.get(id).cloned().unwrap_or_default(),
                device_seen: {
                    let mut v: Vec<(String, u64, String)> = s
                        .device_seen
                        .get(id)
                        .map(|m| m.iter().map(|(p, (t, ip))| (p.clone(), *t, ip.clone())).collect())
                        .unwrap_or_default();
                    v.sort();
                    v
                },
            })
            .collect();
        users.sort_by(|a, b| a.user_id.cmp(&b.user_id));
        let mut partners: Vec<SavedPartner> = s
            .partners
            .iter()
            .map(|(id, p)| SavedPartner {
                node_id: hx(id),
                addr: addrs.get(id).cloned(),
                hosted_for_partner: p.ledger.hosted_for_partner,
                hosted_by_partner: p.ledger.hosted_by_partner,
                last_tombstone_at: p.ledger.last_tombstone_at,
                last_seen: p.last_seen,
                quota: p.quota,
                trust: p.trust,
                trust_since: p.trust_since,
                proved_at: p.proved_at,
                failures: p.failures,
                suspended_until: p.suspended_until,
                maint_since: p.maint_since,
                signer: if p.signer == [0; 32] { String::new() } else { hx(&p.signer) },
            })
            .collect();
        partners.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        Self {
            mfa_in_secrets: false,
            saved_at: system_clock()(),
            revoked_users: sorted(s.revoked_users.iter().map(|i| hx(i))),
            rotations: s.rotations.iter().map(|(u, r)| (hx(u), r.clone())).collect(),
            clock_freeze: s.clock_freeze.clone(),
            last_silent_purge: s.last_silent_purge,
            last_store_check: s.last_store_check,
            users,
            partners,
            previous_node_ids: s.previous_node_ids.iter().map(|i| hx(i)).collect(),
            incidents: s.incidents.iter().map(|i| hx(i)).collect(),
            delegations: s
                .delegations
                .iter()
                .map(|d| {
                    hx(&encode_request(&Request {
                        credential: None,
                        body: Body::Delegate(d.clone()),
                    }))
                })
                .collect(),
            attach_policy: Some(s.attach_policy),
            auto_attached: sorted(s.auto_attached.iter().map(|i| hx(i))),
            used_attach_identities: sorted(s.used_attach_identities.iter().map(|i| hx(i))),
            user_ips: {
                let mut v: Vec<(String, String)> = s
                    .last_user_ip
                    .iter()
                    .map(|(u, ip)| (hx(u), ip.clone()))
                    .collect();
                v.sort();
                v
            },
            emergency: Some(s.emergency.clone()),
            channel: Some(s.channel.clone()),
            name: s.name.clone(),
            user_labels: sorted_pairs(&s.user_labels),
            revoked_shares: sorted(
                s.revoked_shares.iter().flat_map(|(u, l)| l.iter().map(move |x| format!("{}{}", hx(u), hx(x)))),
            ),
            migrations: s.migrations.clone(),
            salts: s.salts.clone(),
            released: {
                let mut v: Vec<(String, String, u64)> = s
                    .released
                    .iter()
                    .flat_map(|(u, m)| m.iter().map(move |(h, t)| (hx(u), hx(h), *t)))
                    .collect();
                v.sort();
                v
            },
        }
    }

    /// Restaure dans `s` ; rend les adresses des partenaires.
    pub fn restore(&self, s: &mut NodeService) -> Result<HashMap<[u8; 32], String>, String> {
        let mut addrs = HashMap::new();
        for u in &self.users {
            s.users.insert(
                unhex32(&u.user_id)?,
                UserAccount {
                    salt: hex::decode(&u.salt).map_err(|e| e.to_string())?,
                    quota_bytes: u.quota_bytes,
                    used_bytes: u.used_bytes,
                    root: unhex32(&u.root)?,
                },
            );
            if let Ok(v) = hex::decode(&u.root_seal) {
                if !v.is_empty() {
                    s.root_seals.insert(unhex32(&u.user_id)?, v);
                }
            }
            if u.last_active > 0 {
                s.last_active.insert(unhex32(&u.user_id)?, u.last_active);
            }
            if let Some(d) = u.inactivity_days {
                s.inactivity_days.insert(unhex32(&u.user_id)?, d);
            }
            if !u.history.is_empty() {
                let h = u
                    .history
                    .iter()
                    .enumerate()
                    .map(|(i, (r, seal, from, at))| s3m_protocol::exchange::RootVersion {
                        root: hex::decode(r).unwrap_or_default(),
                        root_seal: hex::decode(seal).unwrap_or_default(),
                        valid_from: *from,
                        replaced_at: *at,
                        committed_by: u.history_by.get(i).and_then(|b| hex::decode(b).ok()).unwrap_or_default(),
                    })
                    .collect();
                s.root_history.insert(unhex32(&u.user_id)?, h);
            }
            if u.root_since > 0 {
                s.root_since.insert(unhex32(&u.user_id)?, u.root_since);
            }
            if let Ok(by) = hex::decode(&u.root_by) {
                if !by.is_empty() {
                    s.root_by.insert(unhex32(&u.user_id)?, by);
                }
            }
            if let Some(t) = &u.twofa {
                s.twofa.insert(unhex32(&u.user_id)?, t.clone());
            }
            if !u.pending.is_empty() {
                s.pending_ops.insert(unhex32(&u.user_id)?, u.pending.clone());
            }
            if !u.devices.is_empty() {
                s.devices.insert(unhex32(&u.user_id)?, u.devices.clone());
            }
            if !u.device_seen.is_empty() {
                s.device_seen.insert(
                    unhex32(&u.user_id)?,
                    u.device_seen.iter().map(|(p, t, ip)| (p.clone(), (*t, ip.clone()))).collect(),
                );
            }
        }
        for p in &self.partners {
            let id = unhex32(&p.node_id)?;
            if let Some(a) = &p.addr {
                addrs.insert(id, a.clone());
            }
            s.partners.insert(
                id,
                PartnerState {
                    ledger: PartnerLedger {
                        hosted_for_partner: p.hosted_for_partner,
                        hosted_by_partner: p.hosted_by_partner,
                        last_tombstone_at: p.last_tombstone_at,
                    },
                    last_seen: p.last_seen,
                    quota: p.quota,
                    trust: p.trust,
                    trust_since: p.trust_since,
                    proved_at: p.proved_at,
                    failures: p.failures,
                    suspended_until: p.suspended_until,
                    negotiated_at: 0,
                    maint_since: p.maint_since,
                    maint_last: p.maint_since,
                    signer: if p.signer.is_empty() { [0; 32] } else { unhex32(&p.signer)? },
                },
            );
        }
        s.previous_node_ids = self
            .previous_node_ids
            .iter()
            .map(|i| unhex32(i))
            .collect::<Result<_, _>>()?;
        s.incidents = self
            .incidents
            .iter()
            .map(|i| unhex32(i))
            .collect::<Result<_, _>>()?;
        if let Some(p) = self.attach_policy {
            s.attach_policy = p;
        }
        if let Some(e) = &self.emergency {
            s.emergency = e.clone();
            s.emergency.migrate_legacy();
        }
        if let Some(c) = &self.channel {
            s.channel = c.clone();
        }
        s.name = self.name.clone();
        for (u, l) in &self.user_labels {
            s.user_labels.insert(unhex32(u)?, l.clone());
        }
        for (u, h, t) in &self.released {
            s.released
                .entry(unhex32(u)?)
                .or_default()
                .insert(unhex32(h)?, *t);
        }
        for x in &self.revoked_shares {
            match x.split_at_checked(64).filter(|(_, share)| !share.is_empty()) {
                Some((u, share)) => {
                    s.revoked_shares.entry(unhex32(u)?).or_default().insert(unhex32(share)?);
                }
                // Propriétaire inconnu : reste retiré pour chaque Utilisateur.
                None => {
                    let id = unhex32(x)?;
                    for u in s.users.keys() {
                        s.revoked_shares.entry(*u).or_default().insert(id);
                    }
                }
            }
        }
        for u in &self.auto_attached {
            s.auto_attached.insert(unhex32(u)?);
        }
        for u in &self.revoked_users {
            s.revoked_users.insert(unhex32(u)?);
        }
        for (u, r) in &self.rotations {
            s.rotations.insert(unhex32(u)?, r.clone());
        }
        s.clock_freeze = self.clock_freeze.clone();
        s.last_silent_purge = self.last_silent_purge;
        s.last_store_check = self.last_store_check;
        s.migrations = self.migrations.clone();
        s.salts = self.salts.clone();
        for u in &self.used_attach_identities {
            s.used_attach_identities.insert(unhex32(u)?);
        }
        for (u, ip) in &self.user_ips {
            s.last_user_ip.insert(unhex32(u)?, ip.clone());
        }
        s.delegations = self
            .delegations
            .iter()
            .map(|d| {
                let bytes = hex::decode(d).map_err(|e| e.to_string())?;
                match decode_request(&bytes).map_err(|e| e.to_string())?.body {
                    Body::Delegate(d) => Ok::<Delegation, String>(d),
                    _ => Err("délégation attendue".into()),
                }
            })
            .collect::<Result<_, _>>()?;
        Ok(addrs)
    }
}

fn sorted_pairs(m: &HashMap<[u8; 32], String>) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = m.iter().map(|(k, l)| (hx(k), l.clone())).collect();
    v.sort();
    v
}

fn sorted(it: impl Iterator<Item = String>) -> Vec<String> {
    let mut v: Vec<String> = it.collect();
    v.sort();
    v
}

/// Lecture de l'état (absent : état vide).
pub fn load_state(path: &Path) -> Result<SavedState, DaemonError> {
    match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).map_err(|e| DaemonError::Config(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SavedState::default()),
        Err(e) => Err(e.into()),
    }
}

/// Écriture atomique (fichier temporaire puis renommage).
pub fn save_state(path: &Path, st: &SavedState) -> Result<(), DaemonError> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(st).expect("sérialisable"))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

// ------------------------------------------------------------- dashboard

pub const ASSETS: &[Asset] = &[
    (
        "logo.png",
        "image/png",
        include_bytes!("../dashboard/logo.png"),
    ),
    (
        "index.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/index.html"),
    ),
    (
        "app.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/app.js"),
    ),
    (
        "i18n.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/i18n.js"),
    ),
    (
        "bip39.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/bip39.js"),
    ),
    (
        "flux.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/flux.html"),
    ),
    (
        "flux.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/flux.js"),
    ),
    (
        "planification.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/planification.html"),
    ),
    (
        "monitoring.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/monitoring.html"),
    ),
    (
        "monitoring.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/monitoring.js"),
    ),
    (
        "planification.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/planification.js"),
    ),
    (
        "map.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/map.html"),
    ),
    (
        "map.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/map.js"),
    ),
    (
        "world.json",
        "application/json",
        include_bytes!("../dashboard/world.json"),
    ),
];

/// État de la mise à jour de la base de géolocalisation.
#[derive(Default)]
pub struct GeoipState {
    pub running: bool,
    /// Dernier résultat : `None` = réussie, `Some(erreur)` sinon.
    pub last: Option<Option<String>>,
    /// Précision obtenue lors de la dernière réussite (repli éventuel).
    pub note: Option<String>,
}

/// Une restauration reste-t-elle à faire (`deploiement.disaster-recovery`) ?
fn restore_pending(sh: &Shared) -> bool {
    let st = sh.restore.lock().unwrap().clone();
    st.is_some_and(|r| r.frozen() || !r.pending_users().is_empty())
        || !sh.service.lock().unwrap().restoring.is_empty()
}

/// Espace de secours vu du dashboard (`protocols.espace-secours`).
#[derive(Default)]
pub struct EmergencyUi {
    /// Dernière séquence d'entrée de secours entièrement intégrée, par Utilisateur.
    pub seen: HashMap<[u8; 32], u64>,
    /// Dernier tour d'intégration au retour : `(instant, bilan)`.
    pub last: Option<(u64, crate::emergency::ReturnReport)>,
    /// Dépôts oubliés purgés depuis le démarrage.
    pub purged: usize,
}

/// Gestion des volumes vue du dashboard (`protocols.gestion-volumes`).
#[derive(Default)]
pub struct VolumesUi {
    /// Liste des actions saisies, appliquées d'un coup.
    pub draft: Vec<crate::volumes::Change>,
    pub imports: std::collections::BTreeMap<u32, crate::volumes::ImportCounts>,
    /// Journal : `(instant Unix, action)`.
    pub events: Vec<(u64, String)>,
}

impl VolumesUi {
    pub fn log(&mut self, e: String) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.events.push((now, s3m_protocol::i18n::english(&e)));
        if self.events.len() > 1000 {
            self.events.remove(0);
        }
    }
}

/// Contexte partagé par le dashboard et les tâches.
pub struct Shared {
    /// Démarrage du Nœud (instant Unix).
    pub started_at: u64,
    pub service: Arc<crate::service_lock::ServiceLock<NodeService>>,
    pub addrs: Arc<Mutex<HashMap<[u8; 32], String>>>,
    pub dispersal: tokio::sync::Mutex<DispersalState>,
    /// Dernier cycle de dispersion : `(instant, bilan)`.
    pub last_cycle: Mutex<Option<(u64, CycleReport)>>,
    /// Dernier état lu (partenaires, contrôles, snapshot), gardé pendant un
    /// cycle (état de dispersion verrouillé) : voir [`dispersal_view`].
    pub dispersal_view: Mutex<DispersalView>,
    /// Dispersion par utilisateur et entrées DHT des utilisateurs, telles
    /// que lues avant le cycle en cours (même rôle).
    pub users_dispersal_view: Mutex<Option<Value>>,
    pub users_republish_view: Mutex<Vec<(String, u64, u64)>>,
    /// Début du cycle en cours (état de dispersion verrouillé), sinon `None`.
    pub cycle_since: Mutex<Option<u64>>,
    /// Dernier taux de redondance calculé `(global, plus faible stripe)`,
    /// gardé pendant un cycle de dispersion.
    pub last_redundancy: Mutex<Option<(f64, f64)>>,
    /// Dernier cycle de contrôle : `(instant, bilan)`.
    pub last_upkeep: Mutex<Option<(u64, UpkeepReport)>>,
    /// Canaux d'alerte (modifiables à chaud) et alertes déjà envoyées.
    pub alert_cfg: Mutex<crate::alerts::AlertConfig>,
    /// Santé des sauvegardes de l'état de dispersion et de la base
    /// (`protocols.stockage-physique#surveillance-base`).
    pub save_health: Mutex<crate::dispersal_db::SaveHealth>,
    /// `store_check.auto_restart`, modifiable à chaud.
    pub store_auto_restart: std::sync::atomic::AtomicBool,
    pub alerts_sent: Mutex<std::collections::BTreeMap<String, u64>>,
    /// Usage de la machine (`deploiement.monitoring`).
    pub monitor: Arc<Mutex<crate::monitoring::Monitor>>,
    /// Entrée DHT Node.
    pub node_entry: Arc<Mutex<NodeEntryState>>,
    /// `NodeSnapshotPointer` courant (sérialisé).
    pub snapshot_pointer: Mutex<Option<Vec<u8>>>,
    /// Résultat de la restauration au démarrage, s'il y en a eu une.
    /// Restauration automatique (`deploiement.disaster-recovery`), si une
    /// a eu lieu ou est en cours.
    pub restore: Mutex<Option<RestoreState>>,
    pub excluded: Arc<Mutex<std::collections::HashSet<[u8; 32]>>>,
    /// Traversée de NAT.
    pub nat: Arc<Mutex<NatState>>,
    pub geo: std::sync::RwLock<Geo>,
    /// Mise à jour de la base de géolocalisation lancée depuis le dashboard.
    pub geoip: Mutex<GeoipState>,
    pub last_partnering: Mutex<Option<(u64, PartneringReport)>>,
    pub config: Config,
    /// Administration à distance : graine `priv_node`, affichage du QR code
    /// jusqu'à, serveur.
    pub priv_node: [u8; 32],
    /// Secrets chiffrés sur le disque (`crate::secrets`).
    pub secrets: Mutex<crate::secrets::Store>,
    /// Changements de configuration en attente de publication.
    pub config_changes: Mutex<crate::config_backup::Debounce>,
    pub admin_reveal_until: Mutex<Option<u64>>,
    /// 2FA de l'opérateur et actions critiques différées (`crate::node2fa`).
    pub node2fa: Mutex<crate::node2fa::State>,
    /// Défis des clés de sécurité de l'opérateur.
    pub operator_challenges: Mutex<OperatorChallenges>,
    /// Port du tableau de bord local : origine exigée des clés de sécurité.
    pub dashboard_port: u16,
    /// Phrase secrète du Nœud, gardée en mémoire pour la preuve de la
    /// phrase avant le 2FA (`securite.incidents-compromissions#preuve-phrase`).
    pub phrase: String,
    pub phrase_proof: Mutex<s3m_protocol::phrase_proof::State>,
    /// Affichages et vérifications de la phrase
    /// (`deploiement.packaging#historique-phrase`).
    pub phrase_history: Mutex<PhraseHistory>,
    pub admin: Mutex<Option<crate::admin::AdminServer>>,
    /// Brouillon et suivi de la gestion des volumes.
    pub volumes_ui: Mutex<VolumesUi>,
    /// Nœuds à retirer de la liste noire (dashboard), appliqués au prochain
    /// tour si l'état de dispersion est occupé.
    pub unblacklist: Mutex<Vec<String>>,
    /// Réhabilitation des partenaires en retrait demandée (dashboard).
    pub rehabilitate: std::sync::atomic::AtomicBool,
    /// Redémarrage demandé depuis le dashboard (traité par l'exécutable).
    pub restart: tokio::sync::Notify,
    /// Journal du processus : `(instant Unix, événement)`, borné.
    pub journal: Mutex<Vec<(u64, String)>>,
    /// Traitements programmés (`deploiement.packaging#planification`).
    pub schedule: Arc<Recorder>,
    pub schedule_history: Mutex<History>,
    pub emergency_ui: Mutex<EmergencyUi>,
    pub peer_id: String,
    pub blocks_addr: Option<String>,
    pub dht_addr: Option<String>,
}

/// État présenté par le dashboard Nœud.
pub fn status(sh: &Shared, now: u64) -> Value {
    let mut v = status_base(sh, now);
    let (forms, pending) = config_forms(sh);
    if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
        // Réglages en attente d'un redémarrage : en bandeau sur l'accueil.
        a.push(json!({ "nom": "restart_node", "titre": "Redémarrage",
            "mise_en_avant": !pending.is_empty(),
            "texte": (!pending.is_empty()).then(|| format!("Réglages enregistrés, actifs au prochain redémarrage : {}", pending.join(", "))),
            "libellé": "Redémarrer le Nœud", "champs": [],
            "confirmer": "Redémarrer le Nœud ? Il est indisponible quelques secondes ; l'état est enregistré avant l'arrêt. Le tableau de bord se recharge ensuite." }));
        a.extend(forms);
    }
    v["journal"] = journal_rows(sh);
    // Sections faites de leurs seuls réglages (`settings::section`).
    v["adresses et ports"] = json!({});
    v["accueil des partenaires"] = json!({});
    v["historique des versions"] = json!({});
    v["alertes"] = json!({ "_contenu": {
            "seuils du processeur, de la mémoire et des disques": "écran Monitoring (mode expert)",
            "_liens": { "seuils du processeur, de la mémoire et des disques": { "page": "monitoring" } },
        }, "_formulaires": [{ "nom": "test_alerts", "style": "secondary",
        "libellé": "Envoyer une alerte d'essai", "champs": [] }] });
    v["géolocalisation"] = json!({ "_contenu": geoip_status(sh), "_formulaires": [{ "nom": "geoip_update", "style": "secondary",
        "libellé": "Mettre à jour la base de géolocalisation", "champs": [] }] });
    v["republication DHT"] = republication_status(sh);
    volumes_status(sh, &mut v);
    v["administration à distance"] = admin_status(sh);
    secrets_status(sh, &mut v);
    v["phrase secrète du Nœud"] = vault_status(sh);
    v["configuration"] = json!({
        "fichier": sh.config.source.as_ref().map(|p| p.display().to_string()),
        "en attente de redémarrage": if pending.is_empty() { json!("rien") } else { json!(pending) },
    });
    let now = system_clock()();
    v["processus"] = json!({
        "version": crate::BUILD.version,
        "date de build": crate::BUILD.unix,
        "démarré le": sh.started_at,
        "en marche depuis (min)": now.saturating_sub(sh.started_at) / 60,
    });
    // Bas du menu (`deploiement.packaging#version`).
    v["logiciel"] = json!({ "version": crate::BUILD.version, "date de build": crate::BUILD.unix });
    mark_cycle(sh, &mut v);
    v["résumé"] = node_summary(&v);
    update_status(sh, &mut v);
    // Défaillances matérielles des volumes : alerte à l'opérateur.
    let faults = disk_alerts(sh);
    let n_faults = faults.len();
    if n_faults > 0 {
        let first = faults[0]["alerte"].as_str().unwrap_or("").to_string();
        v["alertes matérielles"] = json!(faults);
        if let Some(cards) = v["résumé"].as_array_mut() {
            cards.insert(0, json!({ "libellé": "Disques", "valeur": format!("{n_faults} alerte(s)"),
                "détail": first, "état": "probleme", "page": "accueil" }));
        }
    }
    let freeze = sh.service.lock().unwrap().clock_freeze.clone();
    if let Some(f) = &freeze {
        let text = crate::clock_guard::describe(f);
        v["horloge"] = json!({
            "_contenu": { "alerte": text, "détectée le": format!("le {}", f.at), "heure actuelle de la machine": format!("le {}", system_clock()()) },
            "_formulaires": [{ "nom": "clock_confirm", "libellé": "L'heure est juste : reprendre", "champs": [],
                "confirmer": "L'heure affichée par cette machine est-elle juste ? Les suppressions liées au temps reprendront aussitôt (utilisateurs inactifs, versions expirées, partenaires silencieux, dépôts de secours)." }],
        });
        if let Some(cards) = v["résumé"].as_array_mut() {
            cards.insert(0, json!({ "libellé": "Horloge", "valeur": "à vérifier", "détail": text, "état": "probleme", "page": "accueil" }));
        }
        v["à signaler"] = json!(format!("Horloge à vérifier : {text}"));
    }
    let in_maintenance = sh.service.lock().unwrap().maintenance;
    if in_maintenance {
        let m = v.pointer("/contrôles et réparation/maintenance").cloned().unwrap_or(Value::Null);
        v["maintenance"] = m.clone();
        if let Some(cards) = v["résumé"].as_array_mut() {
            cards.insert(0, json!({ "libellé": "Maintenance", "valeur": format!("{} / {} blocs reconstruits",
                m["blocs reconstruits"].as_u64().unwrap_or(0), m["blocs d'Utilisateurs perdus"].as_u64().unwrap_or(0)),
                "détail": "Stockage perdu : reconstruction depuis le réseau", "état": "probleme", "page": "accueil" }));
        }
    }
    // Signalé une fois à l'ouverture du tableau de bord, et en bandeau sur
    // la page Messages.
    let unread = sh.service.lock().unwrap().channel.inbox.unread(None);
    if unread > 0 {
        if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
            a.push(json!({ "nom": "mark_all_user_messages_read", "mise_en_avant": true,
                "titre": format!("{unread} message{} d'utilisateur non lu{}", if unread > 1 { "s" } else { "" }, if unread > 1 { "s" } else { "" }),
                "texte": "Cliquez sur une conversation pour la lire, ou marquez tout comme lu.",
                "libellé": "Tout marquer comme lu", "style": "secondary", "champs": [] }));
        }
        v["à signaler"] = json!(format!(
            "{unread} message{} d'utilisateur non lu{} : page Messages",
            if unread > 1 { "s" } else { "" },
            if unread > 1 { "s" } else { "" }
        ));
    }
    if n_faults > 0 {
        v["à signaler"] = json!(format!(
            "Alerte disque : {n_faults} défaillance(s) de volume — voir la vue d'ensemble, section « Alertes matérielles »"
        ));
    }
    // `groupe` : entrée du menu ; ses écrans en sont les onglets. Les
    // réglages s'affichent et se modifient dans leur section (`section` de
    // chaque action) : aucun écran ne les regroupe. `expert` : écran masqué en
    // mode simple, seule différence entre les deux modes.
    v["pages"] = json!([
        { "id": "accueil", "titre": "Accueil", "résumé": true, "carte": true,
          "sections": ["opérations critiques en attente", "horloge", "alertes matérielles", "maintenance", "restauration", "alertes d'intégrité signalées", "santé du nœud", "équilibre du stockage", "identité"], "actions": ["restart_node"] },
        { "id": "securite", "titre": "Sécurité", "sections": ["opérations critiques en attente", "phrase de récupération du Nœud", "historique de la phrase du Nœud", "2FA du nœud", "clés de sécurité du nœud", "phrase secrète du Nœud", "remplacement de ce nœud"], "actions": [] },
        { "id": "utilisateurs", "titre": "Utilisateurs", "groupe": "Utilisateurs",
          "sections": ["utilisateurs rattachés", "rattachement automatique", "historique des versions"], "actions": [] },
        { "id": "messages", "titre": "Messages", "groupe": "Utilisateurs",
          "sections": ["messages des utilisateurs", "messages envoyés", "clé d'annonce"],
          "actions": ["mark_all_user_messages_read", "send_message", "create_announce_key", "replace_announce_key", "send_alert"] },
        { "id": "volumes", "titre": "Disques", "groupe": "Stockage",
          "sections": ["volumes", "liste des actions", "remplacer un disque", "imports de volumes", "journal des volumes"],
          "actions": ["volume_apply", "volume_draft_clear"] },
        { "id": "secours", "titre": "Espace de secours", "groupe": "Stockage",
          "sections": ["espace de secours"], "actions": [] },
        { "id": "stockage", "titre": "Protection", "groupe": "Stockage", "expert": true,
          "sections": ["dispersion", "contrôles et réparation", "snapshot du nœud"], "actions": [] },
        { "id": "partenaires", "titre": "Partenaires", "groupe": "Réseau", "carte": true,
          "sections": ["partenaires", "accueil des partenaires", "recherche de partenaires"], "actions": ["add_partner", "rehabilitate_partners"] },
        { "id": "flux", "titre": "Flux et espace", "groupe": "Réseau", "cadre": "flux.html", "sections": [], "actions": [] },
        { "id": "carte", "titre": "Carte du monde", "groupe": "Réseau", "cadre": "map.html", "sections": [], "actions": [] },
        { "id": "geolocalisation", "titre": "Géolocalisation", "groupe": "Réseau", "sections": ["géolocalisation"], "actions": [] },
        { "id": "reseau", "titre": "Connexion", "groupe": "Réseau", "expert": true,
          "sections": ["adresses et ports", "traversée de NAT", "annuaire (entrée Node)", "republication DHT"], "actions": [] },
        { "id": "distance", "titre": "Administration à distance", "groupe": "Système",
          "sections": ["administration à distance"], "actions": [] },
        { "id": "alertes", "titre": "Alertes", "groupe": "Système", "sections": ["alertes"], "actions": [] },
        { "id": "planification", "titre": "Planification", "groupe": "Système", "expert": true, "cadre": "planification.html", "sections": [], "actions": [] },
        { "id": "monitoring", "titre": "Monitoring", "groupe": "Système", "expert": true, "cadre": "monitoring.html", "sections": [], "actions": [] },
        { "id": "journal", "titre": "Journal", "groupe": "Système", "expert": true, "sections": ["journal"], "actions": [] },
        { "id": "diagnostic", "titre": "Diagnostic", "groupe": "Système", "expert": true, "autres": true,
          "sections": ["processus", "configuration", "migration"], "actions": [] }
    ]);
    v["remplacement de ce nœud"] = replacement_status(sh);
    node2fa_status(sh, &mut v);
    phrase_status(sh, &mut v);
    // En-tête : la page est celle du Nœud lui-même.
    v["moteur"] = json!("noeud");
    balance_status(sh, &mut v);
    store_status(sh, &mut v);
    simple_pages(&mut v);
    users_buttons(&mut v);
    v
}

/// Voyants de santé, guide de remplacement d'un disque, et mode simple
/// (`deploiement.packaging#modes`) : les écrans du mode expert, moins ceux
/// marqués `expert`.
fn simple_pages(v: &mut Value) {
    let voyant = |ok: Option<bool>, quoi: &str, etat: String, faire: &str| {
        json!({ "": match ok { Some(true) => "🟢", Some(false) => "🔴", None => "🟠" },
                "domaine": quoi, "état": etat, "que faire": faire })
    };
    let alerts = v["alertes matérielles"].as_array().map_or(0, |a| a.len());
    let disks = if alerts > 0 {
        voyant(Some(false), "Disques", format!("{alerts} alerte(s) : {}", v["alertes matérielles"][0]["alerte"].as_str().unwrap_or("")),
            "Voir les alertes ci-dessus, puis l'écran Disques.")
    } else if v.get("maintenance").is_some_and(|m| !m.is_null()) {
        voyant(None, "Disques", "maintenance en cours : reconstruction depuis le réseau".into(), "Rien à faire : le Nœud répare seul.")
    } else {
        voyant(Some(true), "Disques", "en bon état".into(), "")
    };
    let reach = v.pointer("/traversée de NAT/joignabilité").and_then(|x| x.as_str()).unwrap_or("inconnue").to_string();
    let net_ok = reach.contains("public") || reach.contains("direct");
    let net = voyant(
        if net_ok { Some(true) } else if reach == "inconnue" { None } else { Some(false) },
        "Réseau",
        format!("joignabilité : {reach}"),
        if net_ok { "" } else { "Vérifiez la connexion Internet ; derrière une box, l'ouverture automatique du port (UPnP) aide les autres Nœuds à vous joindre." },
    );
    let partners = v["partenaires"].as_array().map_or(0, |a| a.len());
    let wanted = v.pointer("/recherche de partenaires/partenaires visés").and_then(|x| x.as_u64()).unwrap_or(0) as usize;
    let part = voyant(
        Some(partners >= wanted.clamp(1, 4)),
        "Partenaires",
        format!("{partners} partenaire(s) gardent vos copies de secours (objectif : {wanted})"),
        if partners == 0 { "Le Nœud cherche des partenaires tout seul ; laissez-le connecté." } else { "" },
    );
    let users: Vec<Value> = v["utilisateurs rattachés"].as_array().cloned().unwrap_or_default();
    let soon = users.iter().filter(|u| u["jours avant suppression"].as_u64().is_some_and(|d| d <= 30)).count();
    let usr = voyant(
        Some(soon == 0),
        "Utilisateurs",
        format!("{} utilisateur(s){}", users.len(), if soon > 0 { format!(", dont {soon} supprimé(s) dans moins de 30 jours faute de connexion") } else { String::new() }),
        if soon > 0 { "Écran Utilisateurs : prévenez-les, ou rendez-les éternels (Éditer)." } else { "" },
    );
    let b = &v["équilibre du stockage"];
    let tenable = b["_tenable"].as_bool().unwrap_or(true);
    let bal = voyant(
        Some(tenable),
        "Équilibre du stockage",
        format!("{} ; partenaires : {}", b["équilibre du stockage"].as_str().unwrap_or("—"),
            b["espace restant pour les partenaires"].as_str().unwrap_or("—")),
        if tenable { "" } else { "Voir « Équilibre du stockage » ci-dessous : ajoutez des disques, ou réduisez le quota par utilisateur, le nombre maxi d'utilisateurs ou l'espace de secours." },
    );
    v["santé du nœud"] = json!([disks, net, part, usr, bal]);
    v["remplacer un disque"] = json!({
        "_contenu": {
            "1": "Branchez le nouveau disque et créez-y un dossier vide (par exemple E:\\S3m).",
            "2": "Ci-dessus, « Ajouter un volume » avec ce dossier, puis « Appliquer » : le Nœud y range désormais les nouveaux blocs.",
            "3": "Sur l'ancien disque : « Retirer » s'il est encore lisible (ses blocs sont déplacés), ou « Déclarer perdu » s'il est hors d'usage (ses blocs sont reconstruits depuis le réseau), puis « Appliquer ».",
            "4": "Attendez la fin (« Journal des volumes », ci-dessous) avant de débrancher l'ancien disque.",
        },
    });
    let simple: Vec<Value> = v["pages"].as_array().into_iter().flatten().filter(|p| p["expert"] != true).cloned().collect();
    v["pages simples"] = json!(simple);
}

/// Indicateurs de la vue d'ensemble (`état` : ok, attention, probleme, neutre).
/// Messages reçus regroupés par utilisateur : une ligne par conversation,
/// ouverte en panneau (messages reçus et réponses adressées, réponse,
/// suppression) ; l'ouverture marque la conversation lue.
fn user_conversations(s: &NodeService) -> Vec<Value> {
    use std::collections::BTreeMap;
    let mut by_user: BTreeMap<[u8; 32], Vec<&s3m_protocol::message::UserMessage>> = BTreeMap::new();
    for m in &s.channel.inbox.received {
        by_user.entry(m.user_id).or_default().push(m);
    }
    let mut rows: Vec<(u64, Value)> = by_user
        .into_iter()
        .map(|(u, msgs)| {
            let who = s3m_protocol::pseudo::display(&[s.user_labels.get(&u).map(String::as_str)], &u);
            let unread = msgs.iter().filter(|m| !m.read).count();
            let last = msgs.iter().map(|m| m.timestamp).max().unwrap_or(0);
            let delete = |t: u64| json!({ "nom": "delete_user_message", "libellé": "Supprimer", "style": "danger",
                "valeurs": { "utilisateur": hx(&u), "n°": t },
                "confirmer": "Supprimer ce message ? Les 4 Kio qu'il occupe sont rendus au quota de l'utilisateur." });
            // Fil : messages reçus et réponses adressées à cet utilisateur.
            let mut thread: Vec<(u64, Value)> = msgs
                .iter()
                .map(|m| (m.timestamp, json!({ "date": m.timestamp, "de": who, "message": m.text,
                    "_gras": !m.read, "_actions": [delete(m.timestamp)] })))
                .collect();
            thread.extend(s.channel.outbox.sent.iter().filter(|(m, _)| m.recipient == Some(u)).map(|(m, _)| {
                (m.timestamp, json!({ "date": m.timestamp, "de": "vous (Nœud)", "message": m.text }))
            }));
            thread.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
            let panel = json!({
                // `clé` : le panneau ouvert suit les mises à jour (suppression).
                "clé": format!("conversation:{}", hx(&u)),
                "titre": format!("Conversation avec {who}"),
                "contenu": thread.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
                "ouverture": { "nom": "mark_user_messages_read", "valeurs": { "utilisateur": hx(&u) } },
                "formulaires": [
                    { "nom": "send_user_message", "titre": "Répondre", "libellé": "Envoyer la réponse",
                      "champs": ["message"], "libellés": { "message": "réponse" }, "types": { "message": "texte" },
                      "fixes": { "utilisateur": hx(&u) }, "différer": 5,
                      "aide": { "message": "Lue par cet utilisateur seul à son prochain contact" } },
                ] });
            (last, json!({
                "de": who, "messages": msgs.len(), "non lus": unread, "dernier reçu le": last,
                "_gras": unread > 0,
                "_ouvrir": panel.clone(),
                "_actions": [{ "nom": "open_conversation", "libellé": "Ouvrir", "panneau": panel }],
            }))
        })
        .collect();
    rows.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    rows.into_iter().map(|(_, v)| v).collect()
}

fn node_summary(v: &Value) -> Value {
    let len = |k: &str| v.get(k).and_then(|x| x.as_array()).map_or(0, |a| a.len());
    let nat = v
        .pointer("/traversée de NAT/joignabilité")
        .and_then(|x| x.as_str())
        .unwrap_or("inconnu")
        .to_string();
    let nat_state = if nat.contains("public") || nat.contains("direct") {
        "ok"
    } else if nat == "inconnu" {
        "neutre"
    } else {
        "attention"
    };
    let entry = v.get("annuaire (entrée Node)");
    let (dir, dir_state) = match entry {
        Some(e)
            if e.get("identité peut-être dupliquée")
                .is_some_and(|x| !x.is_null()) =>
        {
            ("identité peut-être dupliquée".to_string(), "attention")
        }
        Some(e) if e.get("erreur").is_some_and(|x| !x.is_null()) => {
            ("erreur".to_string(), "probleme")
        }
        Some(e) if e.get("publiée le").is_some_and(|x| !x.is_null()) => {
            ("publiée".to_string(), "ok")
        }
        Some(e) => (
            e.get("preuve VDF")
                .and_then(|x| x.as_str())
                .unwrap_or("en attente")
                .to_string(),
            "neutre",
        ),
        None => ("—".into(), "neutre"),
    };
    let target = v
        .pointer("/recherche de partenaires/partenaires visés")
        .and_then(|x| x.as_u64())
        .unwrap_or(0);
    let partners = len("partenaires");
    let capacity: u64 = v
        .pointer("/volumes/_contenu")
        .and_then(|x| x.as_array())
        .map_or(0, |a| {
            a.iter()
                .filter_map(|x| x.get("capacité (octets)")?.as_u64())
                .sum()
        });
    let alerts = len("alertes d'intégrité signalées");
    let red = v.pointer("/dispersion/redondance");
    let rate = red.and_then(|r| r["taux (%)"].as_f64());
    let weakest = red.and_then(|r| r["stripe le plus faible (%)"].as_f64());
    let goal = red
        .and_then(|r| r["objectif (%)"].as_f64())
        .unwrap_or(300.0);
    let unread: u64 = v
        .get("messages des utilisateurs")
        .and_then(|x| x.as_array())
        .map_or(0, |a| a.iter().filter_map(|r| r["non lus"].as_u64()).sum());
    json!([
        { "libellé": "Joignabilité", "valeur": nat, "état": nat_state, "page": "reseau" },
        { "libellé": "Annuaire", "valeur": dir, "état": dir_state, "page": "reseau" },
        { "libellé": "Republication DHT", "valeur": v.pointer("/republication DHT/taux de republication (%)").and_then(|x| x.as_f64()).map(|x| format!("{x} %")).unwrap_or_else(|| "—".into()),
          "état": match v.pointer("/republication DHT/taux de republication (%)").and_then(|x| x.as_f64()) {
              Some(x) if x >= 100.0 => "ok", Some(x) if x > 0.0 => "attention", Some(_) => "probleme", None => "neutre" },
          "page": "reseau" },
        { "libellé": "Redondance", "valeur": rate.map(|x| format!("{x} %")).unwrap_or_else(|| "—".into()),
          "détail": weakest.map(|m| format!("stripe le plus faible : {m} %")),
          "état": match weakest { None => "neutre", Some(m) if m >= goal => "ok", Some(m) if m >= 100.0 => "attention", Some(_) => "probleme" },
          "page": "stockage" },
        { "libellé": "Utilisateurs", "valeur": len("utilisateurs rattachés"), "état": "neutre", "page": "utilisateurs" },
        { "libellé": "Partenaires", "valeur": partners, "détail": format!("{target} visés"),
          "état": if partners == 0 { "attention" } else { "ok" }, "page": "partenaires" },
        { "libellé": "Capacité", "valeur": capacity, "unité": "octets", "état": "neutre", "page": "volumes" },
        { "libellé": "Alertes d'intégrité", "valeur": alerts,
          "état": if alerts == 0 { "ok" } else { "probleme" }, "page": "accueil" },
        { "libellé": "Messages non lus", "valeur": unread,
          "état": if unread == 0 { "neutre" } else { "attention" }, "page": "messages" }
    ])
}

/// Bandeau « mise à jour nécessaire » : des Nœuds refusent ce logiciel, trop
/// ancien (`agilite.migration-vehicule#information`).
fn update_status(sh: &Shared, v: &mut Value) {
    let book = sh.service.lock().unwrap().usage.clone();
    let n = book.lock().unwrap().update_required.len();
    if n > 0 {
        push_banner(v, json!({ "texte": UPDATE_REQUIRED,
            "détail": [format!("{n} Nœud(s) n'échangent plus avec cette version de S3m, trop ancienne. Installez la nouvelle version : les données et les partenaires sont conservés.")],
            "page": "accueil" }));
    }
}

/// Titre du bandeau, commun au Nœud et à S3m.
pub const UPDATE_REQUIRED: &str = "Mise à jour de S3m nécessaire";

/// Bandeaux des secrets chiffrés (`deploiement.configuration-noeud`).
fn secrets_status(sh: &Shared, v: &mut Value) {
    let (recovery, smtp_was_plain) = {
        let s = sh.secrets.lock().unwrap();
        (s.get().recovery.clone(), s.get().smtp_was_plain)
    };
    let unknown = sh.service.lock().unwrap().twofa_unknown.len();
    if let Some(r) = recovery {
        let mut detail = vec![json!("Le fichier chiffré des secrets (alertes, double authentification) était absent ou illisible au démarrage. S'il existait, il a été mis de côté dans le dossier de données, jamais effacé.")];
        detail.push(json!(if r.pending() {
            "Le Nœud relit sa configuration dans l'annuaire et la double authentification des utilisateurs dans sa sauvegarde."
        } else {
            "Vérifiez les réglages d'alerte et activez de nouveau le 2FA du Nœud : son secret n'est jamais publié."
        }));
        if unknown > 0 {
            detail.push(json!(format!("Double authentification inconnue pour {unknown} utilisateur(s) : leurs opérations sensibles sont refusées en attendant.")));
        }
        push_banner(v, json!({ "texte": "Secrets du Nœud perdus", "détail": detail,
            "page": "alertes", "section": "alertes", "bouton": "Vérifier les alertes" }));
        if let (false, Some(a)) = (r.pending(), v.get_mut("actions").and_then(Value::as_array_mut)) {
            a.push(json!({ "nom": "secrets_checked", "mise_en_avant": true, "titre": "Secrets du Nœud perdus",
                "texte": "Alertes et 2FA vérifiés ? Ce message ne sera plus affiché.",
                "libellé": "J'ai vérifié", "style": "secondary", "champs": [] }));
        }
    }
    if smtp_was_plain {
        push_banner(v, json!({ "texte": "Alertes : changez le mot de passe SMTP",
            "détail": ["Il était écrit en clair dans node.json. Il est maintenant chiffré, mais l'ancien texte peut subsister sur le disque ou dans une sauvegarde."],
            "page": "alertes", "section": "alertes", "bouton": "Changer le mot de passe" }));
    }
    if sh.config_changes.lock().unwrap().too_large {
        push_banner(v, json!({ "texte": "Configuration trop grande pour l'annuaire",
            "détail": ["L'annuaire garde la dernière version qui tenait : une restauration ne retrouverait pas les réglages plus récents. Raccourcissez les listes (nœuds d'amorçage, relais)."],
            "page": "reseau", "section": "adresses et ports", "bouton": "Voir les réglages" }));
    }
}

fn admin_status(sh: &Shared) -> Value {
    let addrs: Vec<Multiaddr> =
        sh.admin.lock().unwrap().as_ref().map(|s| s.listen.lock().unwrap().clone()).unwrap_or_default();
    let listen: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
    json!({
        "active": sh.config.remote_admin && !listen.is_empty(),
        "adresse à saisir dans S3m": admin_addr_to_type(&addrs, crate::upnp::lan_ipv4().map(Into::into)),
        "écoute": listen,
    })
}

/// `IP:port` à saisir dans S3m : l'adresse du réseau local (`lan`) si le canal
/// l'écoute, sinon la première autre que la boucle locale, sinon celle-ci
/// (même machine).
pub fn admin_addr_to_type(listen: &[Multiaddr], lan: Option<std::net::IpAddr>) -> Option<String> {
    use libp2p::multiaddr::Protocol;
    let all: Vec<std::net::SocketAddr> = listen
        .iter()
        .filter_map(|m| {
            let mut it = m.iter();
            let ip: std::net::IpAddr = match it.next()? {
                Protocol::Ip4(i) => i.into(),
                Protocol::Ip6(i) => i.into(),
                _ => return None,
            };
            match it.next()? {
                Protocol::Tcp(p) => Some((ip, p).into()),
                _ => None,
            }
        })
        .collect();
    all.iter()
        .find(|a| Some(a.ip()) == lan)
        // IPv4 d'abord : plus courte à recopier.
        .or_else(|| all.iter().find(|a| a.is_ipv4() && !a.ip().is_loopback()))
        .or_else(|| all.iter().find(|a| s3m_protocol::network::is_public_ip(&a.ip())))
        .or(all.first())
        .map(|a| a.to_string())
}

/// Section « phrase secrète du Nœud » (`deploiement.packaging#coffre-local`).
fn vault_status(sh: &Shared) -> Value {
    use s3m_protocol::vault::{storage, system_available, Storage};
    let seed = &sh.config.seed_file;
    let st = storage(seed);
    let note = match st {
        Storage::Plain => "⚠ La phrase de récupération du Nœud est dans un fichier en clair : toute personne qui lit ce disque peut se faire passer pour lui. Rangez-la dans le coffre du système, ou sous une phrase de passe.",
        Storage::System => "Phrase rangée dans le coffre du système (compte Windows / macOS qui fait tourner le Nœud) : le Nœud démarre seul.",
        _ => "Phrase chiffrée sous une phrase de passe : à chaque démarrage, le Nœud attend cette phrase de passe (ici, ou à distance depuis S3m).",
    };
    let mut forms = vec![json!({ "nom": "vault_passphrase", "titre": "Phrase de passe",
        "texte": [
            "À quoi sert-elle ? Elle chiffre les 24 mots sur ce disque. Si la machine, le disque ou une de ses sauvegardes est volé ou copié, les 24 mots sont illisibles sans elle : personne ne peut se faire passer pour votre Nœud.",
            "En contrepartie, le Nœud ne démarre plus seul : après une coupure de courant ou un redémarrage de la machine, il attend que vous la saisissiez, ici ou à distance depuis S3m. Vos utilisateurs ne le joignent pas pendant ce temps.",
            "Elle est utile si d'autres personnes ont accès à la machine (bureau, hébergeur, ordinateur portable). Sur une machine que vous êtes seul à utiliser, le coffre du système suffit, et le Nœud redémarre seul.",
            "Elle ne remplace pas les 24 mots, qui restent le seul moyen de reconstruire le Nœud : gardez les deux, séparément.",
        ],
        "libellé": if st == Storage::Passphrase { "Changer la phrase de passe" } else { "Protéger par une phrase de passe" },
        "champs": ["phrase de passe", "confirmation"], "types": { "phrase de passe": "secret", "confirmation": "secret" },
        "aide": { "phrase de passe": "8 caractères au moins ; elle n'est enregistrée nulle part : si vous l'oubliez, seule la phrase de récupération (24 mots) permet de reconstruire le Nœud" },
        "confirmer": "Le Nœud devra être déverrouillé à chaque démarrage. Continuer ?" })];
    if system_available() && st != Storage::System {
        forms.push(json!({ "nom": "vault_system", "libellé": "Ranger dans le coffre du système", "champs": [] }));
    }
    if st != Storage::Plain {
        forms.push(json!({ "nom": "vault_plain", "libellé": "Remettre en clair", "style": "secondary", "champs": [],
            "confirmer": "Remettre la phrase du Nœud dans un fichier en clair ? Toute personne qui lit ce disque pourra se faire passer pour le Nœud." }));
    }
    let mut c = json!({ "rangement": st.label(), "_note": note });
    if st == Storage::Passphrase {
        c["identifiant de déverrouillage"] =
            json!(crate::unlock::unlock_peer(seed).map(|p| p.to_string()).unwrap_or_default());
    }
    json!({ "_contenu": c, "_formulaires": forms,
        "_note": "La phrase secrète du Nœud (ses 24 mots de récupération) est son identité : qui la possède peut agir à sa place. Le Nœud la relit à chaque démarrage, elle est donc gardée sur cette machine ; vous choisissez ici comment elle est protégée." })
}

fn vault_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    use s3m_protocol::vault;
    let seed = &sh.config.seed_file;
    let words = vault::read(seed).map_err(|e| e.to_string())?;
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    match name {
        "vault_passphrase" => {
            if text("phrase de passe") != text("confirmation") {
                return Err("les deux saisies diffèrent".into());
            }
            vault::protect_passphrase(seed, words.trim(), &text("phrase de passe"), true).map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "message": "Phrase du Nœud chiffrée : la phrase de passe sera demandée au prochain démarrage (ici ou à distance)" }))
        }
        "vault_system" => {
            vault::protect_system(seed, words.trim()).map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "message": "Phrase du Nœud rangée dans le coffre du système" }))
        }
        _ => {
            vault::to_plain(seed, &words).map_err(|e| e.to_string())?;
            Ok(json!({ "ok": true, "message": "Phrase du Nœud remise en clair" }))
        }
    }
}

/// Nouveau secret TOTP, tiré au hasard, à confirmer par un code. L'ancien et
/// les sessions à distance cessent aussitôt de valoir.
fn regenerate_totp(sh: &Shared) -> Result<(), String> {
    let secret = crate::node2fa::random_secret()?;
    sh.node2fa.lock().unwrap().set_totp(secret);
    twofa_save(sh)
}

fn geoip_status(sh: &Shared) -> Value {
    let g = sh.geoip.lock().unwrap();
    let state = match (&g.running, &g.last) {
        (true, _) => "Téléchargement en cours…".to_string(),
        (false, None) => "—".into(),
        (false, Some(None)) => "Réussie".into(),
        (false, Some(Some(e))) => format!("Échec : {e}"),
    };
    json!({
        "Précision": sh.geo.read().unwrap().mode(),
        "Dernière mise à jour": match (&g.note, state.as_str()) {
            (Some(n), "Réussie") => n.clone(),
            _ => state.clone(),
        },
        "Source": sh.geo.read().unwrap().source(),
    })
}

/// Configuration du fichier `node.json`, sinon celle en cours.
fn file_config(sh: &Shared) -> Config {
    sh.config
        .source
        .as_deref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<Config>(&s).ok())
        .unwrap_or_else(|| sh.config.clone())
}

fn config_forms(sh: &Shared) -> (Vec<Value>, Vec<String>) {
    if sh.config.source.is_none() {
        return (vec![], vec![]);
    }
    // Les alertes ne sont pas dans le fichier : valeurs en cours.
    let alerts = serde_json::to_value(&*sh.alert_cfg.lock().unwrap()).unwrap_or_default();
    let value = |c: &Config| {
        let mut v = serde_json::to_value(c).unwrap_or_default();
        v["alerts"] = alerts.clone();
        v
    };
    crate::settings::forms(&value(&file_config(sh)), &value(&sh.config))
}

/// Applique les réglages pris en compte sans redémarrage.
fn apply_live(sh: &Shared, c: &Config) {
    {
        let mut s = sh.service.lock().unwrap();
        s.partner_policy = c.partner_policy;
        s.record_user_ips = c.record_user_ips;
        s.history_retention_s = c.history_days * 86_400;
    }
    sh.store_auto_restart.store(c.store_check.auto_restart, std::sync::atomic::Ordering::SeqCst);
    set_thresholds(sh, c);
}

fn set_thresholds(sh: &Shared, c: &Config) {
    let mut m = sh.monitor.lock().unwrap();
    (m.thresholds, m.disk_thresholds) = crate::monitoring::valid(c.monitoring, &c.disk_thresholds);
    m.watch();
}

/// Enregistre les réglages d'alerte dans les secrets chiffrés, puis les applique.
fn set_alerts(sh: &Shared, a: crate::alerts::AlertConfig) -> Result<(), String> {
    sh.secrets.lock().unwrap().update(|s| {
        if s.alerts.smtp_password != a.smtp_password {
            s.smtp_was_plain = false;
        }
        s.alerts = a.clone();
    })?;
    *sh.alert_cfg.lock().unwrap() = a;
    Ok(())
}

/// Télécharge la base de géolocalisation en arrière-plan puis la recharge.
pub fn geoip_update(sh: Arc<Shared>) -> Result<Value, String> {
    {
        let mut g = sh.geoip.lock().unwrap();
        if g.running {
            return Err("mise à jour déjà en cours".into());
        }
        g.running = true;
    }
    std::thread::spawn(move || {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let r = crate::geo::update_with_fallback(&sh.config.data_dir, now);
        if r.is_ok() {
            *sh.geo.write().unwrap() = Geo::open_dir(&sh.config.data_dir);
        }
        let mut g = sh.geoip.lock().unwrap();
        g.running = false;
        g.note = r.as_ref().ok().cloned();
        g.last = Some(r.err());
    });
    Ok(json!({ "ok": true,
        "message": "Téléchargement de la base de géolocalisation lancé (quelques dizaines de secondes)" }))
}

/// Enregistre la configuration modifiée ; applique à chaud ce qui peut l'être.
fn set_config(sh: &Shared, v: &Value) -> Result<Value, String> {
    let path = sh
        .config
        .source
        .as_deref()
        .ok_or("configuration sans fichier source")?;
    let alerts = sh.alert_cfg.lock().unwrap().clone();
    let a = crate::settings::apply(path, &alerts, v)?;
    if a.live.is_empty() && a.restart.is_empty() {
        return Ok(json!({ "ok": true, "message": "Aucun changement" }));
    }
    set_alerts(sh, a.config.alerts.clone())?;
    apply_live(sh, &a.config);
    let message = if a.restart.is_empty() {
        "Configuration enregistrée et appliquée".to_string()
    } else {
        format!(
            "Configuration enregistrée ; redémarrez le Nœud pour appliquer (bouton « Redémarrer le Nœud », Accueil) : {}",
            a.restart.join(", ")
        )
    };
    Ok(json!({ "ok": true, "message": message }))
}

/// Cycle en cours, de sa prise de l'état de dispersion à sa fin.
struct CycleMark<'a>(&'a Shared);

impl<'a> CycleMark<'a> {
    fn start(sh: &'a Shared, now: u64) -> Self {
        *sh.cycle_since.lock().unwrap() = Some(now);
        sh.service.lock().unwrap().cycle_stripes = 0;
        Self(sh)
    }
}

impl Drop for CycleMark<'_> {
    fn drop(&mut self) {
        *self.0.cycle_since.lock().unwrap() = None;
    }
}

/// Cycle en cours : signalé dans les sections qui montrent l'état d'avant
/// le cycle ([`dispersal_view`]), avec l'avancement de la dispersion.
fn mark_cycle(sh: &Shared, v: &mut Value) {
    let Some(since) = *sh.cycle_since.lock().unwrap() else { return };
    let stripes = sh.service.lock().unwrap().cycle_stripes;
    let note = "Chiffres d'avant le cycle en cours, mis à jour à sa fin.";
    for k in ["recherche de partenaires", "dispersion", "contrôles et réparation", "snapshot du nœud"] {
        if let Some(o) = v.get_mut(k).and_then(Value::as_object_mut) {
            o.insert("cycle en cours depuis".into(), json!(since));
            if k == "dispersion" {
                o.insert("groupes de blocs dispersés pendant le cycle".into(), json!(stripes));
            }
            if !o.contains_key("_note") {
                o.insert("_note".into(), json!(note));
            }
        }
    }
}

/// État vu par le dashboard : partenaires, contrôles, snapshot.
#[derive(Debug, Clone, Default)]
pub struct DispersalView {
    pub partnering: crate::partnering::PartneringState,
    pub upkeep: crate::upkeep::UpkeepState,
    pub snapshot: crate::dispersal_engine::SnapshotRec,
}

/// État relu s'il est libre, sinon le dernier lu : un cycle le garde
/// verrouillé, et le dashboard ne doit pas changer pendant ce temps (sans
/// cela, partenaires « ? » et carte vidée de ses candidats à chaque cycle).
pub fn dispersal_view(sh: &Shared) -> DispersalView {
    match sh.dispersal.try_lock() {
        Ok(d) => {
            let v = DispersalView {
                partnering: d.partnering.clone(),
                upkeep: d.upkeep.clone(),
                snapshot: d.snapshot.clone(),
            };
            drop(d);
            *sh.dispersal_view.lock().unwrap() = v.clone();
            v
        }
        Err(_) => sh.dispersal_view.lock().unwrap().clone(),
    }
}

fn status_base(sh: &Shared, now: u64) -> Value {
    let view = dispersal_view(sh);
    let mut s = sh.service.lock().unwrap();
    let free_volumes = s.free_volume_bytes();
    let addrs = sh.addrs.lock().unwrap();
    let peers = view.partnering.peers;
    let pos = (view.upkeep.pos_ok, view.upkeep.pos_fail, view.upkeep.last_seen);
    let fillers = view.upkeep.fillers;
    let country = |ip: Option<&String>| {
        ip.and_then(|i| sh.geo.read().unwrap().locate(i))
            .map(|p| p.country)
    };
    let mut users: Vec<Value> = s
        .users
        .iter()
        .map(|(id, u)| {
            let name = s3m_protocol::pseudo::display(&[s.user_labels.get(id).map(String::as_str)], id);
            let gib = (u.quota_bytes as f64 / (1u64 << 30) as f64 * 100.0).round() / 100.0;
            json!({ "pseudo / empreinte": name,
                    "_id": hx(id),
                    "quota (octets)": u.quota_bytes,
                    "utilisé (octets)": u.used_bytes,
                    "rattachement": if s.auto_attached.contains(id) { "automatique" } else { "manuel" },
                    "dernière activité": s.last_active.get(id).map(|t| format!("le {t}")),
                    "jours avant suppression": match crate::inactivity::remaining_days(&s, id, now) {
                        None => json!("∞"),
                        Some(d) => json!(d),
                    },
                    "_gras": crate::inactivity::remaining_days(&s, id, now).is_some_and(|d| d <= 30),
                    "pays": country(s.last_user_ip.get(id)),
                    "_actions": [{ "nom": "edit_user", "libellé": "Éditer", "panneau": {
                        "titre": format!("Utilisateur {name}"),
                        "contenu": { "clé publique": hx(id), "empreinte": s3m_protocol::pseudo::fingerprint(id), "racine": hx(&u.root) },
                        "formulaires": [
                            { "nom": "set_quota", "titre": "Quota", "libellé": "Changer le quota",
                              "champs": ["quota (Gio)"], "fixes": { "user_id": hx(id) },
                              "valeurs": { "quota (Gio)": gib }, "types": { "quota (Gio)": "number" },
                              "aide": { "quota (Gio)": format!("Utilisé : {:.2} Gio", u.used_bytes as f64 / (1u64 << 30) as f64) } },
                            { "nom": "set_user_inactivity", "titre": "Durée d'inactivité avant suppression", "libellé": "Enregistrer",
                              "champs": ["délai d'inactivité avant suppression (j)"], "types": { "délai d'inactivité avant suppression (j)": "number" }, "fixes": { "utilisateur": hx(id) },
                              "valeurs": { "délai d'inactivité avant suppression (j)": s.inactivity_days.get(id).map_or(String::new(), |d| d.to_string()) },
                              "aide": { "délai d'inactivité avant suppression (j)": format!("Nombre entier de jours. Vide : politique du Nœud ({}) ; 0 : jamais ; sinon au moins {} jours sans connexion avant suppression définitive",
                                  if s.auto_attached.contains(id) { format!("{} j", s.attach_policy.inactivity_days) } else { "éternel, rattachement manuel".into() },
                                  crate::inactivity::MIN_DAYS) } },
                            { "nom": "set_user_label", "titre": "Pseudo", "libellé": "Enregistrer",
                              "champs": ["pseudo"], "fixes": { "utilisateur": hx(id) },
                              "valeurs": { "pseudo": s.user_labels.get(id).cloned().unwrap_or_default() },
                              "aide": { "pseudo": "Visible par vous seul ; vide pour l'effacer" } },
                            { "nom": "send_user_message", "titre": "Message à cet utilisateur", "libellé": "Envoyer",
                              "champs": ["message"], "fixes": { "utilisateur": hx(id) }, "types": { "message": "texte" }, "différer": 5,
                              "aide": { "message": "Lu par cet utilisateur seul à son prochain contact (4 096 octets au plus, conservé 30 jours)" } },
                        ] } },
                        { "nom": "write_user", "libellé": "Écrire", "style": "secondary", "panneau": {
                            "titre": format!("Message à {name}"),
                            "formulaires": [
                                { "nom": "send_user_message", "libellé": "Envoyer",
                                  "champs": ["message"], "fixes": { "utilisateur": hx(id) }, "types": { "message": "texte" }, "différer": 5,
                                  "aide": { "message": "Lu par cet utilisateur seul à son prochain contact (4 096 octets au plus, conservé 30 jours)" } },
                            ] } }] })
        })
        .collect();
    users.sort_by_key(|v| v["_id"].to_string());
    let mut partners: Vec<Value> = s
        .partners
        .iter()
        .map(|(id, p)| {
            let purge = p.last_seen + SILENT_NODE_RETENTION_SECONDS;
            let n = hx(id);
            let peer = peers.get(&n).cloned().unwrap_or_default();
            let sc = score(
                &sh.config.partnering,
                &peer,
                pos.0.get(&n).copied().unwrap_or(0),
                pos.1.get(&n).copied().unwrap_or(0),
            );
            let r2 = |x: f64| (x * 100.0).round() / 100.0;
            let name = s3m_protocol::pseudo::display(&[s.partner_names.get(id).map(String::as_str)], id);
            let state = if peer.status.is_empty() { "partenaire".to_string() } else { peer.status.clone() };
            // Colonnes essentielles ; le reste dans le panneau de la ligne.
            let online = if peer.last_probe == 0 {
                "?".to_string()
            } else if peer.last_answer >= peer.last_probe {
                "✔".to_string()
            } else {
                if peer.last_answer == 0 { "✖".to_string() } else { format!("✖ depuis le {}", peer.last_answer) }
            };
            json!({ "nom": name,
                    "en ligne": online,
                    "état": state,
                    "score": r2(sc.total),
                    "pays": country(Some(&peer.ip)),
                    "confiés / reçus": format!("{} / {}", p.ledger.hosted_for_partner, p.ledger.hosted_by_partner),
                    "dernier échange": p.last_seen,
                    "score (tri)": sc.total,
                    "_ouvrir": {
                        "titre": format!("Partenaire {name}"),
                        "contenu": {
                            "nœud": n,
                            "état": state,
                            "score": r2(sc.total),
                            "fiabilité": r2(sc.reliability), "disponibilité": r2(sc.availability), "vitesse": r2(sc.speed),
                            "pays": country(Some(&peer.ip)),
                            "latence (ms)": if peer.answered == 0 { Value::Null } else { json!(peer.latency_ms.round()) },
                            "dernier challenge réussi": pos.2.get(&n),
                            "fragments confiés": p.ledger.hosted_for_partner,
                            "fragments reçus": p.ledger.hosted_by_partner,
                            "quota négocié (fragments)": s.partner_policy.limit(p),
                            "confiance (fragments)": s.partner_policy.trust_of(p),
                            "remplissage confié (fragments)": fillers.get(&n).map_or(0, |v| v.len()),
                            "manquements (période en cours)": p.failures,
                            "placements suspendus jusqu'au": if p.suspended_until > now { json!(p.suspended_until) } else { Value::Null },
                            "adresse": addrs.get(id),
                            "dernier échange": p.last_seen,
                            "purge à venir": if p.last_seen == 0 { Value::Null } else { json!(purge) },
                            "purge échue": p.last_seen != 0 && purge <= now,
                        } } })
        })
        .collect();
    partners.sort_by(|a, b| {
        b["score (tri)"]
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&a["score (tri)"].as_f64().unwrap_or(0.0))
    });
    for p in &mut partners {
        if let Some(o) = p.as_object_mut() {
            o.remove("score (tri)");
        }
    }
    let candidates = peers.values().filter(|p| p.status == "candidat").count();
    let pol = s.attach_policy;
    let auto_used: u64 = s
        .auto_attached
        .iter()
        .filter_map(|u| s.users.get(u))
        .map(|u| u.quota_bytes)
        .sum();
    let last_partnering = sh.last_partnering.lock().unwrap().clone();
    let volumes: Vec<Value> = sh
        .config
        .volumes
        .iter()
        .map(|v| json!({ "volume": v.volume_id, "chemin": v.mount_path, "capacité (octets)": v.max_capacity_bytes }))
        .collect();
    json!({
        // Titre (onglet du navigateur) : nom du Nœud s'il est saisi.
        "titre": match s.name.as_deref() {
            Some(n) if !n.is_empty() => format!("Nœud S3m — {n}"),
            _ => "Nœud S3m".to_string(),
        },
        "carte": true,
        "identité": {
            // Réseau du Nœud (`network.reseaux#executables`).
            "Réseau": s3m_protocol::network::current().name(),
            "node_id": hx(&s.node_id()),
            "nom": s3m_protocol::pseudo::display(&[s.name.as_deref()], &s.node_id()),
            "empreinte": s3m_protocol::pseudo::fingerprint(&s.node_id()),
            "peer_id": sh.peer_id,
            // Échange de blocs et annuaire partagent la même adresse.
            "adresse du nœud": sh.blocks_addr.clone().or_else(|| sh.dht_addr.clone()),
            "heure de la machine": now,
        },
        "volumes": volumes,
        "utilisateurs rattachés": users,
        "rattachement automatique": {
            "activé": pol.enabled, "quota par utilisateur (octets)": pol.quota_bytes,
            "nombre maxi d'utilisateurs": pol.max_users, "délai d'inactivité avant suppression (j)": pol.inactivity_days, "budget total (octets)": pol.budget_bytes,
            "utilisateurs rattachés automatiquement": s.auto_attached.len(),
            "budget utilisé (octets)": auto_used,
        },
        "partenaires": partners,
        "recherche de partenaires": {
            "candidats connus": candidates,
            "partenaires visés": if sh.config.partnering.target_partners == 0 {
                sh.config.dispersal.k * sh.config.dispersal.coef + 4 } else { sh.config.partnering.target_partners }
                .max(sh.config.dispersal.k * sh.config.dispersal.coef) + s.missing_partners,
            "dernier cycle": last_partnering.map(|(t, r)| json!({ "instant": t, "découverts": r.discovered,
                "testés": r.probed, "proposés": r.proposed, "acceptés": r.accepted,
                "mis en retrait": r.retiring, "terminés": r.ended })),
        },
        "alertes d'intégrité signalées": s.incidents.iter().map(|i| hx(i)).collect::<Vec<_>>(),
        "dispersion": dispersal_status(sh, &s.user_labels),
        "contrôles et réparation": upkeep_status(sh),
        "annuaire (entrée Node)": node_entry_status(sh),
        "traversée de NAT": nat_status(sh),
        "snapshot du nœud": snapshot_status(sh),
        "restauration": restore_status(sh, &s.rebuild),
        "migration": {
            "anciens node_id couverts": s.previous_node_ids.iter().map(|i| hx(i)).collect::<Vec<_>>(),
            "délégations reçues": s.delegations.len(),
            "pointeurs de migration connus": s.successors.len(),
        },
        "espace de secours": emergency_status(sh, &s, free_volumes),
        "messages des utilisateurs": user_conversations(&s),
        "messages envoyés": s.channel.outbox.sent.iter().rev().map(|(m, _)| json!({
            "sorte": if m.kind == s3m_protocol::message::Kind::Alert { "alerte" }
                else if m.announce_replacement.is_some() { "remplacement de la clé d'annonce" } else { "information" },
            "destinataire": m.recipient.map(|u| s3m_protocol::pseudo::display(&[s.user_labels.get(&u).map(String::as_str)], &u))
                .unwrap_or_else(|| "tous les utilisateurs".into()),
            "numéro": m.seq, "envoyé le": m.timestamp, "message": m.text,
            "nœud de remplacement": m.successor.map(|x| hx(&x)) })).collect::<Vec<_>>(),
        "clé d'annonce": {
            "clé publique": s.channel.announce.map(|k| hx(&k)),
            "alerte dans l'annuaire": match (&s.channel.alert_envelope, s.channel.alert_published_at) {
                (None, _) => json!("aucune"),
                (Some(_), 0) => json!("en attente de publication"),
                (Some(_), t) => json!(t),
            },
        },
        "actions": [
            { "nom": "set_node_name", "section": "identité", "remplace": { "nom": "nom" },
              "titre": "Configuration — Identité", "libellé": "Enregistrer le nom du Nœud",
              "champs": ["nom"], "valeurs": { "nom": s.name.clone().unwrap_or_default() },
              "aide": { "nom": "Publié dans l'annuaire et affiché par les connecteurs avec l'empreinte du Nœud (64 octets au plus) ; vide pour aucun nom" } },
            { "nom": "send_message", "titre": "Écrire à tous les utilisateurs", "libellé": "Envoyer à tous",
              "champs": ["message"], "types": { "message": "texte" }, "différer": 5,
              "aide": { "message": "Lu par tous les utilisateurs rattachés à leur prochain contact (4 096 octets au plus, conservé 30 jours). Pour un seul utilisateur : bouton « Écrire » de sa ligne (page Utilisateurs) ou « Répondre » sur son message." } },
            { "nom": "create_announce_key", "titre": "Créer la clé d'annonce", "libellé": "Créer",
              "champs": [],
              "aide": {} },
            { "nom": "replace_announce_key", "titre": "Phrase d'annonce perdue : remplacer la clé", "libellé": "Remplacer la clé d'annonce",
              "champs": [],
              "confirmer": "Remplacer la clé d'annonce ?\n\nUne nouvelle phrase de 24 mots vous sera remise. Chaque utilisateur devra accepter le remplacement dans son application : prévenez-les par un autre moyen (téléphone, courriel…) pour qu'ils sachent que la demande vient bien de vous. Tant qu'un utilisateur n'a pas accepté, une alerte signée par la nouvelle clé ne l'atteint pas." },
            { "nom": "send_alert", "titre": "Alerte : ce Nœud est compromis", "libellé": "Envoyer l'alerte",
              "champs": ["phrase d'annonce", "message", "nœud de remplacement"],
              "types": { "message": "texte" },
              "aide": { "phrase d'annonce": "Les 24 mots remis à la création de la clé d'annonce ; ils ne sont pas conservés",
                        "nœud de remplacement": "Identifiant du Nœud vers lequel les utilisateurs doivent se rattacher (facultatif)" } },

            { "nom": "rehabilitate_partners", "titre": "Partenaires mis en retrait à tort",
              "libellé": "Réhabiliter les partenaires en retrait", "champs": [],
              "texte": "Efface les manquements des partenaires en retrait : ils redeviennent partenaires et gardent les fragments qu'ils hébergent (utile après une restauration du Nœud, qui a pu leur compter des manquements à tort).",
              "confirmer": "Réhabiliter tous les partenaires en retrait ?" },
            { "nom": "add_partner", "titre": "Ajouter un partenaire manuellement", "libellé": "Ajouter",
              "champs": ["node_id", "addr"],
              "libellés": { "node_id": "identifiant du Nœud", "addr": "adresse" },
              "aide": { "addr": "/ip4/…/tcp/…/p2p/…" } },
            { "nom": "set_attach_policy", "section": "rattachement automatique",
              "remplace": { "enabled": "activé", "quota par utilisateur (Gio)": "quota par utilisateur (octets)",
                            "max_users": "nombre maxi d'utilisateurs",
                            "délai d'inactivité avant suppression (j)": "délai d'inactivité avant suppression (j)" },
              "titre": "Configuration — Utilisateurs",
              "libellé": "Enregistrer",
              "champs": ["enabled", "quota par utilisateur (Gio)", "max_users", "délai d'inactivité avant suppression (j)"],
              "libellés": { "enabled": "rattachement automatique des nouveaux utilisateurs", "max_users": "nombre maxi d'utilisateurs" },
              "valeurs": { "enabled": s.attach_policy.enabled,
                           "quota par utilisateur (Gio)": s.attach_policy.quota_bytes as f64 / (1u64 << 30) as f64,
                           "max_users": s.attach_policy.max_users,
                           "délai d'inactivité avant suppression (j)": s.attach_policy.inactivity_days },
              "types": { "enabled": "bool", "quota par utilisateur (Gio)": "number", "max_users": "number", "délai d'inactivité avant suppression (j)": "number" },
              "aide": { "max_users": "Nombre maximal d'utilisateurs rattachés automatiquement (budget total = quota par utilisateur × ce nombre)",
                        "délai d'inactivité avant suppression (j)": format!("Nombre entier de jours (ex. 180) sans connexion après lequel un utilisateur rattaché automatiquement est supprimé définitivement, données comprises ; 0 : jamais ; sinon au moins {} jours", crate::inactivity::MIN_DAYS) } },
            { "nom": "set_emergency_policy", "section": "espace de secours",
              "remplace": { "taux de réserve (%)": "taux de réserve (%)", "espace par utilisateur (Gio)": "plafond par utilisateur (octets)" },
              "titre": "Configuration — Espace de secours",
              "libellé": "Enregistrer",
              "champs": ["taux de réserve (%)", "espace par utilisateur (Gio)"],
              "valeurs": { "taux de réserve (%)": s.emergency.rate_bp as f64 / 100.0,
                           "espace par utilisateur (Gio)": s.emergency.per_depositor_bytes as f64 / (1u64 << 30) as f64 },
              "types": { "taux de réserve (%)": "number", "espace par utilisateur (Gio)": "number" },
              "aide": { "taux de réserve (%)": format!("De 0 à 10 %, par pas de 0,1 % ; 0 pour ne rien accueillir. Actuellement {} du volume total ({}).",
                                                       size_mio_gio(s.emergency.reserved_bytes), size_mio_gio(s.emergency.capacity_bytes)),
                        "espace par utilisateur (Gio)": "Plafond des dépôts d'un même utilisateur (1 Gio par défaut)" } }
        ]
    })
}

/// Espace de secours : réserve pour tiers en détresse et intégration des
/// dépôts faits pendant une absence de ce Nœud.
fn emergency_status(sh: &Shared, s: &NodeService, free_volumes: u64) -> Value {
    let e = &s.emergency;
    let rows: Vec<Value> = e
        .depositors()
        .map(|(k, d)| {
            json!({ "déposant": k, "occupé (octets)": d.bytes,
                    "dernier dépôt": if d.last_deposit == 0 { Value::Null } else { json!(d.last_deposit) } })
        })
        .collect();
    let ui = sh.emergency_ui.lock().unwrap();
    let pct = |a: u64, b: u64| {
        if b == 0 {
            0.0
        } else {
            (a as f64 * 1000.0 / b as f64).round() / 10.0
        }
    };
    json!({
        "taux de réserve (%)": e.rate_bp as f64 / 100.0,
        "espace réservé (octets)": e.reserved_bytes,
        "espace occupé (octets)": e.used_bytes(),
        "% occupé": pct(e.used_bytes(), e.reserved_bytes),
        "place libre sur les volumes (octets)": free_volumes,
        "alerte": e.over_reserve().then_some(
            "L'espace occupé dépasse la réserve : aucun nouveau dépôt n'est accepté jusqu'à la libération des dépôts en place."),
        "utilisateurs accueillis": e.users(),
        "plafond par utilisateur (octets)": e.per_depositor_bytes,
        "déposants": rows,
        "dépôts oubliés purgés": ui.purged,
        "retour de ce Nœud : dernier contrôle": ui.last.as_ref().map(|(t, _)| *t),
        "retour de ce Nœud : bilan": ui.last.as_ref().map(|(_, r)| json!({
            "entrées à intégrer": r.entries,
            "blocs intégrés": r.integrated,
            "blocs refusés (quota)": r.over_quota,
            "blocs introuvables (nouvel essai)": r.missing,
        })),
    })
}

/// `labels` : étiquettes des Utilisateurs (verrou du service déjà tenu
/// par l'appelant).
fn dispersal_status(sh: &Shared, labels: &HashMap<[u8; 32], String>) -> Value {
    let cycle = sh.last_cycle.lock().unwrap().clone();
    let users: Value = match sh.dispersal.try_lock() {
        // Cycle en cours : dernier état lu (le panneau ouvert reste).
        Err(_) => sh
            .users_dispersal_view
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| json!({ "état": "cycle en cours" })),
        Ok(d) => {
            *sh.last_redundancy.lock().unwrap() =
                crate::dispersal_engine::redundancy(&d, sh.config.dispersal.k);
            let rows: Vec<Value> = d
                .users
                .iter()
                .map(|(u, x)| {
                    let id: Option<[u8; 32]> = hex::decode(u).ok().and_then(|v| v.try_into().ok());
                    let name = id.map(|id| {
                        s3m_protocol::pseudo::display(&[labels.get(&id).map(String::as_str)], &id)
                    });
                    json!({ "nom": name, "utilisateur": u, "stripes": x.stripes.len(),
                            "blocs en attente": x.pending.len(),
                            "stripes d'index": x.index.len(),
                            "publié le": if x.published_at == 0 { Value::Null } else { json!(x.published_at) },
                            "à republier": x.dirty,
                            "fragments à purger": x.retired.len(),
                            "erreur": x.last_error })
                })
                .collect();
            let sum = |f: fn(&crate::dispersal_engine::UserDispersal) -> usize| -> usize {
                d.users.values().map(f).sum()
            };
            let last = d.users.values().map(|x| x.published_at).max().filter(|t| *t > 0);
            let errors: Vec<&String> = d.users.values().filter_map(|x| x.last_error.as_ref()).collect();
            let v = json!({
                "utilisateurs": d.users.len(),
                "stripes": sum(|x| x.stripes.len()),
                "blocs en attente": sum(|x| x.pending.len()),
                "stripes d'index": sum(|x| x.index.len()),
                "fragments à purger": sum(|x| x.retired.len()),
                "à republier": d.users.values().filter(|x| x.dirty).count(),
                "dernière publication": last,
                "utilisateurs en erreur": errors.len(),
                "dernière erreur": errors.first(),
                "_détails": { "libellé": "Détails", "titre": "Dispersion par utilisateur",
                              "clé": "dispersion-utilisateurs", "large": true, "contenu": rows },
            });
            *sh.users_dispersal_view.lock().unwrap() = Some(v.clone());
            v
        }
    };
    let red = *sh.last_redundancy.lock().unwrap();
    json!({
        "redondance": red.map(|(g, m)| json!({
            "taux (%)": g.round(),
            "stripe le plus faible (%)": m.round(),
            "objectif (%)": sh.config.dispersal.coef * 100,
            "_note": "100 % : au moins l'équivalent d'une copie complète dispersée ; 300 % : les 12 fragments de parité de chaque stripe placés." })),
        "paramètres": { "k": sh.config.dispersal.k, "coef": sh.config.dispersal.coef,
                        "partenaires requis par stripe": sh.config.dispersal.k * sh.config.dispersal.coef,
                        "partenaires minimum par stripe": sh.config.dispersal.min_confirmations(),
                        "mode essai": (sh.config.dispersal.min_confirmations() < sh.config.dispersal.k + 2)
                            .then_some("minimum abaissé : vos fichiers ne supportent plus la perte de partenaires") },
        "dernier cycle": cycle.map(|(t, r)| json!({ "instant": t, "stripes dispersés": r.stripes_dispersed,
                        "publications": r.published, "fragments libérés": r.purged, "erreurs": r.errors })),
        "utilisateurs": users,
    })
}

fn upkeep_status(sh: &Shared) -> Value {
    let last = sh.last_upkeep.lock().unwrap().clone();
    let up = dispersal_view(sh).upkeep;
    let blacklist: Vec<Value> = up
        .blacklist
        .iter()
        .map(|(n, (at, why))| json!({ "nœud": n, "depuis": at, "motif": why,
            "_actions": [{ "nom": "unblacklist", "libellé": "Retirer", "valeurs": { "nœud": n },
                "confirmer": "Retirer ce Nœud de la liste noire ? Il pourra redevenir partenaire." }] }))
        .collect();
    json!({
        "challenges réussis": up.challenges_passed,
        "challenges sans réponse": up.challenges_timeout,
        "dernière analyse de volatilité": up.last_analysis,
        "dernier scrubbing": up.last_scrub,
        "dernier cycle": last.map(|(t, r)| json!({ "instant": t, "challengés": r.challenged,
            "réussis": r.passed, "sans réponse": r.timeouts, "fraudes": r.frauds.len(),
            "fragments replacés": r.repaired, "blocs locaux réparés": r.local_repaired })),
        "liste noire": blacklist,
        "maintenance": maintenance_status(up.maintenance.as_ref().or(up.last_maintenance.as_ref())),
        "événements récents": up.events.iter().rev().take(15).cloned().collect::<Vec<_>>(),
    })
}

/// Défaillances matérielles des volumes, avec la conduite à tenir
/// (`securite.integrite-autoreparation#defaillance`).
/// Alertes critiques en cours : disques, maintenance, horloge.
pub fn critical_alerts(sh: &Shared) -> Vec<crate::alerts::Alert> {
    let mut out = Vec::new();
    let mut s = sh.service.lock().unwrap();
    if let Some(f) = &s.clock_freeze {
        out.push(("horloge".into(), "Horloge à vérifier".into(), crate::clock_guard::describe(f)));
    }
    if s.maintenance {
        out.push((
            "maintenance".into(),
            "Maintenance du stockage".into(),
            "Une partie du stockage a été perdue ou altérée : le Nœud reconstruit les fichiers depuis le réseau (tableau de bord, vue d'ensemble).".into(),
        ));
    }
    if let Some(p) = s.store.physical() {
        for f in p.faults() {
            out.push((format!("disque:{}:{:?}", f.volume_id, f.kind), f.title(), format!("{}\n{}", f.error, f.advice())));
        }
    }
    drop(s);
    if let Some(r) = &sh.secrets.lock().unwrap().get().recovery {
        out.push((
            format!("secrets:{}", r.since),
            "Secrets du Nœud perdus".into(),
            "Le fichier chiffré des secrets (alertes, double authentification) était absent ou illisible au démarrage : vérifiez les alertes et activez de nouveau le 2FA (tableau de bord).".into(),
        ));
    }
    let (title, text) = (store_alert_title, store_alert_text);
    if let Some(b) = store_banner(sh, unix_now()) {
        out.push((b.0, title(&b.1), text(&b.1)));
    }
    out.extend(threshold_alerts(sh));
    out
}

/// Seuils de la machine dépassés (`deploiement.monitoring#seuils`).
fn threshold_alerts(sh: &Shared) -> Vec<crate::alerts::Alert> {
    let (exceeded, disks) = {
        let m = sh.monitor.lock().unwrap();
        (m.exceeded.clone(), m.disks.clone())
    };
    if exceeded.is_empty() {
        return Vec::new();
    }
    let usage = volume_usage(sh);
    exceeded
        .iter()
        .map(|e| {
            let (title, text) = e.text(|disk| {
                let v = disks.get(disk).map(|d| d.volumes.as_slice()).unwrap_or_default();
                usage.iter().filter(|u| v.contains(&u.volume_id)).map(|u| u.used_bytes).sum()
            });
            (e.key(), title, text)
        })
        .collect()
}

/// Alerte de la base du stockage : sauvegarde impossible ou base corrompue.
enum StoreAlert {
    SaveFailing { minutes: u64, error: String, backup: Option<bool> },
    Corrupt { error: String, auto_restart: bool },
}

fn store_banner(sh: &Shared, now: u64) -> Option<(String, StoreAlert)> {
    let h = sh.save_health.lock().unwrap();
    if let Some((_, e)) = &h.corrupt {
        return Some((
            "base-corrompue".into(),
            StoreAlert::Corrupt { error: e.clone(), auto_restart: sh.store_auto_restart.load(std::sync::atomic::Ordering::SeqCst) },
        ));
    }
    if h.save_alert(now) {
        let since = h.failing_since.unwrap_or(now);
        return Some((
            "sauvegarde-etat".into(),
            StoreAlert::SaveFailing { minutes: now.saturating_sub(since) / 60, error: h.last_error.clone(), backup: h.fallback_ok },
        ));
    }
    None
}

fn store_alert_title(a: &StoreAlert) -> String {
    match a {
        StoreAlert::SaveFailing { .. } => "Sauvegarde de l'état impossible".into(),
        StoreAlert::Corrupt { .. } => "Base du stockage corrompue".into(),
    }
}

fn store_alert_lines(a: &StoreAlert) -> Vec<String> {
    match a {
        StoreAlert::SaveFailing { minutes, error, backup } => vec![
            format!("Depuis {minutes} min, l'état de dispersion ne peut plus être enregistré dans la base du stockage : {error}"),
            match backup {
                Some(true) => "Une copie de secours est écrite dans dispersal.json : le Nœud repartira de son état exact.".into(),
                _ => "La copie de secours n'a pas pu être écrite non plus : n'arrêtez pas le Nœud avant d'avoir libéré de la place.".into(),
            },
            "Vérifiez la place libre et l'état du disque du Nœud.".into(),
        ],
        StoreAlert::Corrupt { error, auto_restart } => vec![
            format!("Le contrôle quotidien a trouvé la base du stockage corrompue : {error}"),
            "L'état de dispersion est gardé dans dispersal.json ; au redémarrage, la base est mise de côté et l'index reconstruit depuis les volumes.".into(),
            if *auto_restart {
                "Le Nœud redémarre automatiquement.".into()
            } else {
                "Redémarrez le Nœud (Vue d'ensemble, « Redémarrer le Nœud »).".into()
            },
        ],
    }
}

fn store_alert_text(a: &StoreAlert) -> String {
    store_alert_lines(a).join("\n")
}

/// Envoie les alertes apparues depuis le dernier cycle.
async fn alert_tick(sh: &Arc<Shared>, now: u64) {
    let current = critical_alerts(sh);
    let fresh = crate::alerts::new_alerts(&current, &mut sh.alerts_sent.lock().unwrap(), now);
    if fresh.is_empty() {
        return;
    }
    let cfg = sh.alert_cfg.lock().unwrap().clone();
    let node = {
        let s = sh.service.lock().unwrap();
        s3m_protocol::pseudo::display(&[s.name.as_deref()], &s.node_id())
    };
    let sh2 = sh.clone();
    let _ = tokio::task::spawn_blocking(move || {
        for (_, title, text) in fresh {
            for e in crate::alerts::dispatch(&cfg, &node, &title, &text) {
                let (title, e) = (s3m_protocol::i18n::english(&title), s3m_protocol::i18n::english(&e));
                note(&sh2, format!("alert \"{title}\" not sent: {e}"));
            }
        }
    })
    .await;
}

fn disk_alerts(sh: &Shared) -> Vec<Value> {
    let faults = match sh.service.lock().unwrap().store.physical() {
        Some(p) => p.faults(),
        None => return Vec::new(),
    };
    faults
        .iter()
        .map(|f| json!({
            "alerte": f.title(),
            "volume": f.volume_id,
            "chemin": f.mount_path.display().to_string(),
            "erreur rencontrée": f.error,
            "occurrences": f.count,
            "depuis": f.first_at,
            "dernière": f.last_at,
            "que faire": f.advice(),
            "_actions": [{ "nom": "disk_alert_resolved", "libellé": "Résolu", "valeurs": { "volume": f.volume_id.to_string() },
                "confirmer": "Effacer les alertes de ce volume ? Elles réapparaîtront si l'erreur se reproduit." }],
        }))
        .collect()
}

/// Maintenance après la perte d'un volume
/// (`securite.integrite-autoreparation#maintenance`).
fn maintenance_status(m: Option<&crate::upkeep::Maintenance>) -> Value {
    let Some(m) = m else { return Value::Null };
    json!({
        "état": match m.ended_at {
            None => format!("en cours : reconstruction depuis le réseau (passage {} sur {} au plus)", m.passes + 1, crate::upkeep::MAINTENANCE_PASSES),
            Some(_) => "terminée".to_string(),
        },
        "cause": if m.reason.is_empty() { "fichiers de stockage disparus du disque" } else { m.reason.as_str() },
        "depuis": m.since,
        "terminée le": m.ended_at,
        "blocs d'Utilisateurs perdus": m.lost_user_blocks,
        "blocs reconstruits": m.repaired,
        "blocs irrécupérables": if m.ended_at.is_some() { json!(m.irrecoverable) } else { Value::Null },
        "fragments de partenaires perdus (replacés par eux)": m.lost_fragments,
        "dépôts d'urgence perdus": m.lost_emergency,
        "progression": if m.ended_at.is_some() {
            json!({ "_barre": 100, "texte": "terminée" })
        } else if m.lost_user_blocks > 0 {
            json!({ "_barre": 100.0 * m.repaired as f64 / m.lost_user_blocks as f64,
                    "texte": format!("{} / {} bloc(s) reconstruit(s)", m.repaired, m.lost_user_blocks) })
        } else {
            json!({ "_barre": 0, "texte": "recensement des blocs perdus" })
        },
        "_formulaires": if m.ended_at.is_none() { json!([json!({ "nom": "send_message", "titre": "Tenir vos utilisateurs au courant", "libellé": "Envoyer à tous",
        "champs": ["message"], "types": { "message": "texte" }, "différer": 5,
        "aide": { "message": "Lu par tous les utilisateurs rattachés à leur prochain contact (Messages de leur S3m), même pendant la reconstruction" } })]) } else { json!([]) },
        "_note": "Fichiers de stockage disparus du disque : le Nœud les reconstruit depuis la parité gardée par ses partenaires. Pendant ce temps il refuse les dépôts de partenaires et leur signale ses fragments perdus, sans manquement.",
    })
}

fn nat_status(sh: &Shared) -> Value {
    let n = sh.nat.lock().unwrap().clone();
    json!({
        "joignabilité": n.status,
        "box (UPnP)": n.upnp,
        "IPv6": n.ipv6,
        "adresse publique de la box": n.public_ip,
        "adresses externes confirmées": n.external,
        "adresses via relais": n.relayed,
        "perçages réussis": n.hole_punch_ok,
        "perçages échoués": n.hole_punch_failed,
        "circuits relayés pour d'autres": n.relay_circuits_served,
    })
}

/// Période de republication des entrées Node et DispersalManifest
/// (`network.dht-directory` § Expiration & republication).
const REPUBLISH_PERIOD_S: u64 = 2_592_000;
/// Tolérance avant de compter une entrée « en retard ».
const REPUBLISH_GRACE_S: u64 = 86_400;

/// Taux de republication DHT : part des entrées gérées par ce Nœud (entrée
/// Node, DispersalManifest de chaque Utilisateur) republiées à temps.
fn republication_status(sh: &Shared) -> Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut entries: Vec<(String, u64, u64)> = Vec::new();
    {
        let n = sh.node_entry.lock().unwrap();
        entries.push((
            "entrée Node".into(),
            n.published_at.unwrap_or(0),
            n.next_republish,
        ));
    }
    // Cycle en cours : entrées des utilisateurs lues avant.
    match sh.dispersal.try_lock() {
        Ok(d) => {
            let users: Vec<(String, u64, u64)> = d
                .users
                .iter()
                .filter(|(_, x)| x.pointer.is_some() || x.published_at > 0)
                .map(|(u, x)| {
                    (
                        format!("DispersalManifest {}…", &u[..12.min(u.len())]),
                        x.published_at,
                        x.next_republish,
                    )
                })
                .collect();
            drop(d);
            *sh.users_republish_view.lock().unwrap() = users.clone();
            entries.extend(users);
        }
        Err(_) => entries.extend(sh.users_republish_view.lock().unwrap().iter().cloned()),
    }
    let on_time = |p: u64| p > 0 && now < p + REPUBLISH_PERIOD_S + REPUBLISH_GRACE_S;
    let ok = entries.iter().filter(|e| on_time(e.1)).count();
    let late: Vec<Value> = entries
        .iter()
        .filter(|e| !on_time(e.1))
        .map(|e| json!({ "entrée": e.0, "dernière publication": if e.1 == 0 { Value::Null } else { json!(e.1) } }))
        .collect();
    json!({
        "entrées gérées": entries.len(),
        "à jour": ok,
        "taux de republication (%)": (ok as f64 * 1000.0 / entries.len().max(1) as f64).round() / 10.0,
        "prochaine republication": entries.iter().map(|e| e.2).filter(|t| *t > 0).min(),
        "en retard ou jamais publiées": late,
    })
}

fn node_entry_status(sh: &Shared) -> Value {
    let s = sh.node_entry.lock().unwrap().clone();
    json!({
        "preuve VDF": if s.proof_ready { json!("prête") } else {
            json!(s.proof_error.clone().unwrap_or_else(|| "calcul en cours (≈ 1 min)".into())) },
        "adresse annoncée": announced_direct(&sh.config, &sh.nat.lock().unwrap()).map(|(i, p)| format!("{i}:{p}")),
        "adresses publiées": s.published_addrs,
        "publiée le": s.published_at,
        "prochaine republication": if s.published_at.is_some() { json!(s.next_republish) } else { Value::Null },
        "erreur": s.last_error,
        "identité peut-être dupliquée": s.twin_warning,
    })
}

fn snapshot_status(sh: &Shared) -> Value {
    let snap = dispersal_view(sh).snapshot;
    json!({
        "dernier snapshot": if snap.last_at == 0 { Value::Null } else { json!(snap.last_at) },
        "fragments placés": snap.stripe.as_ref().map(|s| s.parity.len()),
        "publié dans l'entrée Node": sh.node_entry.lock().unwrap().published_snapshot.is_some(),
        "erreur": snap.last_error,
    })
}

/// Points de la carte du dashboard.
pub fn map_points(sh: &Shared) -> Value {
    // Pairs du réseau local (adresse privée) : localisés par l'adresse
    // publique de la box, celle de ce Nœud.
    let public = |ip: &str| {
        ip.parse::<std::net::IpAddr>()
            .is_ok_and(|a| !crate::geo::is_private(&a))
    };
    let own_ip: Option<String> = sh
        .config
        .public_ip
        .clone()
        .filter(|i| public(i))
        .or_else(|| {
            let n = sh.nat.lock().unwrap();
            n.direct_tcp()
                .map(|(ip, _)| ip)
                .filter(|i| public(i))
                .or_else(|| n.public_ip.clone())
        });
    let view = dispersal_view(sh);
    let s = sh.service.lock().unwrap();
    let peers = view.partnering.peers;
    let black = view.upkeep.blacklist;
    let addrs = sh.addrs.lock().unwrap();
    let mut points = Vec::new();
    let mut unlocated: std::collections::BTreeMap<&str, u64> = Default::default();
    let ip_of_addr = |a: &String| -> Option<String> {
        a.parse::<Multiaddr>().ok()?.iter().find_map(|p| match p {
            libp2p::multiaddr::Protocol::Ip4(v) => Some(v.to_string()),
            libp2p::multiaddr::Protocol::Ip6(v) => Some(v.to_string()),
            _ => None,
        })
    };
    let mut push = |kind: &'static str, ip: Option<String>, label: String, detail: String| {
        let (ip, detail) = match ip {
            Some(i) if !i.is_empty() && !public(&i) && own_ip.is_some() => (
                own_ip.clone(),
                if detail.is_empty() {
                    "réseau local".to_string()
                } else {
                    format!("{detail} · réseau local")
                },
            ),
            other => (other, detail),
        };
        match ip.as_deref().and_then(|i| sh.geo.read().unwrap().locate(i)) {
            Some(p) => points.push(json!({ "kind": kind, "lat": p.lat, "lon": p.lon, "label": label,
                "detail": format!("{}{}{}", [p.city.as_str(), p.country.as_str()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(", "), if detail.is_empty() { "" } else { " — " }, detail) })),
            None => *unlocated.entry(kind).or_default() += 1,
        }
    };
    let mut seen = std::collections::HashSet::new();
    for (n, (at, why)) in &black {
        seen.insert(n.clone());
        let ip = peers.get(n).map(|p| p.ip.clone()).filter(|i| !i.is_empty());
        push(
            "liste noire",
            ip,
            format!("{}…", &n[..16.min(n.len())]),
            format!("{why} depuis {at}"),
        );
    }
    for (id, p) in &s.partners {
        let n = hx(id);
        if !seen.insert(n.clone()) {
            continue;
        }
        let ip = addrs
            .get(id)
            .and_then(ip_of_addr)
            .or_else(|| peers.get(&n).map(|p| p.ip.clone()));
        push(
            "partenaire",
            ip,
            s3m_protocol::pseudo::display(&[s.partner_names.get(id).map(String::as_str)], id),
            format!(
                "confiés {} · reçus {}",
                p.ledger.hosted_for_partner, p.ledger.hosted_by_partner
            ),
        );
    }
    for (n, p) in &peers {
        if seen.contains(n) || !(p.status == "candidat" || p.status == "terminé") {
            continue;
        }
        push(
            "candidat",
            Some(p.ip.clone()),
            format!("{}…", &n[..16.min(n.len())]),
            p.status.clone(),
        );
    }
    for id in s.users.keys() {
        push(
            "utilisateur",
            s.last_user_ip.get(id).cloned(),
            s3m_protocol::pseudo::display(&[s.user_labels.get(id).map(String::as_str)], id),
            if s.auto_attached.contains(id) {
                "rattachement automatique".into()
            } else {
                String::new()
            },
        );
    }
    json!({ "points": points, "non_localises": unlocated, "geoip": sh.geo.read().unwrap().available(), "attribution": sh.geo.read().unwrap().source() })
}

/// Sauvegarde l'état de dispersion (`store.sqlite`, lignes modifiées
/// seulement).
pub fn save_dispersal(c: &Config, st: &mut DispersalState) -> Result<(), DaemonError> {
    crate::dispersal_db::save(&c.data_dir, st).map_err(DaemonError::Config)
}

/// Sauvegarde l'état de dispersion ; copie de secours si la base le refuse
/// (`protocols.dispersion-transactionnelle#copie-secours`).
pub fn persist_dispersal(sh: &Shared, d: &mut DispersalState, now: u64, force: bool) {
    let mut h = sh.save_health.lock().unwrap();
    let was = h.failing_since.is_some();
    crate::dispersal_db::persist(&sh.config.data_dir, d, &mut h, now, force);
    match (was, h.failing_since.is_some()) {
        (false, true) => eprintln!("{}", s3m_protocol::i18n::tr(&format!("enregistrement de l'état de dispersion : {}", h.last_error))),
        (true, false) => {
            drop(h);
            note(sh, "dispersal state saved again in the storage database; backup copy removed");
        }
        _ => {}
    }
}

/// Contrôle quotidien de la base (`protocols.stockage-physique#surveillance-base`).
async fn store_check_tick(sh: &Arc<Shared>, d: &mut DispersalState, now: u64) {
    if sh.save_health.lock().unwrap().corrupt.is_some() || !sh.service.lock().unwrap().store_check_if_due(now) {
        return;
    }
    let span = schedule::enter(Job::StoreCheck, now, Why::Due);
    let dir = sh.config.data_dir.clone();
    let res = tokio::task::spawn_blocking(move || crate::dispersal_db::quick_check(&dir))
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
    span.result(1, &res);
    drop(span);
    let Err(e) = res else { return };
    // État exact gardé tout de suite ; plus aucune écriture dans la base.
    sh.save_health.lock().unwrap().corrupt = Some((now, e.clone()));
    persist_dispersal(sh, d, now, true);
    let _ = std::fs::write(crate::dispersal_db::corrupt_marker(&sh.config.data_dir), e.as_bytes());
    note(sh, format!("storage database corrupt ({e}): backup copy of the dispersal state written; the database will be set aside at the next start"));
    alert_tick(sh, now).await;
    if sh.store_auto_restart.load(std::sync::atomic::Ordering::SeqCst) {
        note(sh, "automatic restart after the storage database corruption");
        sh.restart.notify_one();
    }
}

/// Lit l'état de dispersion ; migre l'ancien `dispersal.json`.
pub fn load_dispersal(c: &Config) -> Result<DispersalState, DaemonError> {
    Ok(crate::dispersal_db::load(&c.data_dir)
        .map_err(DaemonError::Config)?
        .unwrap_or_default())
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or(format!("champ « {k} » manquant"))
}

fn number(v: &Value, k: &str) -> Result<u64, String> {
    match v.get(k) {
        Some(Value::Number(n)) => n.as_u64().ok_or(format!("« {k} » invalide")),
        Some(Value::String(s)) => s.trim().parse().map_err(|_| format!("« {k} » invalide")),
        _ => Err(format!("champ « {k} » manquant")),
    }
}

/// Taille lisible : Mio sous 1 Gio, Gio au-delà
/// (`deploiement.packaging#espace-de-secours-ecrans`).
pub fn size_mio_gio(b: u64) -> String {
    const MIB: f64 = (1u64 << 20) as f64;
    if b < 1 << 30 {
        format!("{:.0} Mio", b as f64 / MIB)
    } else {
        format!("{:.1} Gio", b as f64 / (1024.0 * MIB))
    }
}

/// Quota refusé s'il dépasse la part des utilisateurs (1 / (1 + coef) des
/// volumes), avec une explication.
fn quota_room(s: &crate::exchange::NodeService, id: &[u8; 32], quota: u64) -> Result<(), String> {
    match s.user_room(Some(id)) {
        Some(room) if quota > room => {
            let g = |b: u64| format!("{:.1} Gio", b as f64 / (1u64 << 30) as f64);
            Err(format!(
                "quota refusé : il reste {} pour les utilisateurs. Chaque donnée d'utilisateur demande trois fois sa taille chez les partenaires, et autant ici pour eux : les utilisateurs ont droit au quart des volumes ({} sur {}). Ajoutez un volume ou réduisez d'autres quotas.",
                g(room), g(s.users_cap().unwrap_or(0)), g(s.capacity_bytes)
            ))
        }
        _ => Ok(()),
    }
}

/// Capacité des volumes actifs et espace offert recalculés.
pub fn refresh_capacity(sh: &Shared) {
    let cap: u64 = volume_usage(sh).iter().filter(|u| !u.draining).map(|u| u.max_capacity_bytes).sum();
    let mut s = sh.service.lock().unwrap();
    s.capacity_bytes = cap;
    s.emergency.set_capacity(cap);
    s.refresh_offer();
}

/// « Ajouter un utilisateur » (rattachement manuel, en fenêtre),
/// sous les tableaux d'utilisateurs.
fn users_buttons(v: &mut Value) {
    let forms = json!([
        { "nom": "attach_user", "libellé": "Ajouter un utilisateur", "panneau": { "titre": "Ajouter un utilisateur",
            "texte": ["Rattachement manuel : l'utilisateur vous communique son identifiant, affiché par l'assistant de S3m."],
            "formulaires": [{ "nom": "attach_user", "libellé": "Rattacher",
                "champs": ["user_id", "quota (Gio)"],
                "libellés": { "user_id": "identifiant de l'utilisateur" },
                "types": { "quota (Gio)": "number" },
                "aide": { "user_id": "Affiché par l'assistant de S3m de l'utilisateur" } }] } }
    ]);
    let rows = v["utilisateurs rattachés"].take();
    v["utilisateurs rattachés"] = json!({ "_contenu": rows, "_formulaires": forms });
}

/// Section « équilibre du stockage » (`node.PartnerAccount#dimensionnement`) :
/// les utilisateurs ont droit à 1 / (1 + coef) des volumes, les partenaires
/// au reste.
fn balance_status(sh: &Shared, v: &mut Value) {
    let s = sh.service.lock().unwrap();
    let coef = crate::dispersal_engine::COEF as f64;
    let g = |b: i128| {
        let x = b as f64 / (1u64 << 30) as f64;
        if x < 0.0 { format!("−{:.1} Gio", -x) } else { format!("{x:.1} Gio") }
    };
    let cap = s.capacity_bytes as i128;
    let quotas = s.quotas_total(None) as i128;
    // Quota total autorisé : rattachement automatique actif, nombre maxi
    // d'utilisateurs × quota par utilisateur (au moins les quotas accordés) ;
    // sinon les quotas des utilisateurs rattachés.
    let auto_attach = s.attach_policy.enabled;
    let allowed = if auto_attach {
        (s.attach_policy.quota_bytes as i128 * s.attach_policy.max_users as i128).max(quotas)
    } else {
        quotas
    };
    let (emergency, system) = (s.emergency_reserve() as i128, s.system_reserve() as i128);
    let remaining = cap - allowed - emergency - system;
    // Espace offert à la main : c'est lui qui compte pour les partenaires.
    let manual = !s.partner_policy.offer_auto;
    let offer = s.partner_policy.offer_bytes as i128;
    let partners = if manual { offer } else { remaining };
    let base = allowed + emergency + system;
    let ratio = if base > 0 { partners as f64 / base as f64 } else { 0.0 };
    let ok = cap == 0 || (partners >= 0 && ratio >= coef);
    let mut b = json!({
        "capacité totale": g(cap),
        "espace des utilisateurs": format!("{} / {}", g(quotas), g(allowed)),
        "espace de secours": g(emergency),
        "espace système": g(system),
        "espace restant pour les partenaires": g(remaining),
        "équilibre du stockage": format!("{:.2} (objectif : {} au moins)", ratio, coef as u64),
        // Valeurs réglées dans une autre section : ouverte en modification.
        "_liens": {
            "capacité totale": { "page": "volumes" },
            "espace des utilisateurs": { "page": "utilisateurs", "section": "rattachement automatique" },
            "espace de secours": { "page": "secours", "section": "espace de secours" },
            "espace restant pour les partenaires": { "page": "partenaires", "section": "accueil des partenaires" },
        },
        "quota total autorisé": if auto_attach { "rattachement automatique : nombre maxi d'utilisateurs × quota par utilisateur" } else { "rattachement automatique désactivé : quotas des utilisateurs rattachés" },
        "_note": format!("Espace des utilisateurs : quotas accordés / quota total autorisé (nombre maxi d'utilisateurs × quota par utilisateur). Équilibre = espace des partenaires / (utilisateurs + secours + système) : chaque donnée gardée ici demande {} fois sa taille chez les partenaires, qui en gardent autant ici.", coef as u64),
    });
    if !ok {
        let need = (coef * base as f64) as i128 + base - cap;
        b["à corriger"] = json!([
            if partners < 0 {
                format!("Mauvaise configuration : les espaces promis dépassent la capacité de {} ; les partenaires n'ont plus de place pour protéger les données.", g(-partners))
            } else {
                format!("Mauvaise configuration : l'espace des partenaires ne protège que {:.2} fois les données promises (il en faut {}).", ratio, coef as u64)
            },
            format!("Solution 1 : ajouter des disques (environ {} de plus) — écran Disques.", g(need.max(0))),
            "Solution 2 : réduire le quota par utilisateur — écran Utilisateurs, « Rattachement automatique ».".to_string(),
            "Solution 3 : réduire le nombre maxi d'utilisateurs — écran Utilisateurs, « Rattachement automatique ».".to_string(),
            "Solution 4 : réduire l'espace de secours — écran Espace de secours.".to_string(),
        ]);
    }
    if manual {
        b["espace offert aux partenaires (réglé à la main)"] = json!(g(offer));
        if remaining >= 0 && offer < remaining {
            b["espace vide inexploité"] = json!(format!("{} : l'espace offert aux partenaires est inférieur à l'espace restant (écran Partenaires, « Accueil des partenaires »).", g(remaining - offer)));
        }
    }
    b["_tenable"] = json!(ok);
    v["équilibre du stockage"] = b;
    drop(s);
    if manual && offer > remaining {
        push_banner(v, json!({
            "texte": "Stockage : l'espace offert aux partenaires dépasse l'espace disponible",
            "détail": [
                format!("Vous offrez {} à vos partenaires, mais il ne reste que {} une fois réservés les utilisateurs, l'espace de secours et le système. Si les partenaires remplissent ce qui leur est promis, les disques seront pleins et vos utilisateurs ne pourront plus écrire.", g(offer), g(remaining)),
                "Réduisez l'espace offert aux partenaires, réactivez « espace offert automatique », ajoutez des disques, ou réduisez les quotas des utilisateurs.".to_string(),
            ],
            "page": "partenaires", "section": "accueil des partenaires", "bouton": "Configurer l'espace offert",
        }));
    }
}

/// Bandeau de la base du stockage (`protocols.stockage-physique#surveillance-base`).
fn store_status(sh: &Shared, v: &mut Value) {
    if let Some((_, a)) = store_banner(sh, unix_now()) {
        push_banner(v, json!({
            "texte": format!("Stockage : {}", store_alert_title(&a).to_lowercase()),
            "détail": store_alert_lines(&a),
            "page": "accueil",
        }));
    }
}

/// Bandeau d'alerte ajouté à ceux déjà présents (`bandeau` : objet ou liste).
fn push_banner(v: &mut Value, b: Value) {
    v["bandeau"] = match v["bandeau"].take() {
        Value::Null => b,
        Value::Array(mut a) => {
            a.push(b);
            Value::Array(a)
        }
        one => json!([one, b]),
    };
}


pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Action critique (`crate::node2fa`) : liste fixe, et application des
/// volumes si le brouillon déclare un volume perdu ou en efface un.
fn is_critical(sh: &Shared, name: &str) -> bool {
    crate::node2fa::CRITICAL.contains(&name)
        || (name == "show_totp" && sh.node2fa.lock().unwrap().new_totp_is_critical())
        || (name == "volume_apply" && !sh.volumes_ui.lock().unwrap().draft.is_empty())
}

/// Enregistre l'état du MFA de l'opérateur dans les secrets chiffrés.
fn twofa_save(sh: &Shared) -> Result<(), String> {
    let st = sh.node2fa.lock().unwrap().clone();
    let r = sh.secrets.lock().unwrap().update(|s| s.operator = st);
    if let Err(e) = &r {
        note(sh, format!("encrypted secrets not saved: {e}"));
    }
    r
}

/// Essai d'un code 2FA, compté et enregistré (5 échecs : 15 min).
fn try_2fa_code(sh: &Shared, code: &str, now: u64) -> Result<(), String> {
    let secret = admin_secret(sh).ok_or("aucune application à confirmer : affichez d'abord le QR code")?;
    let r = sh.node2fa.lock().unwrap().try_code(&secret, code, now);
    let _ = twofa_save(sh);
    r.map_err(|e| {
        if e != crate::node2fa::CodeError::Malformed {
            note(sh, "2FA code refused (node 2FA)");
        }
        e.to_string()
    })
}

/// Défis des clés de l'opérateur ; ceux du canal distant, demandés avant toute
/// connexion, ne peuvent pas chasser ceux du tableau de bord local.
#[derive(Default)]
pub struct OperatorChallenges {
    local: crate::mfa::Challenges,
    remote: crate::mfa::Challenges,
    /// Enregistrement du premier facteur dont la phrase a été prouvée.
    proven: Option<[u8; 32]>,
}

/// Origine d'une action : tableau de bord local, ou pair du canal
/// d'administration.
#[derive(Clone, Copy)]
pub enum Caller<'a> {
    Local,
    Remote(&'a [u8]),
}

impl Caller<'_> {
    fn port(&self, sh: &Shared) -> webauthn::Port {
        match self {
            Caller::Local => webauthn::Port::Exactly(sh.dashboard_port),
            Caller::Remote(_) => webauthn::Port::Any,
        }
    }
}

impl OperatorChallenges {
    fn of(&mut self, c: Caller) -> &mut crate::mfa::Challenges {
        match c {
            Caller::Local => &mut self.local,
            Caller::Remote(_) => &mut self.remote,
        }
    }
}

fn operator_scope(sh: &Shared, caller: Caller, op: &str, binding: [u8; 32]) -> crate::mfa::Scope {
    crate::mfa::Scope {
        peer: match caller {
            Caller::Local => Vec::new(),
            Caller::Remote(p) => p.to_vec(),
        },
        user: Vec::new(),
        operation: op.into(),
        binding,
        context: if op == "volume_apply" {
            serde_json::to_vec(&sh.volumes_ui.lock().unwrap().draft).expect("sérialisable")
        } else {
            Vec::new()
        },
    }
}

fn pub_node(sh: &Shared) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&sh.priv_node).verifying_key().to_bytes()
}

/// Nouveau défi pour `op` : `(nonce, échéance)`.
fn operator_challenge(sh: &Shared, caller: Caller, op: &str, binding: [u8; 32], now: u64) -> Result<([u8; 32], u64), String> {
    let scope = operator_scope(sh, caller, op, binding);
    sh.operator_challenges.lock().unwrap().of(caller).issue(scope, now)
}

/// Réponse d'une clé de sécurité de l'opérateur : vérifiée, compteur
/// enregistré, blocage des codes levé.
fn check_operator_key(sh: &Shared, caller: Caller, op: &str, binding: [u8; 32], a: &mfa::Assertion, now: u64) -> Result<(), String> {
    let scope = operator_scope(sh, caller, op, binding);
    let r = {
        let mut st = sh.node2fa.lock().unwrap();
        let mut ch = sh.operator_challenges.lock().unwrap();
        let r = ch.of(caller).verify(&pub_node(sh), &scope, &mut st.keys, a, caller.port(sh), now);
        if r.is_ok() {
            st.unlock_codes();
        }
        r
    };
    match r {
        Ok(()) => twofa_save(sh),
        Err(e) => {
            note(sh, format!("security key refused (node 2FA): {op}"));
            if e == webauthn::WebauthnError::Cloned {
                alert_operator(sh, "Clé de sécurité peut-être copiée", "Une clé de sécurité du tableau de bord de votre Nœud a peut-être été copiée : sa réponse a été refusée. Retirez cette clé (section « 2FA du nœud ») et enregistrez-en une autre.".into());
            }
            Err(format!("clé de sécurité refusée : {e}"))
        }
    }
}

/// Alerte envoyée par les canaux réglés, sans attendre.
fn alert_operator(sh: &Shared, title: &'static str, text: String) {
    let cfg = sh.alert_cfg.lock().unwrap().clone();
    let node = {
        let s = sh.service.lock().unwrap();
        s3m_protocol::pseudo::display(&[s.name.as_deref()], &s.node_id())
    };
    std::thread::spawn(move || {
        let _ = crate::alerts::dispatch(&cfg, &node, title, &text);
    });
}

/// `mfa_challenge` : défi d'une action (`action`, `valeurs`), à présenter à
/// une clé enregistrée. `key_challenge` : défi d'enregistrement d'une clé.
fn challenge_action(sh: &Shared, name: &str, mut v: Value) -> Result<Value, String> {
    let now = unix_now();
    let (keys, active) = {
        let st = sh.node2fa.lock().unwrap();
        (st.keys.iter().map(|k| k.credential_id.clone()).collect::<Vec<_>>(), st.active())
    };
    let mut proven = false;
    let (op, binding) = if name == "key_challenge" {
        mfa::key_name(&v)?;
        if !active {
            check_phrase_proof(sh, &mut v)?;
            proven = true;
        }
        (mfa::ADD_KEY_ACTION.to_string(), mfa::action_binding(mfa::ADD_KEY_ACTION, &v))
    } else {
        if keys.is_empty() {
            return Err("aucune clé de sécurité enregistrée sur ce Nœud".into());
        }
        let op = v["action"].as_str().unwrap_or("").to_string();
        let b = mfa::action_binding(&op, &v["valeurs"]);
        (op, b)
    };
    let (nonce, _) = operator_challenge(sh, Caller::Local, &op, binding, now)?;
    if proven {
        sh.operator_challenges.lock().unwrap().proven = Some(nonce);
    }
    let c = mfa::challenge(&pub_node(sh), &[], &op, &binding, &nonce);
    Ok(json!({ "ok": true, "données": mfa::browser_challenge(&c, &nonce, &keys) }))
}

/// Clé présentée à l'enregistrement, vérifiée. Premier facteur : la phrase
/// doit avoir été prouvée pour ce défi.
fn new_operator_key(sh: &Shared, v: &Value) -> Result<mfa::SecurityKey, String> {
    let (r, key_name) = mfa::Registration::of(v)?;
    let now = unix_now();
    let scope = operator_scope(sh, Caller::Local, mfa::ADD_KEY_ACTION, mfa::action_binding(mfa::ADD_KEY_ACTION, v));
    let active = sh.node2fa.lock().unwrap().active();
    let challenge = {
        let mut ch = sh.operator_challenges.lock().unwrap();
        if !active && ch.proven.take().map(|n| n.to_vec()).as_ref() != Some(&r.nonce) {
            return Err("prouvez d'abord que vous détenez la phrase du Nœud".into());
        }
        ch.local.take(&pub_node(sh), &scope, &r.nonce, now).map_err(|e| e.to_string())?
    };
    let mut key = webauthn::register(&r.attestation_object, &r.client_data_json, &challenge, Caller::Local.port(sh))
        .map_err(|e| e.to_string())?;
    key.name = key_name;
    key.added_at = now;
    // Refusée tout de suite plutôt que dans 72 h.
    sh.node2fa.lock().unwrap().clone().add_key(key.clone())?;
    Ok(key)
}

/// Action critique : exécutée avec un code 2FA ou une clé de sécurité, sinon
/// différée de 72 h (annulable), notée au journal et signalée par les alertes.
fn twofa_gate(sh: &Shared, caller: Caller, name: &str, v: &Value) -> Option<Result<Value, String>> {
    if !is_critical(sh, name) {
        return None;
    }
    let now = unix_now();
    let code = v.get("code 2FA").and_then(Value::as_str).unwrap_or("").trim().to_string();
    match mfa::assertion_of(v) {
        Ok(None) => {}
        Ok(Some(a)) => {
            return check_operator_key(sh, caller, name, mfa::action_binding(name, v), &a, now).err().map(Err);
        }
        Err(e) => return Some(Err(e)),
    }
    let (enabled, codes) = {
        let st = sh.node2fa.lock().unwrap();
        (st.active(), st.code_secret().is_some())
    };
    if !code.is_empty() {
        if enabled && !codes {
            return Some(Err("ce Nœud n'accepte pas de code : utilisez votre clé de sécurité".into()));
        }
        if !enabled {
            return Some(Err("2FA du Nœud non activé : laissez le code vide (exécution dans 72 h, annulable) ou activez d'abord le 2FA".into()));
        }
        return match try_2fa_code(sh, &code, now) {
            Ok(()) => None,
            Err(e) => Some(Err(e)),
        };
    }
    let mut values = v.clone();
    if let Some(o) = values.as_object_mut() {
        o.remove("code 2FA");
    }
    // La clé à enregistrer est vérifiée dès maintenant.
    if name == mfa::ADD_KEY_ACTION {
        values = json!({ "clé": v["clé"].clone() });
    }
    if name == "volume_apply" {
        values["_brouillon"] = json!(sh.volumes_ui.lock().unwrap().draft.clone());
    }
    let label = crate::node2fa::label(name);
    let op = sh.node2fa.lock().unwrap().defer(name, values, label, now);
    if let Err(e) = twofa_save(sh) {
        return Some(Err(e));
    }
    let when = format!("le {}", op.due_at);
    note(sh, format!("critical action delayed by 72 h (no 2FA code): {label}, runs {when} unless cancelled"));
    alert_operator(sh, "Action critique en attente", format!("Une action critique a été demandée sur le tableau de bord de votre Nœud sans code 2FA : {label}. Elle sera exécutée dans 72 h. Si ce n'est pas vous, annulez-la (tableau de bord, « Opérations critiques en attente ») et activez le 2FA du Nœud."));
    Some(Ok(json!({ "ok": true, "message": format!(
        "Sans code 2FA : « {label} » sera exécutée dans 72 h, sauf annulation (« Opérations critiques en attente »)") })))
}

/// Annonce, ou retrait de l'annonce, d'un Nœud de remplacement
/// (`securite.incidents-compromissions#annonce-remplacement`).
fn replacement_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    use crate::incidents::Replacement;
    let me = sh.service.lock().unwrap().node_id();
    let words = sh.phrase.split_whitespace().collect::<Vec<_>>().join(" ");
    let seed = mnemonic_to_seed(&words, "").map_err(|e| e.to_string())?;
    let recovery = crate::incidents::node_identity(&seed, sh.config.identity_index).map_err(|e| e.to_string())?.recovery_seed;
    let new = match name {
        "withdraw_replacement" => None,
        _ => {
            let n = unhex32(field(v, "nœud de remplacement")?.trim()).map_err(|_| "identifiant du nouveau Nœud : 64 caractères hexadécimaux attendus")?;
            if n == me {
                return Err("c'est l'identifiant de ce Nœud : indiquez celui du nouveau".into());
            }
            Some(n)
        }
    };
    Replacement::announce(&sh.config.data_dir, &recovery, &me, new.as_ref(), unix_now()).map_err(|e| e.to_string())?;
    // Republication sans attendre l'échéance.
    sh.schedule.set_due(Job::NodeEntry, Some(unix_now()));
    Ok(json!({ "ok": true, "message": if new.is_some() {
        "Remplacement annoncé : l'annuaire sera mis à jour dans la minute. Laissez ce Nœud allumé jusqu'à ce que vos utilisateurs aient migré."
    } else {
        "Annonce de remplacement retirée : l'annuaire sera mis à jour dans la minute"
    } }))
}

fn replacement_status(sh: &Shared) -> Value {
    let r = crate::incidents::Replacement::load(&sh.config.data_dir);
    let mut content = json!({ "_note": "Si ce Nœud est remplacé (clé compromise, machine changée), annoncez ici son successeur. Chaque utilisateur verra l'empreinte du nouveau Nœud et décidera lui-même de le rejoindre : communiquez-la-lui aussi par un autre moyen. Si la phrase secrète de ce Nœud a pu être volée, envoyez plutôt une alerte (page Messages)." });
    let mut forms = vec![json!({ "nom": "announce_replacement", "libellé": "Annoncer le remplacement", "style": "secondary",
        "champs": ["nœud de remplacement"], "valeurs": { "nœud de remplacement": r.to },
        "aide": { "nœud de remplacement": "Identifiant du nouveau Nœud (64 caractères), déjà démarré et publié dans l'annuaire : page Identité de son tableau de bord" },
        "confirmer": "Annoncer ce Nœud comme remplaçant à tous vos utilisateurs ?" })];
    if let Some(to) = unhex32(&r.to).ok().filter(|_| !r.pointer.is_empty()) {
        content["nœud de remplacement annoncé"] = json!(s3m_protocol::pseudo::fingerprint(&to));
        content["annoncé le"] = json!(format!("le {}", r.announced_at));
        forms.push(json!({ "nom": "withdraw_replacement", "libellé": "Retirer l'annonce", "style": "secondary", "champs": [] }));
    }
    json!({ "_contenu": content, "_formulaires": forms })
}

/// Actions critiques échues : exécutées (un brouillon de volumes modifié
/// depuis la demande abandonne l'opération).
pub fn run_due_node_ops(sh: &Shared, now: u64) -> schedule::Tally {
    let mut tally = schedule::Tally::default();
    let due = sh.node2fa.lock().unwrap().take_due(now);
    if due.is_empty() {
        return tally;
    }
    let _ = twofa_save(sh);
    for op in due {
        let mut v = op.values.clone();
        if op.name == "volume_apply" {
            let draft = json!(sh.volumes_ui.lock().unwrap().draft.clone());
            if v.get("_brouillon") != Some(&draft) {
                note(sh, format!("delayed action dropped: {} (volume changes modified since the request)", op.label));
                tally.fail("volume changes modified since the request");
                continue;
            }
            if let Some(o) = v.as_object_mut() {
                o.remove("_brouillon");
            }
        }
        match act_inner(sh, &op.name, v) {
            Ok(_) => {
                tally.ok += 1;
                note(sh, format!("delayed action executed: {}", op.label));
            }
            Err(e) => {
                note(sh, format!("delayed action failed: {} ({e})", op.label));
                tally.fail(e);
            }
        }
    }
    tally
}

/// Section « 2FA du nœud » et opérations critiques en attente ; bandeau
/// tant que le 2FA n'est pas activé ; champ « code 2FA » des actions critiques.
const KEYS_NOTE: &str = "Une clé USB FIDO2, ou la clé intégrée à cet ordinateur (Windows Hello, Touch ID). Une clé intégrée ne fonctionne que sur cet ordinateur : pour administrer le Nœud depuis un autre, enregistrez une clé USB. Deux clés sont conseillées, l'une gardée en lieu sûr.";

/// Les deux boutons de l'ajout, dès qu'une clé est enregistrée.
const ADD_HELP: &str = "« Ajouter une clé de sécurité » : enregistre une nouvelle clé. Avec un code 2FA, l'ajout est immédiat ; sans code, il attend 72 h et reste annulable.";
const USE_HELP: &str = "« Utiliser une clé de sécurité » : fait le même ajout tout de suite, sans code. Présentez d'abord la nouvelle clé, puis une clé déjà enregistrée, qui l'autorise.";

fn node2fa_status(sh: &Shared, v: &mut Value) {
    let st = sh.node2fa.lock().unwrap().clone();
    let enabled = st.active();
    let reveal = sh.admin_reveal_until.lock().unwrap().is_some_and(|t| unix_now() < t);
    let mut content = json!({
        "état": if enabled { "activé" } else { "non activé" },
        "application d'authentification": if st.totp_on { "activée" } else if st.totp_lost || st.totp_secret.is_some() { "à activer : code à confirmer" } else { "non activée" },
        "clés de sécurité": format!("{} sur {}", st.keys.len(), mfa::MAX_KEYS),
    });
    if let (true, Some(secret)) = (reveal && !st.totp_on, admin_secret(sh)) {
        let node_id = ed25519_dalek::SigningKey::from_bytes(&sh.priv_node).verifying_key().to_bytes();
        content["QR code 2FA"] = json!(crate::admin::qr_svg(&crate::admin::otpauth_uri(&secret, &node_id)));
        content["clé 2FA"] = json!(s3m_core::identity_derivation::base32_encode(&secret));
    }
    let code_locked = st.code_locked(unix_now());
    let mut forms = if st.totp_on {
        json!([
            { "nom": "regenerate_totp", "libellé": "Régénérer le 2FA (téléphone perdu)", "style": "secondary", "champs": [] },
            { "nom": "disable_node_2fa", "titre": if st.keys.is_empty() { "Désactiver le 2FA" } else { "Retirer l'application d'authentification" },
              "libellé": if st.keys.is_empty() { "Désactiver" } else { "Retirer" }, "style": "danger", "champs": [] }
        ])
    } else {
        json!([
            { "nom": "show_totp", "libellé": "1. Afficher le QR code (2 min)", "style": "secondary", "champs": [] },
            { "nom": "enable_node_2fa", "titre": "2. Confirmer avec un code", "libellé": "Activer l'application",
              "champs": ["code"], "types": { "code": "secret" }, "formats": { "code": s3m_protocol::code_2fa::format(false, false) },
              "aide": { "code": "Code à 6 chiffres affiché par l'application (Aegis, 2FAS, Google Authenticator…) après avoir scanné le QR code" } }
        ])
    };
    if let (false, Some(min)) = (st.totp_on, code_locked) {
        forms[1]["désactivé"] = json!(crate::node2fa::CodeError::Locked(min).to_string());
    }
    v["2FA du nœud"] = json!({ "_contenu": content, "_formulaires": forms,
        "_note": "Une application d'authentification ou une clé de sécurité : l'une des deux suffit, ici comme pour l'administration à distance. Sans elles, les actions critiques (clé d'annonce, alerte de compromission, modifications de volumes, phrase secrète en clair, 2FA) attendent 72 h." });
    let keys: Vec<Value> = st.keys.iter().map(|k| json!({
        "nom": k.name, "ajoutée le": k.added_at,
        "_actions": [{ "nom": "remove_security_key", "libellé": "Retirer", "style": "danger", "panneau": {
            "titre": format!("Retirer la clé de sécurité « {} »", k.name),
            "formulaires": [{ "nom": "remove_security_key", "libellé": "Retirer cette clé", "style": "danger", "champs": [],
                "fixes": { "clé": hx(&k.credential_id) } }] } }] })).collect();
    let mut add = json!({ "nom": mfa::ADD_KEY_ACTION, "libellé": "Ajouter une clé de sécurité", "style": "secondary",
        "register": true, "champs": [mfa::KEY_NAME_FIELD], "formats": { mfa::KEY_NAME_FIELD: mfa::key_name_format() } });
    if !st.keys.is_empty() {
        add["texte"] = json!([ADD_HELP, USE_HELP]);
    }
    v["clés de sécurité du nœud"] = json!({ "_contenu": keys, "_formulaires": [add],
        "_note": KEYS_NOTE });
    let rows: Vec<Value> = st.pending.iter().map(|o| json!({
        "opération": o.label, "demandée le": o.created_at, "exécutée le": o.due_at,
        "_actions": [{ "nom": "cancel_node_op", "libellé": "Annuler", "style": "danger", "valeurs": { "id": o.id.to_string() },
            "confirmer": "Annuler cette opération ? Si ce n'est pas vous qui l'avez demandée, activez le 2FA du Nœud." }] })).collect();
    if !rows.is_empty() {
        v["opérations critiques en attente"] = json!(rows);
    }
    if !enabled {
        push_banner(v, json!({
            "texte": "Sécurité : le tableau de bord de ce Nœud n'est pas protégé par la double authentification (2FA)",
            "détail": [
                "Toute personne qui ouvre ce tableau de bord (session laissée ouverte, ordinateur partagé ou piraté) peut, par exemple, envoyer une fausse alerte de compromission à vos utilisateurs, remplacer votre clé d'annonce ou déclarer un disque perdu. Ces actions attendent 72 h et vous êtes prévenu, mais seulement si vous voyez l'alerte à temps.",
                "Avec le 2FA, elles demandent un code affiché par une application de votre téléphone, ou une clé de sécurité (clé USB, empreinte, code de l'ordinateur) : sans l'un des deux, personne ne peut les faire. L'activation prend deux minutes.",
            ],
            "page": "securite", "bouton": "Activer le 2FA maintenant",
            "montrer": "2FA du nœud", "action": "show_totp",
        }));
    }
    if st.totp_on && st.totp_derived {
        push_banner(v, json!({ "texte": "Sécurité : régénérez le 2FA du Nœud",
            "détail": ["Le secret actuel se déduit de la phrase de récupération : qui la vole a aussi le 2FA. Un nouveau secret, tiré au hasard, n'en dépend plus."],
            "page": "securite", "section": "2FA du nœud", "bouton": "Régénérer le 2FA" }));
    }
    // Première clé : la preuve de la phrase suffit, sans code ni délai.
    let critical = |n: &str| is_critical(sh, n) && (enabled || n != mfa::ADD_KEY_ACTION);
    let offered = crate::node2fa::Offered { code: st.totp_on, key: !st.keys.is_empty(), locked: code_locked.filter(|_| st.totp_on) };
    crate::node2fa::add_code_fields(v, &critical, offered);
    let locked = sh.phrase_proof.lock().unwrap().locked_minutes(unix_now());
    crate::node2fa::add_proof_fields(v, !enabled, locked);
}

/// Un Nœud n'a qu'un appareil : l'historique de sa phrase n'en nomme pas.
const NO_DEVICE: [u8; 16] = [0; 16];

/// Commence l'historique de la phrase d'un Nœud, à côté de celle-ci.
pub fn start_phrase_history(config: &Config, mnemonic: &str, first: Kind) -> Result<PhraseHistory, String> {
    let seed = node_seed_from_mnemonic(mnemonic, config.identity_index).map_err(|e| e.to_string())?;
    if let Some(dir) = config.seed_file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    PhraseHistory::start(&path_of(&config.seed_file), &seed, NO_DEVICE, first, unix_now())
        .map_err(|e| format!("historique de la phrase : {e}"))
}

fn backup(sh: &Shared) -> Backup<'_> {
    Backup { owner: Owner::Node, history: &sh.phrase_history, tries: &sh.phrase_proof, phrase: &sh.phrase }
}

/// Phrase de récupération : vérification, historique et bandeau
/// (`deploiement.packaging#sauvegarde-phrase`).
fn phrase_status(sh: &Shared, v: &mut Value) {
    let now = unix_now();
    let node = {
        let s = sh.service.lock().unwrap();
        s3m_protocol::pseudo::display(&[s.name.as_deref()], &s.node_id())
    };
    backup(sh).show_in(v, now, &|_| String::new(), &[("nœud", node)]);
    if let Some(b) = phrase_backup::banner(Owner::Node, &sh.phrase_history.lock().unwrap(), now) {
        push_banner(v, b);
    }
}

/// Affichage, vérification et rappel de la phrase ; un affichage alerte
/// l'opérateur et s'inscrit au journal.
fn phrase_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    let r = backup(sh).act(name, v, &unix_now, &s3m_protocol::presence::ask);
    crate::node2fa::save_proof(&sh.config.data_dir, &sh.phrase_proof.lock().unwrap());
    match (name, &r) {
        (phrase_backup::SHOW, Ok(_)) => {
            note(sh, "recovery phrase shown");
            alert_operator(sh, "Phrase de récupération affichée", "La phrase de récupération de votre Nœud vient d'être affichée sur son tableau de bord. Si ce n'est pas vous, quelqu'un l'a peut-être lue : préparez le remplacement de ce Nœud (page « Sécurité »).".into());
        }
        (phrase_backup::REMINDER, _) | (_, Ok(_)) => {}
        (_, Err(_)) => note(sh, "recovery phrase not shown or not verified"),
    }
    r
}

/// Ouverture de la grille : nouvelles positions à chaque fois.
fn open_phrase_proof(sh: &Shared) -> Result<Value, String> {
    let r = backup(sh).open(unix_now());
    crate::node2fa::save_proof(&sh.config.data_dir, &sh.phrase_proof.lock().unwrap());
    r
}

/// Preuve de la phrase avant d'afficher ou de régénérer le 2FA ; les
/// champs des mots sont retirés des valeurs.
fn check_phrase_proof(sh: &Shared, v: &mut Value) -> Result<(), String> {
    let r = {
        let mut st = sh.phrase_proof.lock().unwrap();
        let r = st.verify(&sh.phrase, &|p| s3m_protocol::phrase_proof::answer_of(v, p), unix_now());
        crate::node2fa::save_proof(&sh.config.data_dir, &st);
        r
    };
    s3m_protocol::phrase_proof::strip_answers(v);
    if let Err(e) = &r {
        note(sh, "recovery phrase proof refused (node 2FA)");
        return Err(e.to_string());
    }
    Ok(())
}

/// Actions du dashboard Nœud ; les actions critiques passent par le 2FA.
pub fn act(sh: &Shared, name: &str, v: Value) -> Result<Value, String> {
    act_from(sh, Caller::Local, name, v)
}

fn act_from(sh: &Shared, caller: Caller, name: &str, v: Value) -> Result<Value, String> {
    if name == s3m_protocol::phrase_proof::OPEN_ACTION {
        return open_phrase_proof(sh);
    }
    if phrase_backup::ACTIONS.contains(&name) {
        return phrase_action(sh, name, &v);
    }
    if name == "mfa_challenge" || name == "key_challenge" {
        return challenge_action(sh, name, v);
    }
    if name == "enable_node_2fa" {
        let code = v.get("code").and_then(Value::as_str).unwrap_or("").to_string();
        try_2fa_code(sh, &code, unix_now())?;
        sh.node2fa.lock().unwrap().confirm_totp();
        twofa_save(sh)?;
        *sh.admin_reveal_until.lock().unwrap() = None;
        note(sh, "node 2FA enabled");
        return Ok(json!({ "ok": true, "message": "Application activée : les actions critiques demandent désormais un code ou une clé de sécurité (ou attendent 72 h)" }));
    }
    if name == "cancel_node_op" {
        let id: u64 = v.get("id").and_then(Value::as_str).and_then(|s| s.parse().ok()).ok_or("opération inconnue")?;
        let label = {
            let mut st = sh.node2fa.lock().unwrap();
            let pos = st.pending.iter().position(|o| o.id == id).ok_or("opération déjà exécutée ou annulée")?;
            st.pending.remove(pos).label
        };
        twofa_save(sh)?;
        note(sh, format!("delayed action cancelled: {label}"));
        return Ok(json!({ "ok": true, "message": format!("Annulée : {label}") }));
    }
    let mut v = v;
    if crate::node2fa::PROOF_ACTIONS.contains(&name) {
        check_phrase_proof(sh, &mut v)?;
    }
    // Premier facteur : la phrase a été prouvée, rien d'autre à exiger.
    let first = name == mfa::ADD_KEY_ACTION && !sh.node2fa.lock().unwrap().active();
    if name == mfa::ADD_KEY_ACTION {
        let key = new_operator_key(sh, &v)?;
        v["clé"] = serde_json::to_value(key).expect("sérialisable");
        for f in ["nonce", "attestation_object", "client_data_json"] {
            v.as_object_mut().expect("objet lu").remove(f);
        }
    }
    if let Some(r) = (!first).then(|| twofa_gate(sh, caller, name, &v)).flatten() {
        return r;
    }
    if let Some(o) = v.as_object_mut() {
        o.remove("code 2FA");
        o.remove(mfa::ASSERTION_FIELD);
    }
    act_inner(sh, name, v)
}

fn act_inner(sh: &Shared, name: &str, v: Value) -> Result<Value, String> {
    if matches!(name, "announce_replacement" | "withdraw_replacement") {
        return replacement_action(sh, name, &v);
    }
    if name == "disable_node_2fa" {
        sh.node2fa.lock().unwrap().remove_totp();
        twofa_save(sh)?;
        if sh.node2fa.lock().unwrap().active() {
            note(sh, "authenticator app removed (node 2FA)");
            return Ok(json!({ "ok": true, "message": "Application retirée : seules vos clés de sécurité sont acceptées" }));
        }
        note(sh, "node 2FA disabled");
        return Ok(json!({ "ok": true, "message": "2FA du Nœud désactivé" }));
    }
    if name == mfa::ADD_KEY_ACTION {
        let key: mfa::SecurityKey = serde_json::from_value(v["clé"].clone()).map_err(|_| "réponse de la clé de sécurité illisible")?;
        sh.node2fa.lock().unwrap().add_key(key)?;
        *sh.admin_reveal_until.lock().unwrap() = None;
        twofa_save(sh)?;
        note(sh, "security key added (node 2FA)");
        return Ok(json!({ "ok": true, "message": "Clé de sécurité enregistrée" }));
    }
    if name == "remove_security_key" {
        let id = v["clé"].as_str().and_then(|s| hex::decode(s).ok()).ok_or("clé de sécurité inconnue")?;
        let active = {
            let mut st = sh.node2fa.lock().unwrap();
            let n = st.keys.len();
            st.keys.retain(|k| k.credential_id != id);
            if st.keys.len() == n {
                return Err("clé de sécurité inconnue".into());
            }
            st.active()
        };
        twofa_save(sh)?;
        note(sh, "security key removed (node 2FA)");
        if !active {
            note(sh, "node 2FA disabled");
        }
        return Ok(json!({ "ok": true, "message": if active { "Clé de sécurité retirée" } else { "Dernière clé de sécurité retirée : 2FA du Nœud désactivé" } }));
    }
    if name == "set_config" {
        return set_config(sh, &v);
    }
    // Explorateur de dossiers (volumes) : machine du Nœud.
    if name == "fs_browse" {
        return s3m_protocol::local_fs::browse(&v);
    }
    if name == "fs_mkdir" {
        return s3m_protocol::local_fs::mkdir(&v);
    }
    if name.starts_with("volume_") {
        return volume_action(sh, name, &v);
    }
    if name.starts_with("vault_") {
        return vault_action(sh, name, &v);
    }
    if name == "regenerate_totp" {
        regenerate_totp(sh)?;
    }
    if name == "show_totp" {
        // Un secret confirmé n'est plus jamais réaffiché.
        let (on, missing) = {
            let st = sh.node2fa.lock().unwrap();
            (st.totp_on, st.secret().is_none())
        };
        if on {
            return Err("2FA déjà activé : son QR code n'est plus affiché ; régénérez le 2FA pour en obtenir un nouveau".into());
        }
        if missing {
            regenerate_totp(sh)?;
        }
    }
    if name == "show_totp" || name == "regenerate_totp" {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        *sh.admin_reveal_until.lock().unwrap() = Some(now + 120);
        return Ok(json!({ "ok": true, "message": if name == "show_totp" {
            "QR code 2FA affiché pendant 2 minutes (section « 2FA du nœud »)"
        } else {
            "Nouveau 2FA : scannez le nouveau QR code ; l'ancien et les sessions à distance ne valent plus"
        } }));
    }
    if name == "planification" {
        return schedule_view(sh, &v);
    }
    if name == "usage" {
        return usage_view(sh, &v);
    }
    if name == "monitoring" {
        return sh.monitor.lock().unwrap().view(&v, unix_now());
    }
    if name == "set_monitoring" {
        return save_thresholds(sh, &v);
    }
    if let Some(r) = channel_action(sh, name, &v) {
        return r;
    }
    if name == "restart_node" {
        note(sh, "restart requested from the dashboard");
        sh.restart.notify_one();
        return Ok(json!({ "ok": true,
            "message": "Redémarrage en cours : le tableau de bord se reconnecte dans quelques secondes" }));
    }
    if name == "test_alerts" {
        let cfg = sh.alert_cfg.lock().unwrap().clone();
        let node = {
            let s = sh.service.lock().unwrap();
            s3m_protocol::pseudo::display(&[s.name.as_deref()], &s.node_id())
        };
        let errors = tokio::task::block_in_place(|| {
            crate::alerts::dispatch(&cfg, &node, "Alerte d'essai", "Les alertes de ce Nœud vous parviennent.")
        });
        return if errors.is_empty() {
            Ok(json!({ "ok": true, "message": "Alerte d'essai envoyée sur les canaux configurés" }))
        } else {
            // Une erreur par canal : chacune convertie en clé avant la réunion.
            Err(errors.iter().map(|e| s3m_protocol::i18n::keyed(e)).collect::<Vec<_>>().join(" ; "))
        };
    }
    if name == "secrets_checked" {
        sh.secrets.lock().unwrap().update(|s| {
            if s.recovery.as_ref().is_some_and(|r| !r.pending()) {
                s.recovery = None;
            }
        })?;
        return Ok(json!({ "ok": true, "message": "Message retiré" }));
    }
    if name == "clock_confirm" {
        sh.service.lock().unwrap().clock_freeze = None;
        note(sh, "time confirmed by the operator: time-based deletions resumed");
        let _ = save(sh);
        return Ok(json!({ "ok": true, "message": "Heure confirmée" }));
    }
    if name == "disk_alert_resolved" {
        let vid: u32 = field(&v, "volume")?.parse().map_err(|_| "volume invalide")?;
        if let Some(p) = sh.service.lock().unwrap().store.physical() {
            p.clear_faults(vid);
        }
        note(sh, format!("volume {vid} alerts marked as resolved"));
        return Ok(json!({ "ok": true, "message": format!("Alertes du volume {vid} effacées ; elles réapparaîtront si l'erreur se reproduit") }));
    }
    if name == "rehabilitate_partners" {
        sh.rehabilitate.store(true, std::sync::atomic::Ordering::SeqCst);
        return Ok(json!({ "ok": true, "message": "Réhabilitation au prochain cycle (30 s au plus)" }));
    }
    if name == "unblacklist" {
        let n = field(&v, "nœud")?.to_lowercase();
        let id: [u8; 32] = hex::decode(&n)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("identifiant de Nœud invalide")?;
        sh.service.lock().unwrap().blacklisted.remove(&id);
        note(
            sh,
            format!("{}… retiré de la liste noire", &n[..16.min(n.len())]),
        );
        let msg = match sh.dispersal.try_lock() {
            Ok(mut d) => {
                if !d.unblacklist(&n) {
                    return Err("ce Nœud n'est pas en liste noire".into());
                }
                persist_dispersal(sh, &mut d, unix_now(), false);
                "Nœud retiré de la liste noire"
            }
            Err(_) => {
                sh.unblacklist.lock().unwrap().push(n);
                "Retrait enregistré : appliqué à la fin du cycle de contrôle en cours"
            }
        };
        return Ok(json!({ "ok": true, "message": msg }));
    }
    let mut s = sh.service.lock().unwrap();
    match name {
        "attach_user" => {
            let id = unhex32(field(&v, "user_id")?)?;
            let quota_bytes = gib(&v, "quota (Gio)")?
                .or(number(&v, "quota_bytes").ok())
                .ok_or("quota manquant")?;
            quota_room(&s, &id, quota_bytes)?;
            let e = s.users.entry(id).or_insert(UserAccount {
                // L'attachement vient de l'Utilisateur, à son premier contact.
                salt: Vec::new(),
                quota_bytes,
                used_bytes: 0,
                root: [0; 32],
            });
            e.quota_bytes = quota_bytes;
        }
        "add_partner" => {
            let id = unhex32(field(&v, "node_id")?)?;
            let blacklisted = sh
                .dispersal
                .try_lock()
                .map(|d| d.upkeep.is_blacklisted(&id))
                .map_err(|_| "cycle de contrôle en cours, réessayez dans un instant".to_string())?;
            if blacklisted {
                return Err("partenaire en liste noire (fraude PoS) : refusé".into());
            }
            let addr = field(&v, "addr")?;
            addr.parse::<Multiaddr>().map_err(|e| e.to_string())?;
            s.partners.entry(id).or_default();
            sh.addrs.lock().unwrap().insert(id, addr.to_string());
        }
        "set_user_inactivity" => {
            let id = unhex32(field(&v, "utilisateur")?)?;
            if !s.users.contains_key(&id) {
                return Err("utilisateur inconnu".into());
            }
            match field(&v, "délai d'inactivité avant suppression (j)").or_else(|_| field(&v, "jours")).map(str::trim).unwrap_or("") {
                "" => {
                    s.inactivity_days.remove(&id);
                }
                x => {
                    let d: u64 = x.parse().map_err(|_| "nombre de jours invalide")?;
                    s.inactivity_days.insert(id, crate::inactivity::validate_days(d)?);
                }
            }
        }
        "set_quota" => {
            let id = unhex32(field(&v, "user_id")?)?;
            let q = gib(&v, "quota (Gio)")?
                .or(number(&v, "quota_bytes").ok())
                .ok_or("quota manquant")?;
            quota_room(&s, &id, q)?;
            s.users
                .get_mut(&id)
                .ok_or("utilisateur inconnu")?
                .quota_bytes = q;
        }
        "set_emergency_policy" => {
            let rate = match field(&v, "taux de réserve (%)").map(str::trim) {
                Ok(x) if !x.is_empty() => {
                    let p: f64 = x.replace(',', ".").parse().map_err(|_| "taux de réserve invalide : de 0 à 10 %, par pas de 0,1 %")?;
                    if !(0.0..=10.0).contains(&p) {
                        return Err("taux de réserve invalide : de 0 à 10 %, par pas de 0,1 %".into());
                    }
                    (p * 100.0).round() as u16
                }
                _ => s.emergency.rate_bp,
            };
            let per =
                gib(&v, "espace par utilisateur (Gio)")?.unwrap_or(s.emergency.per_depositor_bytes);
            s.emergency.set_limits(rate, per).map_err(|e| e.to_string())?;
            s.refresh_offer();
        }
        "set_attach_policy" => {
            let yes = |x: &str| {
                matches!(
                    x.trim().to_lowercase().as_str(),
                    "oui" | "true" | "1" | "yes"
                )
            };
            let mut p = s.attach_policy;
            if let Some(b) = v.get("enabled").and_then(|x| x.as_bool()) {
                p.enabled = b;
            } else if let Ok(e) = field(&v, "enabled") {
                if !e.trim().is_empty() {
                    p.enabled = yes(e);
                }
            }
            if let Some(q) = gib(&v, "quota par utilisateur (Gio)")? {
                p.quota_bytes = q;
            } else if let Ok(q) = number(&v, "quota_bytes") {
                p.quota_bytes = q;
            }
            if let Ok(m) = number(&v, "max_users") {
                p.max_users = m as usize;
            }
            if let Ok(d) = number(&v, "délai d'inactivité avant suppression (j)").or_else(|_| number(&v, "inactivité avant suppression (jours)")) {
                p.inactivity_days = crate::inactivity::validate_days(d)?;
            }
            // Budget total : quota par utilisateur × nombre maximal d'utilisateurs.
            p.budget_bytes = p.quota_bytes.saturating_mul(p.max_users as u64);
            s.attach_policy = p;
        }
        _ => return Err(format!("action inconnue : {name}")),
    }
    drop(s);
    save(sh).map_err(|e| e.to_string())?;
    let message = match name {
        "attach_user" => "Utilisateur rattaché",
        "add_partner" => "Partenaire ajouté",
        "set_quota" => "Quota modifié",
        "set_user_inactivity" => "Durée d'inactivité enregistrée",
        "set_emergency_policy" => "Accueil des utilisateurs en détresse enregistré",
        _ => "Rattachement automatique enregistré",
    };
    Ok(json!({ "ok": true, "message": message }))
}

/// Enregistre et applique les seuils : `{ thresholds, disks }`, `disks` ne
/// citant que les disques qui ont leur propre réglage.
fn save_thresholds(sh: &Shared, v: &Value) -> Result<Value, String> {
    let t: crate::monitoring::Thresholds =
        serde_json::from_value(v["thresholds"].clone()).map_err(|_| "seuils invalides")?;
    let disks: crate::monitoring::DiskThresholds =
        serde_json::from_value(v["disks"].clone()).map_err(|_| "seuils invalides")?;
    crate::monitoring::check(&t, &disks)?;
    let path = sh.config.source.as_deref().ok_or("configuration sans fichier source")?;
    crate::settings::edit_raw(path, |f| {
        f["monitoring"] = json!(t);
        f["disk_thresholds"] = json!(disks);
    })?;
    set_thresholds(sh, &Config { monitoring: t, disk_thresholds: disks, ..sh.config.clone() });
    note(sh, "alert thresholds changed");
    Ok(json!({ "ok": true, "message": "Seuils d'alerte enregistrés et appliqués" }))
}

/// Actions du canal Nœud ↔ Utilisateurs (`protocols.canal-noeud`).
/// Écran « Flux et espace » (`deploiement.packaging#flux`) : total de tous
/// les Utilisateurs, ou part de `user` (hex).
fn usage_view(sh: &Shared, v: &Value) -> Result<Value, String> {
    use crate::usage::{DashboardContext, BLOCK_BYTES};
    let user = match v.get("user").and_then(Value::as_str).filter(|u| !u.is_empty()) {
        Some(u) => Some(unhex32(u)?),
        None => None,
    };
    let s = sh.service.lock().unwrap();
    let mut device_ip = HashMap::new();
    for (u, m) in &s.device_seen {
        for (peer, (_, ip)) in m {
            device_ip.insert((hex::encode(u), peer.clone()), (ip.clone(), s.country_of(ip)));
        }
    }
    let migration = s
        .users
        .keys()
        .map(|u| {
            use s3m_protocol::exchange::MigrationRole;
            let r = match s.migration_role(u) {
                MigrationRole::None => "none",
                MigrationRole::MovingOut => "moving_out",
                MigrationRole::MovingIn => "moving_in",
            };
            (*u, r)
        })
        .collect();
    let locate = |ip: &str| s.country_of(ip);
    let ctx = DashboardContext {
        names: s.partner_names.clone(),
        labels: s.user_labels.iter().map(|(u, l)| (hex::encode(u), l.clone())).collect(),
        locate: &locate,
        device_ip,
        quota_blocks: s.users.iter().map(|(u, a)| (*u, a.quota_bytes / BLOCK_BYTES)).collect(),
        undispersed: s.undispersed.iter().map(|(u, b)| (*u, b.len() as u64)).collect(),
        migration,
        users_room_blocks: s.users_cap().unwrap_or_else(|| s.quotas_total(None)) / BLOCK_BYTES,
    };
    let book = s.usage.clone();
    let mut out = book.lock().unwrap().dashboard(unix_now(), user.as_ref(), &ctx);
    out["maintenance"] = json!(s.maintenance);
    out["host"]["name"] = json!(s.name.clone().unwrap_or_default());
    out["host"]["fingerprint"] = json!(s3m_protocol::pseudo::fingerprint(&s.node_id()));
    Ok(out)
}

fn channel_action(sh: &Shared, name: &str, v: &Value) -> Option<Result<Value, String>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let r = {
        let mut s = sh.service.lock().unwrap();
        let node_id = s.node_id();
        match name {
            "set_node_name" => {
                let n = s3m_protocol::pseudo::sanitize(v.get("nom").and_then(Value::as_str).unwrap_or(""));
                s.name = (!n.is_empty()).then_some(n);
                Ok(json!({ "ok": true, "message": "Nom du Nœud enregistré ; l'annuaire sera mis à jour dans la minute" }))
            }
            "set_user_label" => (|| {
                let u = unhex32(field(v, "utilisateur")?.trim())?;
                if !s.users.contains_key(&u) {
                    return Err("utilisateur inconnu".to_string());
                }
                let l = s3m_protocol::pseudo::sanitize(v.get("pseudo").or_else(|| v.get("étiquette")).and_then(Value::as_str).unwrap_or(""));
                if l.is_empty() {
                    s.user_labels.remove(&u);
                } else {
                    s.user_labels.insert(u, l);
                }
                Ok(json!({ "ok": true, "message": "Pseudo enregistré" }))
            })(),
            "delete_user_message" => (|| {
                let u = unhex32(field(v, "utilisateur")?.trim())?;
                let t = number(v, "n°")?;
                if s.delete_user_message(&u, t) {
                    Ok(json!({ "ok": true, "message": "Message supprimé, 4 Kio rendus au quota de l'utilisateur" }))
                } else {
                    Err("message introuvable".to_string())
                }
            })(),
            "mark_all_user_messages_read" => {
                let users: Vec<[u8; 32]> = s.channel.inbox.received.iter().map(|m| m.user_id).collect();
                let n: usize = users.iter().map(|u| s.channel.inbox.mark_read(u)).sum();
                Ok(json!({ "ok": true, "message": format!("{n} message(s) marqué(s) lu(s)") }))
            }
            "mark_user_messages_read" => (|| {
                let u = unhex32(field(v, "utilisateur")?.trim())?;
                let n = s.channel.inbox.mark_read(&u);
                Ok(json!({ "ok": true, "message": format!("{n} message(s) marqué(s) lu(s)") }))
            })(),
            "send_user_message" => (|| {
                let u = unhex32(field(v, "utilisateur")?.trim())?;
                if !s.users.contains_key(&u) {
                    return Err("utilisateur inconnu".to_string());
                }
                let n = s.channel.post_info_to(&sh.priv_node, &u, field(v, "message")?, now)?;
                Ok(json!({ "ok": true, "message": format!("Message n° {n} envoyé à cet utilisateur") }))
            })(),
            "replace_announce_key" => s.channel.replace_announce(&sh.priv_node, now).map(|phrase| {
                json!({ "ok": true, "message": "Nouvelle clé d'annonce créée ; demande de remplacement envoyée aux utilisateurs",
                        "révéler": {
                            "titre": "Nouvelle phrase d'annonce : à noter maintenant",
                            "texte": [
                                "Ces 24 mots ne seront plus jamais affichés : le Nœud ne les conserve pas.",
                                "Notez-les sur papier (ne les photographiez pas) et rangez-les à part de la phrase de récupération du Nœud, ailleurs que sur cette machine.",
                                "Prévenez vos utilisateurs par un autre moyen (téléphone, courriel…) : leur application leur demande d'accepter le remplacement de la clé d'alerte, et ils ne doivent accepter que si vous le leur avez confirmé.",
                                "Tant qu'un utilisateur n'a pas accepté, une alerte signée par cette nouvelle clé ne l'atteint pas."
                            ],
                            "24 mots": phrase,
                            "vérifier": true,
                            "fermer": "J'ai noté les 24 mots"
                        } })
            }),
            "send_message" => field(v, "message")
                .and_then(|t| s.channel.post_info(&sh.priv_node, t, now))
                .map(|n| json!({ "ok": true, "message": format!("Message n° {n} envoyé") })),
            "create_announce_key" => s.channel.create_announce().map(|phrase| {
                json!({ "ok": true, "message": "Clé d'annonce créée",
                        "révéler": {
                            "titre": "Phrase d'annonce : à noter maintenant",
                            "texte": [
                                "Ces 24 mots ne seront plus jamais affichés : le Nœud ne les conserve pas.",
                                "Notez-les sur papier (ne les photographiez pas) et rangez-les à part de la phrase de récupération du Nœud, ailleurs que sur cette machine.",
                                "Ils servent à une seule chose : si ce Nœud est un jour compromis, ils permettent d'envoyer à vos utilisateurs une alerte qu'un attaquant ne peut ni forger ni bloquer (page Messages, « Alerte : ce Nœud est compromis »).",
                                "Les connecteurs de vos utilisateurs retiennent cette clé à leur prochain passage : créez-la tant que le Nœud est sain."
                            ],
                            "24 mots": phrase,
                            "vérifier": true,
                            "fermer": "J'ai noté les 24 mots"
                        },
                    })
            }),
            "send_alert" => (|| {
                let k = crate::channel::announce_from_phrase(field(v, "phrase d'annonce")?)?;
                let successor = match field(v, "nœud de remplacement").map(str::trim) {
                    Ok(x) if !x.is_empty() => Some(unhex32(x)?),
                    _ => None,
                };
                let n = s
                    .channel
                    .post_alert(&node_id, &k, field(v, "message")?, successor, now)?;
                Ok(json!({ "ok": true, "message": format!(
                    "Alerte n° {n} envoyée : les utilisateurs la verront à leur prochain contact, et dans l'annuaire") }))
            })(),
            _ => return None,
        }
    };
    if r.is_ok() {
        if let Err(e) = save(sh) {
            return Some(Err(e.to_string()));
        }
    }
    Some(r)
}

/// Configuration à publier dans l'entrée Node : la dernière, une fois les
/// changements rapprochés regroupés (`crate::config_backup`).
fn config_to_publish(sh: &Shared, now: u64) -> Option<s3m_protocol::node_config::NodeConfig> {
    let attach = sh.service.lock().unwrap().attach_policy;
    let alerts = sh.alert_cfg.lock().unwrap().clone();
    let operator = sh.node2fa.lock().unwrap().clone();
    let current = crate::config_backup::collect(&file_config(sh), &alerts, attach, &operator);
    let last = sh.secrets.lock().unwrap().get().config.clone();
    let next = sh.config_changes.lock().unwrap().next(current, last.as_ref(), now);
    let Some(c) = next else { return last };
    if let Err(e) = sh.secrets.lock().unwrap().update(|s| s.config = Some(c.clone())) {
        note(sh, format!("encrypted secrets not saved: {e}"));
    }
    Some(c)
}

/// Configuration lue dans l'entrée Node pendant une restauration.
fn restore_config(sh: &Shared, env: &[u8]) -> crate::recovery::ConfigOutcome {
    use crate::recovery::ConfigOutcome;
    match s3m_protocol::node_config::open_node_entry_config(&sh.priv_node, env) {
        Ok(Some(c)) => match apply_restored_config(sh, &c) {
            Ok(ignored) => ConfigOutcome::Restored { ignored },
            Err(e) => {
                note(sh, format!("published settings not applied: {e}"));
                ConfigOutcome::Unreadable
            }
        },
        Ok(None) => ConfigOutcome::Absent,
        Err(e) => {
            note(sh, format!("published settings unreadable: {e}"));
            ConfigOutcome::Unreadable
        }
    }
}

/// Applique une configuration publiée ; rend le nombre de réglages ignorés.
pub fn apply_restored_config(sh: &Shared, c: &s3m_protocol::node_config::NodeConfig) -> Result<usize, String> {
    let raw = match sh.config.source.as_deref() {
        Some(p) => serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?,
        None => serde_json::to_value(&sh.config).map_err(|e| e.to_string())?,
    };
    let r = crate::config_backup::merge(raw, &c.settings_json);
    let config: Config = serde_json::from_value(r.file.clone()).map_err(|e| e.to_string())?;
    if let Some(p) = sh.config.source.as_deref() {
        crate::settings::edit_raw(p, |f| *f = r.file)?;
    }
    if let Some(a) = r.alerts {
        set_alerts(sh, a)?;
    }
    if let Some(a) = r.attach {
        sh.service.lock().unwrap().attach_policy = a;
    }
    apply_live(sh, &config);
    restore_operator(sh, c)?;
    sh.secrets.lock().unwrap().update(|s| s.config = Some(c.clone()))?;
    for k in &r.ignored {
        note(sh, format!("published setting ignored (unknown or invalid): {k}"));
    }
    note(sh, "node settings restored from the directory");
    Ok(r.ignored.len())
}

/// Clés de sécurité publiées, actives aussitôt ; TOTP à activer de nouveau.
fn restore_operator(sh: &Shared, c: &s3m_protocol::node_config::NodeConfig) -> Result<(), String> {
    {
        let mut st = sh.node2fa.lock().unwrap();
        for k in &c.security_keys {
            if !st.keys.iter().any(|x| x.credential_id == k.credential_id) {
                st.keys.push(k.clone());
            }
        }
        if c.totp_disabled && !st.totp_on {
            st.remove_totp();
        } else {
            st.totp_lost = !st.totp_on;
        }
    }
    twofa_save(sh)
}

/// Secrets perdus et configuration publiée pas encore relue : publier
/// l'entrée l'écraserait.
fn config_unread(sh: &Shared) -> bool {
    sh.secrets.lock().unwrap().get().recovery.as_ref().is_some_and(|r| !r.config_done)
}

/// MFA des Utilisateurs perdu et pas encore relu : émettre un snapshot
/// l'écraserait.
fn users_mfa_unread(sh: &Shared) -> bool {
    sh.secrets.lock().unwrap().get().recovery.as_ref().is_some_and(|r| !r.users_done)
}

/// Reprise après la perte de `secrets.bin` : configuration relue dans
/// l'annuaire, MFA des Utilisateurs dans le snapshot.
async fn secrets_tick(sh: &Shared, fabric: &NetFabric, now: u64) {
    let Some(mut r) = sh.secrets.lock().unwrap().get().recovery.clone().filter(|r| r.pending()) else {
        return;
    };
    let pub_node = sh.service.lock().unwrap().node_id();
    let joined = fabric.dht.closest_peers(pub_node.to_vec()).await.is_ok_and(|p| !p.is_empty());
    if !joined {
        return;
    }
    let env = fabric.dht.get(pub_node.to_vec()).await.ok().flatten();
    let expired = now >= r.since + crate::recovery::ABSENT_AFTER_S;
    if !r.config_done {
        match env.as_deref().map(|e| s3m_protocol::node_config::open_node_entry_config(&sh.priv_node, e)) {
            Some(Ok(Some(c))) => {
                let alerts = crate::config_backup::merge(json!({}), &c.settings_json).alerts;
                let done = alerts.map_or(Ok(()), |a| set_alerts(sh, a)).and_then(|()| restore_operator(sh, &c));
                if let Err(e) = done {
                    note(sh, format!("encrypted secrets not saved: {e}"));
                    return;
                }
                note(sh, "alert settings and operator security keys read again from the directory");
                r.config_done = true;
            }
            Some(_) => r.config_done = true,
            None => r.config_done = expired,
        }
    }
    if !r.users_done {
        let net = crate::recovery::Net {
            server: &fabric.server,
            dht: &fabric.dht,
            cfg: &sh.config.dispersal,
            addrs: &sh.addrs,
        };
        match crate::recovery::resume_mfa(&sh.service, &net).await {
            Ok(Some(n)) => {
                note(sh, format!("MFA of {n} user(s) read again from the node backup"));
                r.users_done = true;
            }
            Ok(None) => r.users_done = env.is_some() || expired,
            Err(e) => note(sh, format!("node backup unreadable, new try at the next cycle: {e}")),
        }
    }
    let _ = sh.secrets.lock().unwrap().update(|s| s.recovery = Some(r));
    let _ = save(sh);
}

fn restore_path(c: &Config) -> PathBuf {
    c.data_dir.join("restore.json")
}

/// Marqueur posé à côté de la seed quand l'identité vient d'être créée :
/// aucune sauvegarde à chercher au premier démarrage.
pub fn new_identity_marker(seed_file: &Path) -> PathBuf {
    PathBuf::from(format!("{}.nouvelle", seed_file.display()))
}

/// Nœud gelé : sauvegarde pas encore reprise (aucune publication, aucun
/// partenariat, aucune dispersion).
fn frozen(sh: &Shared) -> bool {
    sh.restore
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|r| r.frozen())
}

/// Un tour de restauration automatique (`deploiement.disaster-recovery`
/// § Restauration automatique) : reprises à la reconnexion, Nœuds joints,
/// sauvegarde du Nœud, copie locale de chaque Utilisateur. Enregistré à
/// chaque tour ; reprend après un redémarrage.
/// Reprise de l'état de dispersion depuis les catalogues publiés
/// (`protocols.dispersion-transactionnelle#reprise-catalogue`).
async fn resume_tick(sh: &Shared, fabric: &NetFabric, d: &mut DispersalState, now: u64) -> schedule::Tally {
    use crate::recovery::{resume_snapshot, resume_user, Net, RESUME_TIMEOUT_S};
    let mut tally = schedule::Tally::default();
    let Some(mut r) = d.resume.clone() else { return tally };
    let net = Net {
        server: &fabric.server,
        dht: &fabric.dht,
        cfg: &sh.config.dispersal,
        addrs: &sh.addrs,
    };
    let late = now >= r.started_at + RESUME_TIMEOUT_S;
    if !r.announced {
        r.announced = true;
        note(sh, format!("dispersal state missing: resuming it from the published catalogs of {} user(s)", r.users.len()));
    }
    if !r.snapshot_done {
        match resume_snapshot(&sh.service, d, &net, now).await {
            Ok(found) => {
                tally.ok += 1;
                r.snapshot_done = true;
                if found {
                    note(sh, format!("node backup read again: {} blacklisted node(s) restored", d.upkeep.blacklist.len()));
                }
            }
            Err(e) if late => {
                r.snapshot_done = true;
                note(sh, format!("node backup unreadable ({e}): blacklist not restored"));
                tally.fail(e);
            }
            Err(e) => tally.fail(e),
        }
    }
    for u in r.users.clone() {
        let Some(id) = hex::decode(&u).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
            r.users.retain(|x| *x != u);
            continue;
        };
        let Some(salt) = sh.service.lock().unwrap().users.get(&id).map(|a| a.salt.clone()) else {
            r.users.retain(|x| *x != u);
            sh.service.lock().unwrap().restoring.remove(&id);
            continue;
        };
        let res = resume_user(&sh.service, d, &net, id, &salt, now).await;
        match &res {
            Ok(_) => tally.ok += 1,
            Err(e) => tally.fail(e.clone()),
        }
        let outcome = match res {
            Ok(Some(n)) => {
                r.stripes += n;
                Some(format!("user {}...: {n} stripe(s) resumed from the published catalog", &u[..16]))
            }
            Ok(None) => Some(format!("user {}...: no published catalog, files dispersed again", &u[..16])),
            Err(e) if late => Some(format!("user {}...: catalog not read within 10 min ({e}), files dispersed again", &u[..16])),
            Err(_) => None,
        };
        if let Some(msg) = outcome {
            r.users.retain(|x| *x != u);
            sh.service.lock().unwrap().restoring.remove(&id);
            note(sh, msg);
        }
    }
    if r.users.is_empty() && r.snapshot_done {
        d.resume = None;
        // Première réconciliation, aussitôt (`node.PartnerAccount#reconciliation`).
        d.upkeep.reconciled.clear();
        d.upkeep.first_pass = sh.service.lock().unwrap().partners.keys().map(hex::encode).collect();
        note(sh, format!("dispersal state resumed: {} stripe(s); reconciliation with every partner", r.stripes));
    } else {
        d.resume = Some(r);
    }
    tally
}

async fn restore_tick(sh: &Shared, fabric: &NetFabric, d: &mut DispersalState, now: u64) {
    use crate::recovery::{restore_snapshot, restore_user, was_attached, Net, ABSENT_AFTER_S};
    let net = Net {
        server: &fabric.server,
        dht: &fabric.dht,
        cfg: &sh.config.dispersal,
        addrs: &sh.addrs,
    };
    let before = sh.restore.lock().unwrap().clone();
    let mut r = before.clone();
    // Reprise à la reconnexion : fiche de dispersion retrouvée.
    let cands = std::mem::take(&mut sh.service.lock().unwrap().reclaim);
    for crate::exchange::Reclaim { user: u, salt, .. } in cands {
        let id = hex::encode(u);
        if r.as_ref().is_some_and(|r| r.users.contains_key(&id))
            || d.users
                .get(&id)
                .is_some_and(|x| x.pointer.is_some() || !x.stripes.is_empty())
        {
            continue;
        }
        if !matches!(
            was_attached(&sh.service, &fabric.dht, &u, &salt).await,
            Ok(true)
        ) {
            continue;
        }
        {
            let mut s = sh.service.lock().unwrap();
            let quota = s.attach_policy.quota_bytes;
            s.users.entry(u).or_insert(crate::exchange::UserAccount {
                salt: salt.clone(),
                quota_bytes: quota,
                used_bytes: 0,
                root: [0; 32],
            });
            s.adopt_next_root.insert(u);
            s.restoring.insert(u);
        }
        let st = r.get_or_insert_with(|| RestoreState {
            started_at: now,
            reconnect_only: true,
            ..Default::default()
        });
        st.add_user(&u, &salt, UserOrigin::Reconnect);
        note(
            sh,
            format!(
                "utilisateur {}… repris à sa reconnexion : restauration de ses fichiers",
                &id[..16]
            ),
        );
    }
    let Some(st) = r.as_mut() else { return };
    // Étapes 2 à 5 : Nœuds joints, configuration, sauvegarde du Nœud.
    if st.frozen() {
        let pub_node = sh.service.lock().unwrap().node_id();
        let peers = fabric
            .dht
            .closest_peers(pub_node.to_vec())
            .await
            .map(|p| !p.is_empty())
            .unwrap_or(false);
        if peers && st.peers_at.is_none() {
            st.peers_at = Some(now);
        }
        // Étape 3 : la configuration, dès l'entrée lue, sans les partenaires.
        if st.peers_at.is_some() && st.config.is_none() {
            if let Ok(Some(env)) = fabric.dht.get(pub_node.to_vec()).await {
                st.config = Some(restore_config(sh, &env));
            }
        }
        if st.peers_at.is_some() {
            match restore_snapshot(&sh.service, d, &net, now).await {
                Ok(Some((users, partners))) => {
                    st.snapshot = Some(SnapshotOutcome::Restored {
                        users: users.len(),
                        partners,
                    });
                    st.snapshot_at = Some(now);
                    st.last_error = None;
                    let mut s = sh.service.lock().unwrap();
                    for (u, salt) in &users {
                        st.add_user(u, salt, UserOrigin::Snapshot);
                        s.restoring.insert(*u);
                    }
                    drop(s);
                    note(sh, format!("node backup restored: {} user(s), {partners} partner(s)", users.len()));
                }
                Ok(None) => {
                    let since = *st.absent_since.get_or_insert(now);
                    if now >= since + ABSENT_AFTER_S {
                        st.snapshot = Some(SnapshotOutcome::Absent);
                        st.snapshot_at = Some(now);
                        note(
                            sh,
                            "aucune sauvegarde publiée pour cette seed : démarrage comme Nœud neuf",
                        );
                    }
                }
                Err(e) => st.last_error = Some(e),
            }
        }
    }
    // Étape 6 : copie locale de chaque Utilisateur.
    if !st.frozen() {
        for (u, salt) in st.pending_users() {
            // Premier essai : l'Utilisateur est prévenu (début et fin).
            let first = st.users.get(&hex::encode(u)).is_some_and(|e| e.tries == 0);
            if first {
                let mut s = sh.service.lock().unwrap();
                let pn = s.priv_node();
                let _ = s.channel.post_info_to(&pn, &u, "Restauration : le stockage de votre Nœud a été perdu ; il reconstruit vos fichiers depuis ses partenaires. Ils restent lisibles pendant ce temps (depuis les partenaires) ; vous serez prévenu à la fin.", now);
            }
            let res = restore_user(&sh.service, d, &net, u, &salt, now).await;
            if res.is_ok() {
                let mut s = sh.service.lock().unwrap();
                let pn = s.priv_node();
                let _ = s.channel.post_info_to(&pn, &u, "Restauration terminée : vos fichiers sont de nouveau sur votre Nœud.", now);
                s.rebuild.remove(&u);
            }
            let e = st.users.get_mut(&hex::encode(u)).expect("listé");
            e.tries += 1;
            match res {
                Ok((stripes, blocks)) => {
                    e.done_at = Some(now);
                    e.stripes = stripes;
                    e.blocks = blocks;
                    e.error = None;
                    sh.service.lock().unwrap().restoring.remove(&u);
                }
                Err(err) => e.error = Some(err),
            }
        }
        let was = st.completed_at.is_some();
        st.check_complete(now);
        if !was && st.completed_at.is_some() {
            let (users, stripes, blocks) = st.users.values().fold((0, 0, 0), |(u, s, b), e| (u + 1, s + e.stripes, b + e.blocks));
            note(
                sh,
                format!("restauration complète : stockage vide ou perdu, contenu reconstruit depuis le réseau — {users} utilisateur(s), {blocks} bloc(s), {stripes} stripe(s)"),
            );
        }
    }
    if r != before {
        if let Some(st) = &r {
            if let Ok(b) = serde_json::to_vec_pretty(st) {
                let _ = std::fs::write(restore_path(&sh.config), b);
            }
        }
        *sh.restore.lock().unwrap() = r;
    }
}

/// Étapes de la restauration, faites et restantes.
/// Barre et statistiques d'une reconstruction en cours.
pub fn rebuild_progress(r: &crate::recovery::Rebuild, now: u64) -> Value {
    if r.reading_index {
        return json!({ "_barre": 0, "texte": format!("lecture de l'index de dispersion : {} stripe(s) d'index lus", r.index_read) });
    }
    let pct = if r.total == 0 { 100.0 } else { 100.0 * r.done as f64 / r.total as f64 };
    let elapsed = now.saturating_sub(r.started).max(1);
    let rate = r.bytes as f64 / elapsed as f64;
    let left = if r.done == 0 || r.total <= r.done {
        None
    } else {
        Some((elapsed as f64 * (r.total - r.done) as f64 / r.done as f64) as u64)
    };
    let human = |s: u64| if s >= 3_600 { format!("{} h {:02} min", s / 3_600, (s % 3_600) / 60) } else if s >= 60 { format!("{} min {:02} s", s / 60, s % 60) } else { format!("{s} s") };
    json!({ "_barre": pct, "texte": format!(
        "{}/{} stripes, {} blocs, {:.1} Mio à {:.1} Mio/s, écoulé {}{}",
        r.done, r.total, r.blocks, r.bytes as f64 / 1_048_576.0, rate / 1_048_576.0, human(elapsed),
        left.map(|l| format!(", reste environ {}", human(l))).unwrap_or_default()) })
}

/// `rebuild` : avancement lu sous le verrou du service déjà pris.
fn restore_status(sh: &Shared, rebuild: &HashMap<[u8; 32], crate::recovery::Rebuild>) -> Value {
    let Some(r) = sh.restore.lock().unwrap().clone() else {
        return Value::Null;
    };
    // Restauration ancienne : plus affichée (journal).
    if r.completed_at.is_some_and(|t| t + 7 * 86_400 < system_clock()()) {
        return Value::Null;
    }
    let entry = sh.node_entry.lock().unwrap();
    let step = |n: u32, label: &str, state: &str, detail: Value| json!({ "étape": n, "description": label, "état": state, "détail": detail });
    let mut steps = Vec::new();
    if !r.reconnect_only {
        steps.push(step(
            1,
            "Identité et preuve de travail",
            if entry.proof_ready {
                "fait"
            } else if entry.proof_error.is_some() {
                "erreur"
            } else {
                "en cours"
            },
            json!(entry.proof_error),
        ));
        steps.push(step(
            2,
            "Nœuds du réseau joints",
            if r.peers_at.is_some() {
                "fait"
            } else {
                "en cours"
            },
            json!(r
                .peers_at
                .map(|t| format!("le {t}"))
                .unwrap_or_else(|| "recherche (réseau local, nœuds d'amorçage)…".into())),
        ));
        let (s3, d3) = match (&r.snapshot, r.absent_since) {
            (Some(SnapshotOutcome::Restored { .. }), _) => ("fait", json!("sauvegarde trouvée")),
            (Some(SnapshotOutcome::Absent), _) => ("fait", json!("aucune sauvegarde : Nœud neuf")),
            (None, Some(t)) => (
                "en cours",
                json!(format!(
                    "entrée introuvable depuis le {t} ; Nœud tenu pour neuf après {} min",
                    crate::recovery::ABSENT_AFTER_S / 60
                )),
            ),
            (None, None) if r.peers_at.is_some() => ("en cours", json!(r.last_error)),
            _ => ("à faire", Value::Null),
        };
        steps.push(step(3, "Entrée du Nœud lue dans l'annuaire", s3, d3));
        let (sc, dc) = match &r.config {
            Some(ConfigOutcome::Restored { ignored: 0 }) => ("fait", json!("réglages retrouvés ; 2FA à activer de nouveau (nouveau QR code)")),
            Some(ConfigOutcome::Restored { ignored }) => ("fait", json!(format!("réglages retrouvés, {ignored} ignoré(s) : voir le journal"))),
            Some(ConfigOutcome::Absent) => ("sans objet", json!("aucun réglage publié : vérifiez les alertes et le 2FA")),
            Some(ConfigOutcome::Unreadable) => ("erreur", json!("réglages publiés illisibles : vérifiez les alertes et le 2FA")),
            None if r.snapshot.is_some() => ("sans objet", Value::Null),
            None => ("à faire", Value::Null),
        };
        steps.push(step(3, "Réglages du Nœud appliqués", sc, dc));
        let restored = matches!(r.snapshot, Some(SnapshotOutcome::Restored { .. }));
        let s45 = if r.snapshot.is_some() {
            if restored {
                "fait"
            } else {
                "sans objet"
            }
        } else if r.last_error.is_some() {
            "erreur"
        } else {
            "à faire"
        };
        steps.push(step(
            4,
            "Sauvegarde reconstruite depuis les fragments",
            s45,
            json!(r.last_error),
        ));
        steps.push(step(
            5,
            "Utilisateurs, partenaires et liste noire restaurés",
            s45,
            match &r.snapshot {
                Some(SnapshotOutcome::Restored { users, partners }) => {
                    json!(format!("{users} utilisateur(s), {partners} partenaire(s)"))
                }
                _ => Value::Null,
            },
        ));
    }
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let users: Vec<Value> = r.users.iter().map(|(id, u)| json!({
        "utilisateur": format!("{}…", &id[..16]),
        "progression": match (u.done_at, hex::decode(id).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()).and_then(|k| rebuild.get(&k).cloned())) {
            (Some(_), _) => json!({ "_barre": 100, "texte": "terminé" }),
            (None, Some(p)) => rebuild_progress(&p, wall),
            (None, None) => json!("en attente"),
        },
        "origine": match u.origin { UserOrigin::Snapshot => "sauvegarde", UserOrigin::Reconnect => "reconnexion" },
        "état": if u.done_at.is_some() { "fait" } else if u.error.is_some() { "erreur (nouvel essai à chaque cycle)" } else { "à faire" },
        "stripes reconstruits": u.stripes,
        "blocs reconstruits": u.blocks,
        "essais": u.tries,
        "erreur": u.error,
    })).collect();
    let done = r.users.values().filter(|u| u.done_at.is_some()).count();
    let by = |o: UserOrigin| r.users.values().filter(|u| u.origin == o).count();
    steps.push(step(
        6,
        "Copie locale de chaque utilisateur (sauvegarde)",
        if r.frozen() {
            "à faire"
        } else if r
            .users
            .values()
            .filter(|u| u.origin == UserOrigin::Snapshot)
            .all(|u| u.done_at.is_some())
        {
            "fait"
        } else {
            "en cours"
        },
        json!(format!("{} utilisateur(s)", by(UserOrigin::Snapshot))),
    ));
    steps.push(step(7, "Utilisateurs repris à leur reconnexion",
        "continu", json!(format!("{} repris ; un utilisateur inconnu dont la fiche de dispersion existe pour ce Nœud est repris automatiquement", by(UserOrigin::Reconnect)))));
    steps.push(step(
        8,
        "Restauration complète, publication rétablie",
        if r.completed_at.is_some() {
            "fait"
        } else {
            "à faire"
        },
        json!(r.completed_at.map(|t| format!("le {t}"))),
    ));
    json!({
        "état": if r.completed_at.is_some() { "terminée" } else if r.frozen() { "en cours : Nœud gelé (aucune publication)" } else { "en cours" },
        "utilisateurs restaurés": format!("{done} / {}", r.users.len()),
        "étapes": steps,
        "utilisateurs": users,
        "_formulaires": if r.completed_at.is_none() { json!([json!({ "nom": "send_message", "titre": "Tenir vos utilisateurs au courant", "libellé": "Envoyer à tous",
        "champs": ["message"], "types": { "message": "texte" }, "différer": 5,
        "aide": { "message": "Lu par tous les utilisateurs rattachés à leur prochain contact (Messages de leur S3m), même pendant la reconstruction" } })]) } else { json!([]) },
    })
}

fn state_path(c: &Config) -> PathBuf {
    c.data_dir.join("state.json")
}

/// Sauvegarde l'état courant.
/// Mesures (`protocols.mesures-flux`) : comptes de dispersion recopiés après
/// les contrôles et après chaque cycle de dispersion.
fn usage_counts(sh: &Shared, d: &DispersalState) {
    let counts = crate::usage::DispersalCounts::of(d);
    let book = sh.service.lock().unwrap().usage.clone();
    book.lock().unwrap().counts = counts;
}

/// Mesures : capacités échantillonnées toutes les 30 s, indépendamment du
/// tour de maintenance (qui peut durer plusieurs minutes) ; registre
/// enregistré toutes les 5 minutes.
fn usage_tick(sh: &Shared, now: u64, save: bool) {
    let (book, view) = {
        let s = sh.service.lock().unwrap();
        (s.usage.clone(), crate::usage::ServiceView::of(&s))
    };
    let mut b = book.lock().unwrap();
    b.sample(now, &view);
    if save {
        if let Err(e) = b.save(&sh.config.data_dir) {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("enregistrement des mesures d'usage : {e}")));
        }
    }
}

pub fn save(sh: &Shared) -> Result<(), DaemonError> {
    // Capture et mise de côté du journal des validations sous le même
    // verrou : rien n'est validé entre les deux.
    let (mut st, unknown, log) = {
        let s = sh.service.lock().unwrap();
        let st = SavedState::capture(&s, &sh.addrs.lock().unwrap());
        if let Some(l) = &s.root_log {
            l.seal()?;
        }
        (st, s.twofa_unknown.iter().map(|u| hx(u)).collect(), s.root_log.clone())
    };
    // MFA des Utilisateurs : dans les secrets chiffrés, écrits d'abord.
    let users = st.users.iter_mut().filter_map(|u| Some((u.user_id.clone(), u.twofa.take()?))).collect();
    sh.secrets
        .lock()
        .unwrap()
        .update(|s| {
            s.users = users;
            s.unknown_users = unknown;
        })
        .map_err(DaemonError::Config)?;
    st.mfa_in_secrets = true;
    save_state(&state_path(&sh.config), &st)?;
    if let Some(l) = log {
        l.forget_sealed();
    }
    Ok(())
}

/// Démarre le Nœud ; rend le contexte et l'URL du dashboard.
pub async fn start(config: Config) -> Result<(Arc<Shared>, String), DaemonError> {
    let switch = crate::local_http::Switch::new();
    s3m_protocol::vault::private_dir(&config.data_dir)?;
    let url = switch
        .serve(config.api_port, ASSETS, Some(&config.data_dir))
        .await?;
    let sh = start_with(config, &switch).await?;
    Ok((sh, url))
}

/// Clés de sécurité de l'opérateur, pour le canal d'administration.
struct RemoteOperator(Arc<Shared>);

impl crate::admin::OperatorKeys for RemoteOperator {
    fn credentials(&self) -> Vec<Vec<u8>> {
        self.0.node2fa.lock().unwrap().keys.iter().map(|k| k.credential_id.clone()).collect()
    }

    fn challenge(&self, peer: &[u8], op: &str, binding: [u8; 32], now: u64) -> Result<([u8; 32], u64), String> {
        operator_challenge(&self.0, Caller::Remote(peer), op, binding, now)
    }

    fn verify(&self, peer: &[u8], op: &str, binding: [u8; 32], a: &mfa::Assertion, now: u64) -> Result<(), String> {
        check_operator_key(&self.0, Caller::Remote(peer), op, binding, a, now)
    }

    fn act(&self, peer: &[u8], name: &str, body: Value) -> Result<Value, String> {
        act_from(&self.0, Caller::Remote(peer), name, body)
    }
}

/// Clés de l'opérateur, telles que le canal d'administration les consulte.
pub fn remote_operator(sh: &Arc<Shared>) -> Arc<dyn crate::admin::OperatorKeys> {
    Arc::new(RemoteOperator(sh.clone()))
}

/// Secret TOTP courant du Nœud ; `None` : pas de TOTP.
pub fn admin_secret(sh: &Shared) -> Option<[u8; 20]> {
    sh.node2fa.lock().unwrap().secret()
}

/// Démarre le Nœud derrière le dashboard `switch` (déjà servi).
pub async fn start_with(
    mut config: Config,
    switch: &Arc<crate::local_http::Switch>,
) -> Result<Arc<Shared>, DaemonError> {
    let start = |e: &dyn std::fmt::Display| DaemonError::Start(e.to_string());
    let mnemonic = s3m_protocol::vault::read(&config.seed_file).map_err(|e| start(&e))?;
    let seed = node_seed_from_mnemonic(&mnemonic, config.identity_index)?;
    let recovery_pub = node_recovery_pub(&mnemonic, config.identity_index)?;
    std::fs::create_dir_all(&config.data_dir)?;
    check_network(&config.data_dir, s3m_protocol::network::current())?;
    let volumes = config
        .volumes
        .iter()
        .map(|v| VolumeConfig {
            volume_id: v.volume_id,
            mount_path: v.mount_path.clone(),
            max_capacity_bytes: v.max_capacity_bytes,
        })
        .collect();
    let (mut store, store_note) = crate::volumes::open_or_rebuild(
        &config.data_dir.join("store.sqlite"),
        volumes,
        system_clock()(),
    )
    .map_err(|e| start(&e))?;
    for v in &config.volumes {
        if v.draining {
            let _ = store.set_draining(v.volume_id, true);
        }
        // Marqueur signé (`protocols.gestion-volumes` § Marqueur) : posé s'il manque.
        if crate::volumes::read_marker(&v.mount_path).is_none() {
            let _ = crate::volumes::write_marker(&v.mount_path, &seed, v.volume_id);
        }
    }
    let mut service = NodeService::with_store(seed, Box::new(store));
    // Mesures de flux et d'espace des 24 dernières heures (`protocols.mesures-flux#historique`).
    *service.usage.lock().unwrap() = crate::usage::UsageBook::load(&config.data_dir);
    service.attach_policy = config.attach;
    service.partner_policy = config.partner_policy;
    service.record_user_ips = config.record_user_ips;
    service.history_retention_s = config.history_days * 86_400;
    let vdf = chiavdf_verifier();
    let shared_vdf = vdf.clone();
    let check: VdfCheck = Arc::new(move |id, proof| vdf(id, proof).unwrap_or(false));
    service.vdf = Some(check);
    let had_state = state_path(&config).exists();
    let mut saved = load_state(&state_path(&config))?;
    // Secrets chiffrés ; ceux d'une version antérieure sont convertis.
    let (secrets, opened) = crate::secrets::open(
        &config.data_dir,
        &seed,
        crate::secrets::Legacy {
            config_file: config.source.as_deref(),
            alerts: &config.alerts,
            totp_serial: config.admin_totp_serial,
            state: had_state.then_some(&mut saved),
        },
        system_clock()(),
    )
    .map_err(DaemonError::Start)?;
    config.alerts = secrets.get().alerts.clone();
    service.twofa_unknown =
        secrets.get().unknown_users.iter().filter_map(|u| hex::decode(u).ok()?.try_into().ok()).collect();
    let addrs = saved.restore(&mut service).map_err(DaemonError::Config)?;
    // Validations confirmées depuis la dernière sauvegarde (arrêt brutal).
    service.root_log = Some(crate::root_log::RootLog::new(&config.data_dir));
    // Blocages après une modification massive : écrits avant chaque réponse.
    service.space_guards = crate::space_guard::load(&config.data_dir);
    let replayed = service.replay_root_log();
    if replayed > 0 {
        eprintln!("{}", s3m_protocol::i18n::tr(&format!("{replayed} version(s) de fichier récupérée(s) depuis le journal des validations")));
    }
    crate::inactivity::credit_downtime(&mut service, saved.saved_at, system_clock()());
    // Long arrêt (ou heure reculée) : à confirmer avant toute suppression.
    {
        let now = system_clock()();
        if saved.saved_at > 0 && service.clock_freeze.is_none() {
            let gap = now as i64 - saved.saved_at as i64;
            if gap < -crate::clock_guard::MAX_JUMP_S || gap as u64 > crate::clock_guard::LONG_STOP_S && gap > 0 {
                service.clock_freeze = Some(crate::clock_guard::Freeze {
                    at: now,
                    jump_s: gap,
                    reason: if gap < 0 { "heure antérieure au dernier arrêt".into() } else { "Nœud arrêté longtemps".into() },
                });
            }
        }
    }
    service.rebuild_emergency(system_clock()());
    let service = Arc::new(crate::service_lock::ServiceLock::new(service));
    let had_dispersal = crate::dispersal_db::exists(&config.data_dir);
    let fresh = !state_path(&config).exists() && !had_dispersal;
    let mut dispersal = load_dispersal(&config)?;
    // État de dispersion perdu, Nœud intact : reprise depuis les catalogues
    // publiés (`protocols.dispersion-transactionnelle#reprise-catalogue`).
    if state_path(&config).exists() && !had_dispersal && dispersal.resume.is_none() {
        let users: Vec<String> = service.lock().unwrap().users.keys().map(hex::encode).collect();
        if !users.is_empty() {
            dispersal.resume = Some(crate::recovery::ResumeState {
                started_at: system_clock()(),
                users,
                ..Default::default()
            });
        }
    }
    if let Some(r) = &dispersal.resume {
        let mut s = service.lock().unwrap();
        for u in r.users.iter().filter_map(|u| hex::decode(u).ok()?.try_into().ok()) {
            s.restoring.insert(u);
        }
    }
    reconcile(&service, &mut dispersal, system_clock()());

    let parse = |s: &str| {
        s.parse::<Multiaddr>()
            .map_err(|e| DaemonError::Config(format!("{s} : {e}")))
    };
    // Pile réseau unique (DHT, échange de blocs, traversée de NAT).
    let listen = s3m_protocol::network::dual_listen(&config.listen_addrs(), config.ipv6)
        .iter()
        .map(|s| parse(s))
        .collect::<Result<Vec<_>, _>>()?;
    // Identité déjà annoncée sur le réseau local par un autre Nœud :
    // pas de pile réseau (`securite.incidents-compromissions#identite-dupliquee`).
    if config.mdns {
        let me = crate::twin::peer_id_of(seed).map_err(|e| start(&e))?;
        if let Ok(twins) = crate::twin::scan(me, crate::twin::SCAN).await {
            if !twins.is_empty() {
                let msg = crate::twin::message(&twins);
                let page = json!({
                    "titre": "Nœud S3m — identité déjà utilisée",
                    "alerte": { "problème": msg.clone(), "identifiant réseau": me.to_string() },
                    "actions": [],
                });
                let st_fn: crate::local_http::StatusFn = Arc::new(move || page.clone());
                let act_fn: crate::local_http::ActionFn =
                    Arc::new(|_, _| Err("Nœud arrêté : identité déjà utilisée".to_string()));
                switch.set(st_fn, act_fn, None);
                return Err(DaemonError::Start(msg));
            }
        }
    }
    // Réseau courant (`network.reseaux`) : liste d'amorçage de confiance
    // inscrite dans le code, puis adresses de la configuration.
    // Les noms (`network.bootstrap#noms`) sont résolus une fois le Nœud
    // lancé, sans retarder les adresses IP.
    let network = s3m_protocol::network::current();
    let boot = s3m_protocol::boot_names::split(&if config.trusted_bootstrap {
        s3m_protocol::network::bootstrap_with(network, &config.bootstrap)
    } else {
        config.bootstrap.clone()
    });
    let node_net = crate::net::start(NetConfig {
        network,
        node_seed: seed,
        listen,
        bootstrap: boot
            .direct
            .iter()
            .map(|b| parse(b))
            .collect::<Result<_, _>>()?,
        vdf: shared_vdf,
        clock: system_clock(),
        service: service.clone(),
        upnp: config.upnp,
        relay_server: config.relay_server,
        relay_limits: config.relay_limits,
        relays: config
            .relays
            .iter()
            .map(|r| parse(r))
            .collect::<Result<_, _>>()?,
        force_relay: config.force_relay,
        external: declared_external(&config),
        assume_listen_public: false,
        mdns: config.mdns,
        records_file: Some(config.data_dir.join("dht_records.json")),
    })
    .await
    .map_err(|e| start(&e))?;
    let (dht, blocks, nat) = (node_net.dht, node_net.blocks, node_net.nat);

    // Installation vide : restauration automatique depuis le réseau (seed
    // seule), sauf identité tout juste créée.
    let mut restore: Option<RestoreState> = std::fs::read(restore_path(&config))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    if fresh {
        let marker = new_identity_marker(&config.seed_file);
        if marker.exists() {
            let _ = std::fs::remove_file(&marker);
        } else {
            restore = Some(RestoreState {
                started_at: system_clock()(),
                ..Default::default()
            });
        }
    }
    if let Some(r) = &restore {
        let mut s = service.lock().unwrap();
        for (u, _) in r.pending_users() {
            s.restoring.insert(u);
        }
    }
    let initial_pointer = dispersal
        .snapshot
        .pointer
        .as_deref()
        .and_then(|p| hex::decode(p).ok());
    // Comptes de dispersion des mesures dès le démarrage, sans attendre la
    // fin du premier tour de maintenance (`protocols.mesures-flux#noeud`).
    {
        let counts = crate::usage::DispersalCounts::of(&dispersal);
        let book = service.lock().unwrap().usage.clone();
        book.lock().unwrap().counts = counts;
    }
    let schedule_history = {
        let clock_ok = service.lock().unwrap().clock_freeze.is_none();
        History::open(&config.data_dir.join(crate::schedule::FILE), system_clock()(), clock_ok)
    };
    let shared = Arc::new(Shared {
        started_at: system_clock()(),
        service,
        addrs: Arc::new(Mutex::new(addrs)),
        excluded: Arc::new(Mutex::new(Default::default())),
        nat: nat.clone(),
        geo: std::sync::RwLock::new(Geo::open_dir(&config.data_dir)),
        geoip: Mutex::new(GeoipState::default()),
        last_partnering: Mutex::new(None),
        dispersal: tokio::sync::Mutex::new(dispersal),
        last_cycle: Mutex::new(None),
        dispersal_view: Default::default(),
        users_dispersal_view: Default::default(),
        users_republish_view: Default::default(),
        cycle_since: Default::default(),
        last_redundancy: Mutex::new(None),
        last_upkeep: Mutex::new(None),
        alert_cfg: Mutex::new(config.alerts.clone()),
        save_health: Mutex::new(Default::default()),
        store_auto_restart: std::sync::atomic::AtomicBool::new(config.store_check.auto_restart),
        alerts_sent: Mutex::new(Default::default()),
        monitor: Arc::new(Mutex::new(crate::monitoring::Monitor::open(&config.data_dir, system_clock()()))),
        node_entry: Arc::new(Mutex::new(NodeEntryState::default())),
        snapshot_pointer: Mutex::new(initial_pointer),
        restore: Mutex::new(restore),
        peer_id: blocks.peer_id().to_string(),
        blocks_addr: blocks.listen_addr().await.map(|a| a.to_string()),
        dht_addr: dht.listen_addr().await.map(|a| a.to_string()),
        config: config.clone(),
        priv_node: seed,
        admin_reveal_until: Mutex::new(None),
        node2fa: Mutex::new(secrets.get().operator.clone()),
        operator_challenges: Default::default(),
        dashboard_port: switch.port(),
        secrets: Mutex::new(secrets),
        config_changes: Default::default(),
        phrase: mnemonic.clone(),
        phrase_proof: Mutex::new(crate::node2fa::load_proof(&config.data_dir)),
        phrase_history: Mutex::new(PhraseHistory::open(&path_of(&config.seed_file), &seed, NO_DEVICE, unix_now())),
        admin: Mutex::new(None),
        volumes_ui: Mutex::new(VolumesUi::default()),
        unblacklist: Mutex::new(Vec::new()),
        rehabilitate: Default::default(),
        restart: tokio::sync::Notify::new(),
        journal: Mutex::new(Vec::new()),
        schedule: Recorder::new(),
        schedule_history: Mutex::new(schedule_history),
        emergency_ui: Mutex::new(EmergencyUi::default()),
    });
    for n in opened.notes {
        note(&shared, n);
    }
    // Verrou gardé longtemps, requêtes lentes : au journal du Nœud.
    {
        let weak = Arc::downgrade(&shared);
        crate::service_lock::set_report(move |m| match weak.upgrade() {
            Some(sh) => note(&sh, m),
            None => eprintln!("{}", s3m_protocol::i18n::tr(&m)),
        });
    }
    {
        let weak = Arc::downgrade(&shared);
        shared.service.lock().unwrap().locate = Some(Arc::new(move |ip: &str| {
            weak.upgrade()
                .and_then(|sh| sh.geo.read().unwrap().locate(ip))
                .map(|p| p.country)
        }));
    }
    refresh_capacity(&shared);
    {
        // Réponses aux OwnershipQuery des partenaires (import d'un volume).
        let weak = Arc::downgrade(&shared);
        let check: crate::exchange::PlacementCheck = Arc::new(move |p, hashes| {
            let sh = weak.upgrade()?;
            let d = sh.dispersal.try_lock().ok()?;
            Some(crate::volumes::placed_with(&d, p, hashes))
        });
        shared.service.lock().unwrap().placements = Some(check);
    }

    let clock = system_clock();
    let st_fn: StatusFn = {
        let (sh, clock) = (shared.clone(), clock.clone());
        Arc::new(move || status(&sh, clock()))
    };
    let act_fn: ActionFn = {
        let sh = shared.clone();
        Arc::new(move |n, v| {
            if n == "geoip_update" {
                return geoip_update(sh.clone());
            }
            act(&sh, n, v)
        })
    };
    let map_fn: StatusFn = {
        let sh = shared.clone();
        Arc::new(move || map_points(&sh))
    };
    switch.set(st_fn, act_fn, Some(map_fn));
    if config.remote_admin {
        let sh = shared.clone();
        let keys = remote_operator(&shared);
        let secret: crate::admin::SecretFn = Arc::new(move || sh.node2fa.lock().unwrap().login_secret());
        let key = libp2p::identity::Keypair::ed25519_from_bytes(seed).map_err(|e| start(&e))?;
        match crate::admin::serve(
            key,
            &config.admin_listen,
            config.ipv6,
            false,
            crate::admin::Mode::Node {
                secret,
                keys: Some(keys),
                unlock: crate::unlock::unlock_peer(&config.seed_file).map(|p| p.to_string()),
            },
            switch.status_fn(),
            switch.action_fn(),
            Some(switch.map_fn()),
        )
        .await
        {
            Ok(s) => *shared.admin.lock().unwrap() = Some(s),
            Err(e) => eprintln!("{}", s3m_protocol::i18n::tr(&format!("administration à distance indisponible : {e}"))),
        }
    }

    // Tâches périodiques : dispersion et sauvegarde (30 s), pointeurs de
    // migration (1 h), purge des Nœuds silencieux (1 j).
    let fabric = NetFabric {
        server: Arc::new(blocks),
        dht: Arc::new(dht),
        service: shared.service.clone(),
        addrs: shared.addrs.clone(),
        excluded: shared.excluded.clone(),
    };
    // Nœuds d'amorçage désignés par un nom (`network.bootstrap#noms`).
    for r in boot.refused {
        note(&shared, r);
    }
    if !boot.names.is_empty() {
        let (sh, dht) = (shared.clone(), fabric.dht.as_ref().clone());
        tokio::spawn(crate::boot_names::run(
            dht,
            boot.names,
            crate::boot_names::system_resolver(),
            crate::boot_names::RETRY,
            false,
            move |m| note(&sh, m),
        ));
    }
    // Entrée DHT Node : preuve VDF (une fois), publication, republication.
    {
        let (sh, dht, clock) = (shared.clone(), fabric.dht.clone(), clock.clone());
        let pub_node = sh.service.lock().unwrap().node_id();
        tokio::spawn(schedule::scope(shared.schedule.clone(), async move {
            let cache = sh.config.data_dir.join("vdf_proof.bin");
            let proof = match ensure_node_proof(&cache, &sh.priv_node).await {
                Ok(p) => p,
                Err(e) => {
                    sh.node_entry.lock().unwrap().proof_error = Some(e);
                    return;
                }
            };
            sh.node_entry.lock().unwrap().proof_ready = true;
            let mut provided: std::collections::BTreeSet<String> = Default::default();
            loop {
                // Sauvegarde pas encore reprise : rien n'est publié (elle
                // serait écrasée).
                if frozen(&sh) || config_unread(&sh) {
                    schedule::wait(Job::NodeEntry, Wait::Restoring);
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    continue;
                }
                let (direct, addrs) = {
                    let n = sh.nat.lock().unwrap();
                    (announced_direct(&sh.config, &n), n.announced())
                };
                // Index par adresse IP publique : déclaration de fournisseur
                // pour chaque adresse directe publiée, IPv4 ou réseau IPv6
                // (`network.decouverte-noeuds`).
                {
                    let n = s3m_protocol::network::current();
                    let keys: std::collections::BTreeSet<String> = published_ips(direct.as_ref(), &addrs)
                        .iter()
                        .map(|ip| hex::encode(s3m_protocol::network::ip_key(n, ip)))
                        .collect();
                    for old in provided.difference(&keys) {
                        let _ = dht.unprovide(hex::decode(old).unwrap_or_default()).await;
                    }
                    for new in keys.difference(&provided) {
                        let _ = dht.provide(hex::decode(new).unwrap_or_default()).await;
                    }
                    provided = keys;
                }
                // Sans adresse publiable, l'entrée est publiée quand même
                // (pointeur de snapshot, clé d'annonce), sans adresse
                // (`network.traversee-nat#annonce`).
                {
                    let snapshot = sh.snapshot_pointer.lock().unwrap().clone();
                    let (announce, name) = {
                        let s = sh.service.lock().unwrap();
                        (s.channel.announce, s.name.clone())
                    };
                    let config = config_to_publish(&sh, clock());
                    {
                        let mut e = sh.node_entry.lock().unwrap();
                        e.announce = announce;
                        e.name = name;
                        e.config = config;
                        e.replacement = crate::incidents::Replacement::load(&sh.config.data_dir).bytes();
                    }
                    publish_entry(
                        &dht,
                        &seed,
                        &pub_node,
                        &recovery_pub,
                        direct,
                        addrs,
                        &proof,
                        snapshot,
                        &sh.node_entry,
                        clock(),
                    )
                    .await;
                    // Relecture : entrée étrangère sous notre clé ?
                    if sh.node_entry.lock().unwrap().published_at.is_some() {
                        if let Ok(Some(env)) = dht.get(pub_node.to_vec()).await {
                            sh.node_entry.lock().unwrap().check_readback(&env);
                        }
                    }
                }
                {
                    // Erreur : nouvel essai à la minute suivante.
                    let e = sh.node_entry.lock().unwrap();
                    let next = if e.last_error.is_some() { clock() + 60 } else { e.next_republish };
                    sh.schedule.set_due(Job::NodeEntry, Some(next));
                }
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        }));
    }
    {
        let worker = NetFabric {
            server: fabric.server.clone(),
            dht: fabric.dht.clone(),
            service: shared.service.clone(),
            addrs: shared.addrs.clone(),
            excluded: shared.excluded.clone(),
        };
        let sh = shared.clone();
        tokio::spawn(schedule::scope(shared.schedule.clone(), async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                volumes_tick(&sh, &worker).await;
            }
        }));
    }
    // Migrations entrantes : une passe toutes les 30 s
    // (`protocols.migration-noeud#transfert-direct`).
    {
        let (sh, server, dht, clock) = (shared.clone(), fabric.server.clone(), fabric.dht.clone(), clock.clone());
        tokio::spawn(schedule::scope(shared.schedule.clone(), async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if sh.service.lock().unwrap().migrations.incoming.is_empty() {
                    schedule::wait(Job::Migrations, Wait::Nothing);
                    sh.schedule.set_due(Job::Migrations, None);
                    continue;
                }
                let span = schedule::enter(Job::Migrations, clock(), Why::Work);
                let net = crate::recovery::Net {
                    server: &server,
                    dht: &dht,
                    cfg: &sh.config.dispersal,
                    addrs: &sh.addrs,
                };
                let (lines, tally) = crate::migration::tick(&sh.service, &net, clock()).await;
                span.tally(&tally);
                for line in lines {
                    note(&sh, line);
                }
                sh.schedule.set_due(Job::Migrations, Some(clock() + schedule::TURN_PAUSE_S));
            }
        }));
    }
    let sh = shared.clone();
    let usage_clock = clock.clone();
    tokio::spawn(schedule::scope(shared.schedule.clone(), async move {
        let mut n: u64 = 0;
        loop {
            sh.schedule.set_due(Job::Usage, Some(usage_clock() + schedule::TURN_PAUSE_S));
            tokio::time::sleep(Duration::from_secs(30)).await;
            n += 1;
            let span = schedule::enter(Job::Usage, usage_clock(), Why::Due);
            usage_tick(&sh, usage_clock(), n.is_multiple_of(10));
            span.ok(1);
        }
    }));
    {
        let d = shared.dispersal.lock().await;
        schedule_due(&shared, &d, 0, clock());
    }
    shared.schedule.set_next(clock() + schedule::TURN_PAUSE_S);
    let sh = shared.clone();
    tokio::spawn(schedule::scope(shared.schedule.clone(), async move {
        let mut tick: u64 = 0;
        let mut last = (clock(), std::time::Instant::now());
        loop {
            tokio::time::sleep(Duration::from_secs(schedule::TURN_PAUSE_S)).await;
            tick += 1;
            sh.schedule.begin_turn(clock());
            {
                let now = clock();
                // Garde-fou d'horloge (`deploiement.packaging#horloge`).
                if let Some(j) = crate::clock_guard::jump(last.0, last.1.elapsed().as_secs(), now) {
                    let f = crate::clock_guard::Freeze {
                        at: now,
                        jump_s: j,
                        reason: if j > 0 { "heure avancée brusquement".into() } else { "heure reculée brusquement".into() },
                    };
                    note(&sh, crate::clock_guard::describe(&f));
                    sh.service.lock().unwrap().clock_freeze = Some(f);
                }
                last = (now, std::time::Instant::now());
                // Journal : purge quotidienne.
                if tick.is_multiple_of(2_880) {
                    load_journal(&sh, now);
                }
                alert_tick(&sh, now).await;
                let mut d = sh.dispersal.lock().await;
                store_check_tick(&sh, &mut d, now).await;
                let _cycle = CycleMark::start(&sh, now);
                {
                    let left = restore_left(&sh);
                    let span = (left > 0).then(|| schedule::enter(Job::RestoreNode, now, Why::Work));
                    restore_tick(&sh, &fabric, &mut d, now).await;
                    match span {
                        // Une restauration en cours est un passage, même sans
                        // utilisateur terminé à ce tour ; en erreur, un échec.
                        Some(s) => {
                            let done = left.saturating_sub(restore_left(&sh)) as u32;
                            let error = sh.restore.lock().unwrap().as_ref().and_then(|r| r.error().map(String::from));
                            let failed = u32::from(error.is_some());
                            s.tally(&schedule::Tally { ok: done.max(1 - failed), failed, error });
                        }
                        None => schedule::wait(Job::RestoreNode, Wait::Nothing),
                    }
                }
                {
                    let span = d.resume.is_some().then(|| schedule::enter(Job::ResumeCatalog, now, Why::Work));
                    let tally = resume_tick(&sh, &fabric, &mut d, now).await;
                    match span {
                        Some(s) => s.tally(&tally),
                        None => schedule::wait(Job::ResumeCatalog, Wait::Nothing),
                    }
                }
                secrets_tick(&sh, &fabric, now).await;
                if frozen(&sh) {
                    for j in Job::ALL {
                        if (Step::Partners..=Step::Snapshot).contains(&j.step()) {
                            schedule::wait(j, Wait::Restoring);
                        }
                    }
                    persist_dispersal(&sh, &mut d, now, false);
                } else {
                    // Retraits de liste noire demandés pendant un cycle.
                    let pending = std::mem::take(&mut *sh.unblacklist.lock().unwrap());
                    for n in &pending {
                        d.unblacklist(n);
                    }
                    if sh.rehabilitate.swap(false, std::sync::atomic::Ordering::SeqCst) {
                        let n = crate::partnering::rehabilitate(&mut d, &sh.service);
                        note(&sh, format!("{n} withdrawn partner(s) rehabilitated"));
                    }
                    // Partenariats automatiques, puis exclusions de placement.
                    sh.service.lock().unwrap().blacklisted = d
                        .upkeep
                        .blacklist
                        .keys()
                        .filter_map(|n| hex::decode(n).ok()?.try_into().ok())
                        .collect();
                    let own_entry = sh.node_entry.lock().unwrap().last_envelope.clone();
                    let target = sh.config.dispersal.k * sh.config.dispersal.coef + 4;
                    let net = Net {
                        server: &fabric.server,
                        dht: &fabric.dht,
                        addrs: &sh.addrs,
                        own_entry,
                    };
                    let pr = run_partnering(
                        &sh.service,
                        &mut d,
                        &net,
                        &sh.config.partnering,
                        target,
                        now,
                    )
                    .await;
                    *sh.last_partnering.lock().unwrap() = Some((now, pr));
                    let mut ex = excluded(&sh.config.partnering, &d);
                    ex.extend(sh.service.lock().unwrap().suspended(now));
                    *sh.excluded.lock().unwrap() = ex;
                    let up = run_upkeep(
                        &sh.service,
                        &mut d,
                        &fabric,
                        &sh.config.dispersal,
                        &sh.config.upkeep,
                        now,
                    )
                    .await;
                    *sh.last_upkeep.lock().unwrap() = Some((now, up));
                    usage_counts(&sh, &d);
                    // Opérations différées arrivées à échéance (rotation, purge, retrait du 2FA).
                    let span = schedule::enter(Job::DelayedOps, now, Why::Due);
                    span.tally(&run_due_node_ops(&sh, crate::daemon::unix_now()));
                    refresh_capacity(&sh);
                    let n = sh.service.lock().unwrap().run_due_ops(now);
                    span.ok(n as u32);
                    drop(span);
                    if n > 0 {
                        crate::daemon::note(&sh, format!("{n} delayed operation(s) executed"));
                    }
                    let span = schedule::enter(Job::Expiry, now, Why::Due);
                    // Migration conclue (ancien Nœud) ou annulée (nouveau) :
                    // compte et blocs effacés, fragments libérés.
                    let forget = {
                        let mut s = sh.service.lock().unwrap();
                        s.migrations.prune(now);
                        s.salts.prune(now);
                        std::mem::take(&mut s.migrations.forget)
                    };
                    for u in forget.iter().filter_map(|u| <[u8; 32]>::try_from(hex::decode(u).ok()?).ok()) {
                        crate::inactivity::forget_user(&sh.service, &mut d, &u, now);
                        span.ok(1);
                        crate::daemon::note(&sh, format!("user {}... moved to another node: account and blocks released", &hx(&u)[..16]));
                    }
                    for u in crate::inactivity::purge_expired(&sh.service, &mut d, now) {
                        span.ok(1);
                        crate::daemon::note(
                            &sh,
                            format!("user {}... permanently deleted (inactivity period elapsed)", &hx(&u)[..16]),
                        );
                    }
                    drop(span);
                    let report =
                        run_cycle(&sh.service, &mut d, &fabric, &sh.config.dispersal, now).await;
                    usage_counts(&sh, &d);
                    let span = schedule::enter(Job::Expiry, now, Why::Due);
                    let erased = crate::dispersal_engine::purge_released(&sh.service, &mut d, now);
                    span.ok(erased as u32);
                    drop(span);
                    if erased > 0 {
                        crate::daemon::note(
                            &sh,
                            format!("{erased} block(s) released by their users erased"),
                        );
                    }
                    if !users_mfa_unread(&sh) && run_snapshot(&sh.service, &mut d, &fabric, &sh.config.dispersal, now).await {
                        *sh.snapshot_pointer.lock().unwrap() = d
                            .snapshot
                            .pointer
                            .as_deref()
                            .and_then(|p| hex::decode(p).ok());
                    }
                    persist_dispersal(&sh, &mut d, now, false);
                    *sh.last_cycle.lock().unwrap() = Some((now, report));
                }
            }
            if tick.is_multiple_of(120) {
                let span = schedule::enter(Job::Successors, clock(), Why::Due);
                let hosted = sh.service.lock().unwrap().store.owners(crate::chunk_store::Space::Fragment).len();
                let r = refresh_successors(&sh.service, &fabric.dht).await.map_err(|e| e.to_string());
                span.result(hosted as u32, &r);
            }
            let purged = sh.service.lock().unwrap().purge_silent_if_due(clock());
            match purged {
                Some(n) => schedule::enter(Job::SilentPartners, clock(), Why::Due).ok(n as u32),
                None if clock_ok(&sh) => schedule::wait(Job::SilentPartners, Wait::NotDue),
                None => schedule::wait(Job::SilentPartners, Wait::Clock),
            }
            // Espace de secours, au premier tour (sauf restauration à faire)
            // puis toutes les 5 minutes : purge des dépôts oubliés,
            // intégration des blocs déposés pendant une absence
            // (`protocols.espace-secours#integration-physique-au-retour-du-noeud`).
            if crate::emergency::return_due(tick, restore_pending(&sh)) {
                let now = clock();
                let span = schedule::enter(Job::EmergencyReturn, now, Why::Due);
                let purged = sh.service.lock().unwrap().purge_emergency(now);
                let mut seen = std::mem::take(&mut sh.emergency_ui.lock().unwrap().seen);
                let report = crate::emergency::integrate_returns(&fabric, &mut seen).await;
                span.ok(purged as u32 + report.integrated as u32);
                span.failed(report.missing as u32);
                {
                    let mut ui = sh.emergency_ui.lock().unwrap();
                    ui.seen = seen;
                    ui.purged += purged;
                    ui.last = Some((now, report));
                }
                // Canal : conservation des messages, copie de l'alerte dans l'annuaire.
                let due = {
                    let mut s = sh.service.lock().unwrap();
                    s.prune_channel(now);
                    s.channel.alert_due(now)
                };
                if let Some((key, env)) = due {
                    if fabric.dht.put(key.to_vec(), env).await.is_ok() {
                        sh.service.lock().unwrap().channel.alert_published_at = now;
                    }
                }
            }
            // Relevé du tour, écrit en une fois.
            {
                let d = sh.dispersal.lock().await;
                schedule_due(&sh, &d, tick, clock());
            }
            let turn = sh.schedule.end_turn(clock() + schedule::TURN_PAUSE_S);
            {
                let ok = clock_ok(&sh);
                let mut h = sh.schedule_history.lock().unwrap();
                h.append(turn);
                h.compact_if_due(clock(), ok);
            }
            if let Err(e) = save(&sh) {
                eprintln!("{}", s3m_protocol::i18n::tr(&format!("enregistrement de l'état : {e}")));
            }
        }
    }));
    load_journal(&shared, system_clock()());
    set_thresholds(&shared, &shared.config);
    start_monitoring(&shared);
    note(&shared, format!("node started, version {}", crate::BUILD));
    if let Some(m) = store_note {
        note(&shared, m);
    }
    Ok(shared)
}

/// Disques suivis : ceux du répertoire de données et des volumes en cours.
fn start_monitoring(sh: &Arc<Shared>) {
    let weak = Arc::downgrade(sh);
    let data = sh.config.data_dir.clone();
    crate::monitoring::start(
        &sh.monitor,
        Arc::new(move || {
            let mut v = vec![(data.clone(), None)];
            if let Some(sh) = weak.upgrade() {
                let mut s = sh.service.lock().unwrap();
                v.extend(s.store.physical().map(|p| p.mounts()).unwrap_or_default().into_iter().map(|(id, p)| (p, Some(id))));
            }
            v
        }),
    );
}

fn clock_ok(sh: &Shared) -> bool {
    sh.service.lock().unwrap().clock_freeze.is_none()
}

/// Restaurations qui restent à faire : sauvegarde du Nœud, utilisateurs.
fn restore_left(sh: &Shared) -> usize {
    let r = sh.restore.lock().unwrap().as_ref().map_or(0, |r| usize::from(r.frozen()) + r.pending_users().len());
    r + sh.service.lock().unwrap().reclaim.len()
}

/// Échéances des traitements, d'après l'état à la fin d'un tour.
pub fn schedule_due(sh: &Shared, d: &DispersalState, tick: u64, now: u64) {
    let node_op = sh.node2fa.lock().unwrap().pending.iter().map(|o| o.due_at).min();
    let known: std::collections::HashSet<[u8; 32]> = sh.addrs.lock().unwrap().keys().copied().collect();
    // En retrait ou suspendus : le moteur ne les contacte plus.
    let excluded = sh.excluded.lock().unwrap().clone();
    let inputs = {
        let s = sh.service.lock().unwrap();
        let user_op = s.pending_ops.values().flatten().map(|o| o.due_at).min();
        DueInputs {
            now,
            tick,
            partnering: sh.config.partnering,
            upkeep: sh.config.upkeep,
            dispersal: sh.config.dispersal,
            last_silent_purge: s.last_silent_purge,
            last_store_check: s.last_store_check,
            next_op: node_op.into_iter().chain(user_op).min(),
            reachable: s.partners.keys().filter(|p| known.contains(*p) && !excluded.contains(*p)).map(|p| hx(p)).collect(),
        }
    };
    for (j, at) in schedule::due_table(d, &inputs) {
        // Boucles hors du tour : elles posent leur échéance.
        if j.paced() {
            sh.schedule.set_due(j, at);
        }
    }
}

/// Écran Planification : `{ live: true }` ou `{ span: secondes }`.
fn schedule_view(sh: &Shared, v: &Value) -> Result<Value, String> {
    let now = unix_now();
    if v["live"] == true {
        return Ok(schedule::view_live(&sh.schedule, now));
    }
    let span = v["span"].as_u64().filter(|s| schedule::SPANS.contains(s)).ok_or("période inconnue")?;
    Ok(schedule::view(&sh.schedule, &sh.schedule_history.lock().unwrap(), span, now))
}

/// Lignes gardées par le journal du processus.
const JOURNAL_MAX: usize = 2_000;
const JOURNAL_FILE: &str = "journal.log";

/// Journal gardé sur disque (`<instant> <texte>`) : relu au démarrage dans
/// la limite de la conservation, purgé chaque jour.
fn load_journal(sh: &Shared, now: u64) {
    let path = sh.config.data_dir.join(JOURNAL_FILE);
    let limit = now.saturating_sub(sh.config.journal_days.saturating_mul(86_400));
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let kept: Vec<(u64, String)> = text
        .lines()
        .filter_map(|l| {
            let (t, m) = l.split_once(' ')?;
            let t: u64 = t.parse().ok()?;
            (t >= limit).then(|| (t, m.to_string()))
        })
        .collect();
    let body: String = kept.iter().map(|(t, m)| format!("{t} {m}\n")).collect();
    let tmp = path.with_extension("log.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
    let mut j = sh.journal.lock().unwrap();
    let start = kept.len().saturating_sub(JOURNAL_MAX);
    *j = kept[start..].to_vec();
}

/// Inscrit un événement au journal du processus (onglet Diagnostic › Avancé).
pub fn note(sh: &Shared, msg: impl Into<String>) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Journal toujours en anglais.
    let msg = s3m_protocol::i18n::english(&msg.into());
    {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(sh.config.data_dir.join(JOURNAL_FILE))
        {
            // Une seule écriture : deux tâches ne mélangent pas leurs lignes.
            let _ = f.write_all(format!("{now} {}\n", msg.replace('\n', " ")).as_bytes());
        }
    }
    let mut j = sh.journal.lock().unwrap();
    j.push((now, msg));
    let n = j.len();
    if n > JOURNAL_MAX {
        j.drain(..n - JOURNAL_MAX);
    }
}

/// `"<instant> <texte>"` → `(instant, texte)`.
fn split_event(e: &str) -> (u64, String) {
    match e.split_once(' ') {
        Some((t, m)) if t.parse::<u64>().is_ok() => (t.parse().unwrap_or(0), m.to_string()),
        _ => (0, e.to_string()),
    }
}

/// Journal fusionné du Nœud, le plus récent d'abord : processus, contrôles,
/// partenariats, volumes, et la sortie d'erreur (`node.err.log` des Nœuds
/// lancés par script).
fn journal_rows(sh: &Shared) -> Value {
    let mut rows: Vec<(u64, &'static str, String)> = sh
        .journal
        .lock()
        .unwrap()
        .iter()
        .map(|(t, m)| (*t, "node", m.clone()))
        .collect();
    {
        let d = dispersal_view(sh);
        rows.extend(d.upkeep.events.iter().map(|e| {
            let (t, m) = split_event(e);
            (t, "checks", m)
        }));
        rows.extend(d.partnering.events.iter().map(|e| {
            let (t, m) = split_event(e);
            (t, "partners", m)
        }));
    }
    rows.extend(
        sh.volumes_ui
            .lock()
            .unwrap()
            .events
            .iter()
            .map(|(t, m)| (*t, "volumes", m.clone())),
    );
    if let Some(err) = sh
        .config
        .source
        .as_deref()
        .and_then(Path::parent)
        .map(|d| d.join("node.err.log"))
    {
        if let Ok(text) = std::fs::read_to_string(&err) {
            let mtime = std::fs::metadata(&err)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
            let start = lines.len().saturating_sub(100);
            rows.extend(
                lines[start..]
                    .iter()
                    .map(|l| (mtime, "stderr", l.to_string())),
            );
        }
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    rows.truncate(JOURNAL_MAX);
    json!(rows
        .into_iter()
        .map(|(t, src, m)| json!({ "date": if t == 0 { Value::Null } else { json!(t) }, "source": src, "événement": m }))
        .collect::<Vec<_>>())
}

// --------------------------------------------- gestion des volumes (écran)

fn volume_usage(sh: &Shared) -> Vec<crate::VolumeUsage> {
    sh.service
        .lock()
        .unwrap()
        .store
        .physical()
        .map(|p| p.volume_usage())
        .unwrap_or_default()
}

fn volumes_status(sh: &Shared, v: &mut Value) {
    let usage = volume_usage(sh);
    let ui = sh.volumes_ui.lock().unwrap();
    let rows: Vec<Value> = usage
        .iter()
        .map(|u| {
            let id = u.volume_id.to_string();
            let act = |nom: &str, titre: &str, texte: &str, libelle: &str, style: &str| {
                json!({ "nom": "volume_draft", "titre": titre, "texte": texte, "libellé": libelle, "style": style,
                        "valeurs": { "volume": id, "modification": nom } })
            };
            let mut actions = vec![json!({ "nom": "volume_draft_edit", "titre": "Chemin et capacité",
                "libellé": "Préparer ce changement",
                "champs": ["nouveau chemin", "nouvelle capacité (Go)"], "fixes": { "volume": id },
                "valeurs": { "nouveau chemin": u.mount_path.display().to_string(),
                             "nouvelle capacité (Go)": (u.max_capacity_bytes as f64 / (1u64 << 30) as f64 * 100.0).round() / 100.0 },
                "types": { "nouveau chemin": "chemin", "nouvelle capacité (Go)": "number" },
                "aide": { "nouveau chemin": "Les données doivent déjà s'y trouver",
                          "nouvelle capacité (Go)": "Capacité réservée sur ce disque" } })];
            // Seul volume actif : ni retrait ni perte avant d'en avoir ajouté un autre.
            let others = usage.iter().filter(|x| x.volume_id != u.volume_id && !x.draining).count();
            if u.draining {
                actions.push(act("cancel_remove", "Annuler le retrait",
                    "Le volume redevient actif et reçoit de nouveau des blocs.", "Préparer l'annulation", "secondary"));
            } else if others > 0 {
                actions.push(act("remove", "Retirer le volume",
                    "Ses blocs sont recopiés sur les autres volumes, puis il n'est plus utilisé.", "Préparer le retrait", "secondary"));
            }
            if others > 0 {
                actions.push(act("lost", "Déclarer le volume perdu",
                    "Disque mort ou débranché pour de bon : ses blocs sont reconstruits depuis les partenaires.", "Préparer : déclarer perdu", "danger"));
            }
            if u.blocks == 0 {
                actions.push(act("wipe", "Effacer le volume",
                    "Le volume est vide : ses fichiers S3m sont supprimés du disque.", "Préparer l'effacement", "danger"));
            }
            let mut texts = vec![
                "1. Préparez ici un changement : il s'ajoute aux modifications en attente, rien n'est encore fait.".to_string(),
                "2. Vérifiez-les en haut de la page Volumes, puis cliquez « Appliquer » pour tout exécuter d'un coup.".to_string(),
            ];
            if others == 0 && !u.draining {
                texts.push("C'est le seul volume actif : il ne peut être ni retiré ni déclaré perdu, le Nœud n'aurait plus où ranger les blocs. Ajoutez d'abord un nouveau volume (bouton « Ajouter un volume » de la page Volumes, puis « Appliquer ») ; ces actions apparaîtront ensuite ici. Disque déjà mort ? Ajoutez le nouveau disque : le Nœud reconstruira les blocs depuis ses partenaires une fois l'ancien déclaré perdu.".into());
            }
            let actions = vec![json!({ "nom": "edit_volume", "libellé": "Éditer", "panneau": {
                "titre": format!("Volume {id} — {}", u.mount_path.display()),
                "texte": texts,
                "formulaires": actions } })];
            json!({
                "volume": u.volume_id,
                "chemin": u.mount_path.display().to_string(),
                "capacité (octets)": u.max_capacity_bytes,
                "utilisé (octets)": u.used_bytes,
                "libre (octets)": u.max_capacity_bytes.saturating_sub(u.used_bytes),
                "utilisé (%)": if u.max_capacity_bytes == 0 { 0.0 } else {
                    (u.used_bytes as f64 * 1000.0 / u.max_capacity_bytes as f64).round() / 10.0 },
                "slots libres (octets)": u.free_slot_bytes,
                "blocs": u.blocks,
                "état": if u.draining { format!("vidage : {} blocs restants", u.blocks) } else { "actif".into() },
                "_actions": actions,
            })
        })
        .collect();
    // Bouton « Ajouter un volume » sous le tableau, formulaire en panneau.
    let add_form = json!({ "nom": "volume_draft_add", "libellé": "Préparer l'ajout",
            "champs": ["chemin", "capacité (Go)", "effacer et réutiliser"],
            "types": { "chemin": "chemin", "capacité (Go)": "number", "effacer et réutiliser": "bool" },
            "aide": { "chemin": "Dossier sur le disque (créé s'il n'existe pas)",
                      "effacer et réutiliser": "Seulement pour un disque d'un autre Nœud : ses données S3m seront effacées" } });
    v["volumes"] = json!({
        "_contenu": rows,
        "_formulaires": [{ "nom": "add_volume", "libellé": "Ajouter un volume", "panneau": {
            "titre": "Ajouter un volume",
            "texte": [
                "1. Choisissez le dossier (« Parcourir… » permet d'en créer un) et la capacité à réserver sur ce disque.",
                "2. L'ajout rejoint les modifications en attente, en haut de la page ; il n'est fait qu'après « Appliquer »."
            ],
            "formulaires": [add_form] } }],
    });
    v["liste des actions"] = if ui.draft.is_empty() {
        json!("aucune")
    } else {
        json!(ui
            .draft
            .iter()
            .enumerate()
            .map(|(i, c)| json!({
                "n°": i + 1,
                "modification": c.describe(),
                "_actions": [{ "nom": "volume_draft_drop", "libellé": "Retirer de la liste",
                               "valeurs": { "n": (i + 1).to_string() } }],
            }))
            .collect::<Vec<_>>())
    };
    v["imports de volumes"] = if ui.imports.is_empty() {
        json!("aucun")
    } else {
        json!(ui
            .imports
            .iter()
            .map(|(id, c)| json!({
                "volume": id,
                "retenus": c.kept,
                "déjà présents": c.already_present,
                "supprimés": c.removed,
                "en attente de partenaires": c.waiting.len(),
                "terminé": c.done,
            }))
            .collect::<Vec<_>>())
    };
    v["journal des volumes"] = json!(ui
        .events
        .iter()
        .rev()
        .map(|(t, e)| json!({ "date": t, "action": e }))
        .collect::<Vec<_>>());
    let confirm = if ui.draft.is_empty() {
        String::new()
    } else {
        format!(
            "Appliquer ces {} action(s) ?\n\n{}",
            ui.draft.len(),
            ui.draft
                .iter()
                .map(|c| format!("• {}", c.describe()))
                .collect::<Vec<_>>()
                .join("\n")
        )
    };
    if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
        // Modifications en attente : bandeau en haut de la page (`mise_en_avant`).
        if !ui.draft.is_empty() {
            let n = ui.draft.len();
            a.push(json!({ "nom": "volume_apply", "mise_en_avant": true,
                "titre": format!("{n} modification{} de volume en attente", if n > 1 { "s" } else { "" }),
                "texte": ui.draft.iter().map(|c| format!("• {}", c.describe())).collect::<Vec<_>>(),
                "libellé": format!("Appliquer {}", if n > 1 { format!("les {n} modifications") } else { "la modification".into() }),
                "champs": [], "confirmer": confirm }));
            a.push(json!({ "nom": "volume_draft_clear", "mise_en_avant": true, "libellé": "Tout annuler",
                "style": "secondary", "champs": [] }));
        }
    }
}

fn gib(v: &Value, k: &str) -> Result<Option<u64>, String> {
    let s = match v.get(k) {
        Some(Value::String(s)) => s.trim().replace(',', "."),
        Some(Value::Number(n)) => n.to_string(),
        _ => return Ok(None),
    };
    if s.is_empty() {
        return Ok(None);
    }
    let g: f64 = s.parse().map_err(|_| format!("« {k} » : nombre attendu"))?;
    if g.is_nan() || g <= 0.0 {
        return Err(format!("« {k} » : doit être positif"));
    }
    Ok(Some((g * (1u64 << 30) as f64) as u64))
}

fn volume_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    use crate::volumes::Change;
    let text = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let num = |k: &str| -> Result<u32, String> {
        match v.get(k) {
            Some(Value::Number(n)) => n
                .as_u64()
                .map(|x| x as u32)
                .ok_or_else(|| format!("« {k} » invalide")),
            _ => text(k)
                .parse()
                .map_err(|_| format!("« {k} » : numéro attendu")),
        }
    };
    let push = |c: Change| -> Result<Value, String> {
        let mut ui = sh.volumes_ui.lock().unwrap();
        if let Some(id) = c.volume() {
            if ui.draft.iter().any(|d| d.volume() == Some(id)) {
                return Err(format!("le volume {id} a déjà une action dans la liste"));
            }
        }
        let m = format!(
            "Préparé : {} — cliquez « Appliquer » en haut de la page Volumes",
            c.describe()
        );
        ui.draft.push(c);
        Ok(json!({ "ok": true, "message": m }))
    };
    match name {
        "volume_draft_add" => {
            let path = text("chemin");
            if path.is_empty() {
                return Err("chemin manquant".into());
            }
            let capacity_bytes = gib(v, "capacité (Go)")?.ok_or("capacité manquante")?;
            let wipe = v
                .get("effacer et réutiliser")
                .and_then(|x| x.as_bool())
                .unwrap_or(false);
            push(Change::Add {
                path,
                capacity_bytes,
                wipe,
            })
        }
        "volume_draft_edit" => {
            let volume_id = num("volume")?;
            // Valeurs préremplies du panneau : seules celles changées comptent.
            let current = volume_usage(sh)
                .into_iter()
                .find(|u| u.volume_id == volume_id);
            let path = Some(text("nouveau chemin")).filter(|p| {
                !p.is_empty()
                    && current
                        .as_ref()
                        .is_none_or(|u| u.mount_path.display().to_string() != *p)
            });
            let capacity_bytes = gib(v, "nouvelle capacité (Go)")?.filter(|c| {
                current
                    .as_ref()
                    .is_none_or(|u| c.abs_diff(u.max_capacity_bytes) > (1 << 30) / 100)
            });
            if path.is_none() && capacity_bytes.is_none() {
                return Err("rien à modifier".into());
            }
            push(Change::Edit {
                volume_id,
                path,
                capacity_bytes,
            })
        }
        "volume_draft" => {
            let volume_id = num("volume")?;
            push(match text("modification").as_str() {
                "remove" => Change::Remove { volume_id },
                "cancel_remove" => Change::CancelRemove { volume_id },
                "lost" => Change::Lost { volume_id },
                "wipe" => Change::Wipe { volume_id },
                other => return Err(format!("modification inconnue : {other}")),
            })
        }
        "volume_draft_drop" => {
            let n = num("n")? as usize;
            let mut ui = sh.volumes_ui.lock().unwrap();
            if n == 0 || n > ui.draft.len() {
                return Err("modification introuvable".into());
            }
            ui.draft.remove(n - 1);
            Ok(json!({ "ok": true, "message": "Action retirée de la liste" }))
        }
        "volume_draft_clear" => {
            sh.volumes_ui.lock().unwrap().draft.clear();
            Ok(json!({ "ok": true, "message": "Liste des actions vidée" }))
        }
        "volume_apply" => apply_volume_changes(sh),
        _ => Err(format!("action inconnue : {name}")),
    }
}

/// Valide toute la liste des actions puis l'applique
/// (`protocols.gestion-volumes` § Liste des actions).
fn apply_volume_changes(sh: &Shared) -> Result<Value, String> {
    use crate::volumes::{self, Change, Inspection};
    let draft = sh.volumes_ui.lock().unwrap().draft.clone();
    if draft.is_empty() {
        return Err("liste des actions vide".into());
    }
    let node_id = sh.service.lock().unwrap().node_id();
    let usage = volume_usage(sh);
    volumes::validate(&draft, &usage, &node_id)?;
    let path = sh
        .config
        .source
        .clone()
        .ok_or("configuration sans fichier source")?;
    let mut done = Vec::new();
    let mut lost_any = false;
    for c in &draft {
        let r: Result<String, String> = (|| {
            let mut s = sh.service.lock().unwrap();
            let phys = s.store.physical().ok_or("stockage sans volumes")?;
            match c {
                Change::Add {
                    path: p,
                    capacity_bytes,
                    wipe,
                } => {
                    let mount = PathBuf::from(p);
                    let next = phys
                        .volume_usage()
                        .iter()
                        .map(|u| u.volume_id)
                        .max()
                        .map_or(1, |m| m + 1);
                    let (volume_id, import) = match volumes::inspect(&mount, &node_id) {
                        Inspection::Foreign { .. } if *wipe => {
                            volumes::wipe(&mount).map_err(|e| e.to_string())?;
                            (next, false)
                        }
                        Inspection::Mine { volume_id, blocks }
                            if !usage.iter().any(|u| u.volume_id == volume_id) =>
                        {
                            (volume_id, blocks)
                        }
                        Inspection::Mine { blocks, .. } => (next, blocks),
                        Inspection::Unmarked => (next, true),
                        _ => (next, false),
                    };
                    phys.add_volume(crate::VolumeConfig {
                        volume_id,
                        mount_path: mount.clone(),
                        max_capacity_bytes: *capacity_bytes,
                    })
                    .map_err(|e| e.to_string())?;
                    volumes::write_marker(&mount, &sh.priv_node, volume_id)
                        .map_err(|e| e.to_string())?;
                    crate::settings::edit_raw(&path, |f| {
                        if let Some(a) = f["volumes"].as_array_mut() {
                            a.push(json!({ "volume_id": volume_id, "mount_path": p, "max_capacity_bytes": capacity_bytes }));
                        }
                    })?;
                    drop(s);
                    if import {
                        let now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        volumes::start_import(&mount, now).map_err(|e| e.to_string())?;
                        sh.volumes_ui
                            .lock()
                            .unwrap()
                            .imports
                            .insert(volume_id, Default::default());
                    }
                    Ok(format!(
                        "volume {volume_id} ajouté{}",
                        if import {
                            " (import des blocs trouvés)"
                        } else {
                            ""
                        }
                    ))
                }
                Change::Edit {
                    volume_id,
                    path: p,
                    capacity_bytes,
                } => {
                    phys.update_volume(*volume_id, p.as_ref().map(PathBuf::from), *capacity_bytes)
                        .map_err(|e| e.to_string())?;
                    crate::settings::edit_raw(&path, |f| {
                        if let Some(e) = volume_entry(f, *volume_id) {
                            if let Some(p) = p {
                                e["mount_path"] = json!(p);
                            }
                            if let Some(c) = capacity_bytes {
                                e["max_capacity_bytes"] = json!(c);
                            }
                        }
                    })?;
                    Ok(format!("volume {volume_id} modifié"))
                }
                Change::Remove { volume_id } | Change::CancelRemove { volume_id } => {
                    let on = matches!(c, Change::Remove { .. });
                    phys.set_draining(*volume_id, on)
                        .map_err(|e| e.to_string())?;
                    crate::settings::edit_raw(&path, |f| {
                        if let Some(e) = volume_entry(f, *volume_id) {
                            if on {
                                e["draining"] = json!(true);
                            } else if let Some(o) = e.as_object_mut() {
                                o.remove("draining");
                            }
                        }
                    })?;
                    Ok(if on {
                        format!("volume {volume_id} en vidage")
                    } else {
                        format!("retrait du volume {volume_id} annulé")
                    })
                }
                Change::Lost { volume_id } => {
                    let lost = phys.forget_volume(*volume_id).map_err(|e| e.to_string())?;
                    let mut fragments = 0;
                    for (owner, hashes) in &lost {
                        if owner.owner_type == crate::OwnerType::Partner {
                            if let Ok(p) = <[u8; 32]>::try_from(owner.owner_id.as_slice()) {
                                if let Some(st) = s.partners.get_mut(&p) {
                                    st.ledger.hosted_by_partner = st
                                        .ledger
                                        .hosted_by_partner
                                        .saturating_sub(hashes.len() as u64);
                                }
                            }
                            fragments += hashes.len();
                        }
                    }
                    let blocks: usize = lost.iter().map(|(_, h)| h.len()).sum();
                    crate::settings::edit_raw(&path, |f| remove_volume_entry(f, *volume_id))?;
                    lost_any = true;
                    Ok(format!("volume {volume_id} déclaré perdu : {blocks} blocs ({fragments} fragments de partenaires) à reconstruire"))
                }
                Change::Wipe { volume_id } => {
                    let mount = usage
                        .iter()
                        .find(|u| u.volume_id == *volume_id)
                        .map(|u| u.mount_path.clone())
                        .ok_or("volume inconnu")?;
                    phys.remove_volume(*volume_id).map_err(|e| e.to_string())?;
                    volumes::wipe(&mount).map_err(|e| e.to_string())?;
                    crate::settings::edit_raw(&path, |f| remove_volume_entry(f, *volume_id))?;
                    Ok(format!("volume {volume_id} effacé et retiré"))
                }
            }
        })();
        match r {
            Ok(m) => done.push(m),
            Err(e) => {
                let msg = format!(
                    "arrêt à « {} » : {e} (déjà appliqué : {})",
                    c.describe(),
                    if done.is_empty() {
                        "rien".to_string()
                    } else {
                        done.join(" ; ")
                    }
                );
                let mut ui = sh.volumes_ui.lock().unwrap();
                ui.draft.drain(..done.len());
                ui.log(msg.clone());
                return Err(msg);
            }
        }
    }
    if lost_any {
        // Reconstruction des blocs locaux perdus depuis la parité, sans attendre.
        if let Ok(mut d) = sh.dispersal.try_lock() {
            d.upkeep.last_scrub = 0;
        }
    }
    let _ = save(sh);
    let mut ui = sh.volumes_ui.lock().unwrap();
    ui.draft.clear();
    for m in &done {
        ui.log(m.clone());
    }
    Ok(json!({ "ok": true, "message": format!("Enregistré : {}", done.join(" ; ")) }))
}

fn volume_entry(f: &mut Value, volume_id: u32) -> Option<&mut Value> {
    f["volumes"]
        .as_array_mut()?
        .iter_mut()
        .find(|e| e["volume_id"].as_u64() == Some(volume_id as u64))
}

fn remove_volume_entry(f: &mut Value, volume_id: u32) {
    if let Some(a) = f["volumes"].as_array_mut() {
        a.retain(|e| e["volume_id"].as_u64() != Some(volume_id as u64));
    }
}

/// Tâche de fond : vidage des volumes retirés, import des blocs trouvés.
async fn volumes_tick(sh: &Arc<Shared>, fabric: &NetFabric) {
    let usage = volume_usage(sh);
    schedule::wait(Job::Volumes, Wait::Nothing);
    for u in usage.iter().filter(|u| u.draining) {
        let span = schedule::enter(Job::Volumes, unix_now(), Why::Work);
        let started = std::time::Instant::now();
        let mut remaining = usize::MAX;
        // Lots courts, verrou relâché entre deux lots (~1 s par tour).
        while started.elapsed() < Duration::from_secs(1) && remaining > 0 {
            let r = {
                let mut s = sh.service.lock().unwrap();
                match s.store.physical() {
                    Some(p) => {
                        crate::volumes::drain_step(p, u.volume_id, crate::volumes::DRAIN_BATCH)
                    }
                    None => return,
                }
            };
            match r {
                Ok(n) => {
                    remaining = n;
                    span.ok(1);
                }
                Err(e) => {
                    span.error(&e.to_string());
                    sh.volumes_ui
                        .lock()
                        .unwrap()
                        .log(format!("draining volume {}: {e}", u.volume_id));
                    break;
                }
            }
        }
        if remaining == 0 {
            let removed = {
                let mut s = sh.service.lock().unwrap();
                s.store.physical().map(|p| p.remove_volume(u.volume_id))
            };
            if let Some(Ok(())) = removed {
                let _ = std::fs::remove_file(u.mount_path.join(crate::volumes::MARKER_FILE));
                if let Some(path) = &sh.config.source {
                    let _ =
                        crate::settings::edit_raw(path, |f| remove_volume_entry(f, u.volume_id));
                }
                sh.volumes_ui
                    .lock()
                    .unwrap()
                    .log(format!("volume {} drained and removed", u.volume_id));
            }
        }
    }
    for u in usage.iter().filter(|u| !u.draining) {
        if crate::volumes::import_dirs(&u.mount_path).is_empty() {
            continue;
        }
        let span = schedule::enter(Job::Volumes, unix_now(), Why::Work);
        let mut counts = sh
            .volumes_ui
            .lock()
            .unwrap()
            .imports
            .get(&u.volume_id)
            .cloned()
            .unwrap_or_default();
        let done = crate::volumes::import_step(
            &sh.service,
            &sh.dispersal,
            fabric,
            &u.mount_path,
            &mut counts,
        )
        .await;
        let mut ui = sh.volumes_ui.lock().unwrap();
        ui.imports.insert(u.volume_id, counts.clone());
        span.ok(1);
        if done {
            ui.log(format!(
                "import of volume {} finished: {} kept, {} already present, {} deleted",
                u.volume_id, counts.kept, counts.already_present, counts.removed
            ));
        }
    }
}
