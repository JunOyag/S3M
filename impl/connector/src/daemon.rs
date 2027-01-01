//! Exécutable du Connecteur — id `deploiement.packaging` (partie
//! connector). Réf. spec : docs/07-deploiement/packaging.md.
//!
//! Assemble : identité User depuis la phrase de récupération, session
//! authentifiée auprès du Nœud rattaché, surveillance de sa joignabilité,
//! autorisation de secours (renouvelée et conservée sur disque), état de la
//! file d'écriture, et API locale du dashboard. Le lecteur monté
//! (`protocols.acces-applicatif`) se branche sur ce démon.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libp2p::Multiaddr;
use s3m_core::identity_derivation::{
    derive_identity_seed, derive_master_key, mnemonic_to_seed, IdentityRole,
};
use s3m_protocol::exchange::{
    decode_response, encode_response, open_grant, Refusal, Response, SignedGrant,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::access::Root;
use crate::dht_directory::{chiavdf_verifier, DhtClient, DhtClientConfig};
use crate::drive::{BlockIo, Drive, DriveError, KEY_VERSION};
use crate::exchange::{BlockClient, ExchangeError, GrantKeeper, NodeSession};
use crate::fs::BlockHash;
use crate::local_http::{self, ActionFn, Asset, StatusFn};
use crate::mfa::Factor;
use crate::publish::{cached_user_proof, ensure_user_proof, publish_if_changed, read_user_entry, UserEntryState};
use crate::write_back::{Scheduler, WriteBackConfig};
use crate::write_queue::WriteQueue;
use s3m_protocol::entries::{Attachment, UserPlain};
use s3m_protocol::phrase_backup::{self, Backup, Owner};
use s3m_protocol::phrase_history::{path_of, History, Kind};

/// `Q_max` par défaut : 4 GiO.
pub const DEFAULT_Q_MAX_BYTES: u64 = 4 << 30;
/// Intervalle de surveillance par défaut : 5 minutes.
pub const DEFAULT_WATCH_INTERVAL_S: u64 = 300;
/// Sonde légère de la joignabilité du Nœud (s).
pub const HEALTH_PROBE_S: u64 = 15;

/// Erreurs de l'exécutable.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("configuration : {0}")]
    Config(String),
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Exchange(#[from] ExchangeError),
}

/// Nœud rattaché.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeLink {
    /// `/ip4/…/tcp/…/p2p/<PeerId>` du serveur d'échange de blocs.
    pub addr: String,
    /// `pub_node` (hex).
    pub node_id: String,
    /// Sel d'attachement (hex, 16 o).
    pub salt: String,
}

/// Fichier de configuration (JSON).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub seed_file: PathBuf,
    #[serde(default)]
    pub identity_index: u32,
    pub data_dir: PathBuf,
    pub node: NodeLink,
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    #[serde(default = "default_q_max")]
    pub q_max_bytes: u64,
    #[serde(default = "default_watch")]
    pub watch_interval_s: u64,
    /// Lettre ou répertoire du lecteur monté.
    #[serde(default)]
    pub mount_point: Option<String>,
    /// Accès aux fichiers (`protocols.acces-applicatif#mode-dossier`) :
    /// `lecteur` (WinFsp), `dossier` (Cloud Files), absent = lecteur si
    /// WinFsp est installé, sinon dossier.
    #[serde(default)]
    pub access: Option<String>,
    /// Emplacement du dossier synchronisé (`%USERPROFILE%\S3m` par défaut).
    #[serde(default)]
    pub folder: Option<PathBuf>,
    /// Nœuds d'amorçage DHT (`/ip4/…/tcp/…/p2p/<PeerId>`, adresse « DHT »
    /// du dashboard Nœud). Vide : pas de publication de l'entrée User.
    #[serde(default)]
    pub dht_bootstrap: Vec<String>,
    /// Demander soi-même le rattachement au Nœud s'il refuse l'identifiant
    /// (`protocols.partenariat-automatique`).
    #[serde(default = "default_true")]
    pub auto_attach: bool,
    /// Écriture d'urgence chez des partenaires de secours quand seul le
    /// Nœud est injoignable (`protocols.espace-secours`).
    #[serde(default = "default_true")]
    pub emergency_write: bool,
    /// `n_secours` : partenaires de secours distincts.
    #[serde(default = "default_n_secours")]
    pub n_secours: usize,
    /// Dossier synchronisé : place des fichiers ni ouverts ni téléchargés
    /// depuis ce nombre de jours libérée automatiquement ; 0 : jamais.
    #[serde(default)]
    pub free_after_days: u64,
    /// Aucune donnée gardée sur cet appareil une fois reçue par le Nœud et
    /// dispersée chez ses partenaires (sauf éléments gardés hors connexion).
    #[serde(default)]
    pub always_free: bool,
    /// « Libérer l'espace seulement si le fichier existe en deux copies » : un fichier
    /// n'est retiré de l'appareil qu'une fois tous ses blocs dispersés.
    #[serde(default)]
    pub free_dispersed_only: bool,
    /// Dossier synchronisé : fichiers et dossiers gardés sur cet appareil
    /// (chemins du lecteur), jamais libérés.
    #[serde(default)]
    pub keep_offline: Vec<String>,
    /// Cache des blocs (`deploiement.packaging#cache-local`) : emplacement
    /// (défaut `data\workspace\cache`) et taille maximale.
    #[serde(default)]
    pub cache_dir: Option<PathBuf>,
    #[serde(default = "default_cache_max")]
    pub cache_max_bytes: u64,
    /// Audit de la dispersion (`securite.audit-dispersion`) : réglages.
    #[serde(default)]
    pub audit: crate::audit::Settings,
    /// Fichier d'où la configuration a été lue (modifications depuis le
    /// dashboard).
    #[serde(skip)]
    pub source: Option<PathBuf>,
}

/// Lettre de lecteur saisie (`P`, `p:`, `P:\`) → `P:` ; `A:` à `Z:` sauf
/// `C:`.
pub fn parse_drive_letter(s: &str) -> Result<String, String> {
    let t = s.trim().trim_end_matches(['\\', '/']).trim_end_matches(':');
    let mut it = t.chars();
    match (it.next(), it.next()) {
        (Some(c), None) if c.is_ascii_alphabetic() => {
            let c = c.to_ascii_uppercase();
            if c == 'C' {
                return Err("C: est le disque système".into());
            }
            Ok(format!("{c}:"))
        }
        _ => Err("lettre attendue, par exemple « S » ou « S: »".into()),
    }
}

/// Change la lettre du lecteur : démontage, montage sur la nouvelle lettre
/// (retour à l'ancienne en cas d'échec), puis enregistrement dans le
/// fichier de configuration. Les modifications en attente sont conservées.
fn set_mount_point(sh: &Shared, v: &Value) -> Result<Value, String> {
    let raw = v
        .get("lettre du lecteur")
        .and_then(|x| x.as_str())
        .ok_or("champ « lettre du lecteur » manquant")?;
    let letter = parse_drive_letter(raw)?;
    if sh.mount_point().as_deref() == Some(letter.as_str()) {
        return Ok(json!({ "ok": true, "message": format!("Le lecteur est déjà {letter}") }));
    }
    if Path::new(&format!("{letter}\\")).exists() {
        return Err(format!("{letter} est déjà utilisé sur ce PC"));
    }
    let path = sh
        .config
        .source
        .clone()
        .ok_or("fichier de configuration inconnu")?;
    let remount = sh.remount.lock().unwrap().clone();
    let live = match remount {
        Some(tx) => {
            let (rtx, rrx) = std::sync::mpsc::channel();
            tx.send((letter.clone(), rtx))
                .map_err(|_| "lecteur indisponible")?;
            rrx.recv_timeout(Duration::from_secs(30))
                .map_err(|_| "le remontage du lecteur ne répond pas")??;
            true
        }
        None => false,
    };
    *sh.mount_point.lock().unwrap() = Some(letter.clone());
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    raw["mount_point"] = json!(letter);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_string_pretty(&raw).expect("sérialisable"),
    )
    .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "message": if live {
        format!("Lecteur déplacé sur {letter}")
    } else {
        format!("Lettre {letter} enregistrée : prise en compte au prochain démarrage")
    } }))
}

/// Point de montage configuré : lettre sous Windows ; ailleurs, un chemin
/// complet, sinon (`P:` des anciennes configurations) le dossier par défaut.
pub fn mount_point_of(c: &Config) -> Option<String> {
    if cfg!(windows) {
        return c.mount_point.clone();
    }
    let dir = c.source.as_deref().and_then(Path::parent).unwrap_or(&c.data_dir);
    match &c.mount_point {
        Some(m) if Path::new(m).is_absolute() => Some(m.clone()),
        None if c.access.as_deref() != Some("lecteur") => None,
        _ => Some(crate::setup::default_mount(dir)),
    }
}

fn default_n_secours() -> usize {
    crate::emergency::DEFAULT_N_SECOURS
}

/// Délai d'injoignabilité du Nœud avant un dépôt d'urgence (5 minutes).
pub const EMERGENCY_DELAY_S: u64 = 300;

/// Suivi de l'écriture d'urgence, conservé sur disque (`emergency.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmergencyStatus {
    /// Blocs déposés à libérer : `(node_id hex, adresse, hashes hex)`.
    #[serde(default)]
    pub deposits: Vec<(String, String, Vec<String>)>,
    pub last_deposit_at: Option<u64>,
    pub last_attempt: Option<u64>,
    pub last_error: Option<String>,
    pub published_seq: Option<u64>,
    #[serde(default)]
    pub released_blocks: u64,
    pub reconciled_at: Option<u64>,
    /// Dernier horodatage de libération utilisé.
    #[serde(default)]
    pub last_release_ts: u64,
    /// Blocs pas encore repris par le Nœud principal, par Nœud de secours
    /// (`protocols.espace-secours#suivi-connecteur`) : `(node_id hex,
    /// adresse, blocs, octets connus)`.
    #[serde(default)]
    pub not_taken: Vec<(String, String, u64, u64)>,
    #[serde(default)]
    pub tracked_at: Option<u64>,
}

fn emergency_path(c: &Config) -> PathBuf {
    c.data_dir.join("emergency.json")
}

fn load_emergency(c: &Config) -> EmergencyStatus {
    std::fs::read(emergency_path(c))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_emergency(sh: &Shared) {
    let st = sh.emergency.lock().unwrap().clone();
    let p = emergency_path(&sh.config);
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_vec_pretty(&st).expect("sérialisable")).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
}

/// Relecture de l'entrée du Nœud (nom publié, clé d'annonce).
pub const NODE_ENTRY_READ_S: u64 = 600;

fn names_path(c: &Config) -> PathBuf {
    c.data_dir.join("names.json")
}

fn load_names(c: &Config) -> Option<crate::channel::Names> {
    std::fs::read(names_path(c))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

fn devices_path(dir: &Path) -> PathBuf {
    dir.join("appareils.json")
}

fn load_devices(dir: &Path) -> Vec<s3m_protocol::entries::DeviceRec> {
    std::fs::read(devices_path(dir)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_devices(sh: &Shared) {
    let list = sh.devices.lock().unwrap().clone();
    let p = devices_path(&sh.config.data_dir);
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_vec_pretty(&list).expect("sérialisable")).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
}

/// Ligne de cet appareil : créée (nom : celui de l'ordinateur) ou mise à
/// jour (identité réseau changée avec le Nœud).
fn own_device(
    mut list: Vec<s3m_protocol::entries::DeviceRec>,
    id: [u8; 16],
    peer: &[u8],
    now: u64,
) -> Vec<s3m_protocol::entries::DeviceRec> {
    match list.iter_mut().find(|d| d.device_id == id) {
        Some(d) => {
            if d.peer_id != peer || d.deleted {
                d.peer_id = peer.to_vec();
                d.deleted = false;
                // Plus récent que l'oubli publié ailleurs.
                d.updated_at = now.max(d.updated_at + 1);
            }
        }
        None => {
            let host = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_default();
            list.push(s3m_protocol::entries::DeviceRec {
                device_id: id,
                peer_id: peer.to_vec(),
                name: s3m_protocol::pseudo::sanitize(&host),
                added_at: now,
                updated_at: now,
                deleted: false,
            });
        }
    }
    list
}

/// Fusionne les appareils publiés par les autres appareils.
pub fn adopt_devices(sh: &Shared, published: &[s3m_protocol::entries::DeviceRec]) {
    let merged = {
        let mine = sh.devices.lock().unwrap();
        s3m_protocol::entries::merge_devices(&mine, published)
    };
    // Cet appareil oublié par un autre : réinscrit (il est bien là).
    let merged = own_device(merged, sh.device_id, &sh.session.client().peer_id().to_bytes(), (sh.clock)());
    *sh.devices.lock().unwrap() = merged;
    save_devices(sh);
}

/// Section « mes appareils ».
fn devices_status(sh: &Shared) -> Value {
    let list = sh.devices.lock().unwrap().clone();
    let seen = sh.device_seen.lock().unwrap().clone();
    let rows: Vec<Value> = list
        .iter()
        .filter(|d| !d.deleted)
        .map(|d| {
            let me = d.device_id == sh.device_id;
            let name = if d.name.is_empty() { "(sans nom)".to_string() } else { d.name.clone() };
            let mut r = json!({
                "nom": if me { json!({ "_texte": name, "_badge": "Cet appareil" }) } else { json!(name) },
                "empreinte": s3m_protocol::pseudo::fingerprint(&d.peer_id),
                "ajouté le": format!("le {}", d.added_at),
                "dernière connexion : adresse IP": seen.get(&d.peer_id).filter(|s| !s.ip.is_empty()).map(|s| {
                    if s.country.is_empty() { s.ip.clone() } else { format!("{} ({})", s.ip, s.country) }
                }),
                "dernière connexion : date et heure": seen.get(&d.peer_id).map(|s| s.last_at),
            });
            if !me {
                r["_actions"] = json!([{ "nom": "forget_device", "libellé": "Oublier", "style": "secondary",
                    "valeurs": { "appareil": hex::encode(d.device_id) },
                    "confirmer": "Oublier cet appareil ? S'il se reconnecte, il réapparaîtra." }]);
            }
            r
        })
        .collect();
    let me = list.iter().find(|d| d.device_id == sh.device_id).map(|d| d.name.clone()).unwrap_or_default();
    json!({
        "_contenu": rows,
        "_note": "Les noms sont visibles de vos seuls appareils (chiffrés dans votre entrée de l'annuaire). Un appareil absent de cette liste qui se connecte à votre compte vous est signalé par votre Nœud.",
        "_formulaires": [
            { "nom": "rename_device", "libellé": "Renommer cet appareil", "champs": ["nom"], "valeurs": { "nom": me },
              "aide": { "nom": "Par exemple « PC bureau » ou « Portable de Léa » (64 caractères au plus)" } }
        ],
    })
}

pub fn device_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    let now = (sh.clock)();
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    {
        let mut list = sh.devices.lock().unwrap();
        if name == "rename_device" {
            let n = s3m_protocol::pseudo::sanitize(&text("nom"));
            let d = list.iter_mut().find(|d| d.device_id == sh.device_id).ok_or("appareil inconnu")?;
            d.name = n;
            d.updated_at = now;
        } else {
            let id = hex::decode(text("appareil")).map_err(|e| e.to_string())?;
            let d = list.iter_mut().find(|d| d.device_id[..] == id[..]).ok_or("appareil inconnu")?;
            d.deleted = true;
            d.updated_at = now;
        }
    }
    save_devices(sh);
    Ok(json!({ "ok": true, "message": if name == "rename_device" { "Appareil renommé (visible de vos autres appareils sous peu)" } else { "Appareil oublié" } }))
}

/// Remplace les empreintes d'appareils connus par leur nom dans un message
/// du Nœud ; « nouvel appareil » inconnu : signalé.
pub fn name_devices(sh: &Shared, text: &str) -> String {
    let list = sh.devices.lock().unwrap().clone();
    let mut out = text.to_string();
    let mut known = false;
    for d in list.iter().filter(|d| !d.deleted) {
        let fp = s3m_protocol::pseudo::fingerprint(&d.peer_id);
        if out.contains(&fp) {
            known = true;
            let n = if d.name.is_empty() { "sans nom".to_string() } else { format!("« {} »", d.name) };
            out = out.replace(&fp, &format!("{n}, {fp}"));
        }
    }
    if !known && out.contains("nouvel appareil s'est connecté") {
        out.push_str(" ⚠ Cet appareil n'est connu d'aucun de vos appareils.");
    }
    out
}

fn save_names(sh: &Shared) -> Result<(), String> {
    let st = sh.names.lock().unwrap().clone();
    let p = names_path(&sh.config);
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&st).expect("sérialisable"))
        .and_then(|_| std::fs::rename(tmp, p))
        .map_err(|e| e.to_string())
}

/// Actions des noms (`deploiement.pseudos`).
fn names_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    let key = if name == "set_pseudo" {
        "pseudo"
    } else {
        "nom"
    };
    let n = s3m_protocol::pseudo::sanitize(v.get(key).and_then(Value::as_str).unwrap_or(""));
    {
        let mut names = sh.names.lock().unwrap();
        if name == "set_pseudo" {
            names.pseudo = n;
        } else {
            names.node_label = n;
        }
    }
    save_names(sh)?;
    Ok(json!({ "ok": true, "message": if name == "set_pseudo" {
        "Pseudo enregistré ; il suivra votre identité sur vos autres appareils"
    } else {
        "Nom du Nœud enregistré pour vous ; il suivra votre identité sur vos autres appareils"
    } }))
}

fn channel_path(c: &Config) -> PathBuf {
    c.data_dir.join("channel.json")
}

fn load_channel(c: &Config) -> crate::channel::ChannelState {
    std::fs::read(channel_path(c))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_channel(sh: &Shared) {
    let st = sh.channel.lock().unwrap().clone();
    let p = channel_path(&sh.config);
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_vec_pretty(&st).expect("sérialisable")).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
}

fn default_true() -> bool {
    true
}

/// État du rattachement automatique.
#[derive(Debug, Clone, Default)]
pub struct AttachState {
    pub in_progress: bool,
    pub attached_quota: Option<u64>,
    pub last_error: Option<String>,
    pub last_attempt: u64,
}

fn default_api_port() -> u16 {
    8766
}
fn default_q_max() -> u64 {
    DEFAULT_Q_MAX_BYTES
}
fn default_cache_max() -> u64 {
    crate::block_cache::DEFAULT_MAX_BYTES
}
fn default_watch() -> u64 {
    DEFAULT_WATCH_INTERVAL_S
}

impl Config {
    /// Dossier de données propre au réseau (`network.reseaux#stockage`) :
    /// `<data_dir>/<réseau>/` (exécutable `s3m-connector`).
    pub fn for_network(mut self, n: s3m_protocol::network::Network) -> Self {
        self.data_dir = self.data_dir.join(n.name());
        self
    }

    /// Liste d'amorçage de confiance du réseau (inscrite dans le code,
    /// `network.reseaux#amorcage`) ajoutée à `dht_bootstrap`. Appliquée par
    /// les exécutables.
    pub fn with_trusted_bootstrap(mut self, n: s3m_protocol::network::Network) -> Self {
        self.dht_bootstrap = s3m_protocol::network::bootstrap_with(n, &self.dht_bootstrap);
        self
    }

    pub fn load(path: &Path) -> Result<Self, DaemonError> {
        let s = std::fs::read_to_string(path)?;
        let mut c: Config =
            serde_json::from_str(&s).map_err(|e| DaemonError::Config(e.to_string()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [&mut c.seed_file, &mut c.data_dir].into_iter().chain(c.cache_dir.as_mut()) {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        c.source = Some(path.to_path_buf());
        Ok(c)
    }
}

/// `(priv_user, pub_user)` depuis la phrase de récupération.
pub fn user_keys(mnemonic: &str, index: u32) -> Result<([u8; 32], [u8; 32]), DaemonError> {
    let words = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    bip39::Mnemonic::parse_normalized(&words)
        .map_err(|e| DaemonError::Config(format!("phrase de récupération : {e}")))?;
    let seed = mnemonic_to_seed(&words, "").map_err(|e| DaemonError::Config(e.to_string()))?;
    let priv_user = derive_identity_seed(&seed, IdentityRole::User, index)
        .map_err(|e| DaemonError::Config(e.to_string()))?;
    let pub_user = ed25519_dalek::SigningKey::from_bytes(&priv_user)
        .verifying_key()
        .to_bytes();
    Ok((priv_user, pub_user))
}

/// `master_key[version]` de l'Utilisateur (`crypto.master-key-chain`).
pub fn master_key(mnemonic: &str, version: u16) -> Result<[u8; 32], DaemonError> {
    let words = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    let seed = mnemonic_to_seed(&words, "").map_err(|e| DaemonError::Config(e.to_string()))?;
    derive_master_key(&seed, version).map_err(|e| DaemonError::Config(e.to_string()))
}

/// Nouvelle phrase de récupération de 24 mots.
pub fn generate_mnemonic() -> Result<String, DaemonError> {
    let mut entropy = [0u8; 32];
    getrandom::getrandom(&mut entropy).map_err(|e| DaemonError::Config(e.to_string()))?;
    Ok(bip39::Mnemonic::from_entropy(&entropy)
        .map_err(|e| DaemonError::Config(e.to_string()))?
        .to_string())
}

/// 32 o aléatoires.
pub fn random32() -> Result<[u8; 32], DaemonError> {
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k).map_err(|e| DaemonError::Config(e.to_string()))?;
    Ok(k)
}

fn unhex(s: &str, len: usize) -> Result<Vec<u8>, DaemonError> {
    let v = hex::decode(s).map_err(|e| DaemonError::Config(e.to_string()))?;
    if v.len() != len {
        return Err(DaemonError::Config(format!("{len} octets attendus : {s}")));
    }
    Ok(v)
}

/// Graine Ed25519 de l'identité réseau de l'appareil auprès de `pub_node`.
pub(crate) fn network_seed(device: &[u8; 32], pub_node: &[u8; 32]) -> [u8; 32] {
    let mut seed = s3m_protocol::network::tag_bytes(b"s3m/appareil-libp2p");
    seed.extend_from_slice(device);
    seed.extend_from_slice(pub_node);
    s3m_core::symmetric_suite::hash_sha256(&seed)
}

/// Clé anonyme de l'appareil (`grant_priv`), créée au premier démarrage.
pub(crate) fn device_key(dir: &Path) -> Result<[u8; 32], DaemonError> {
    let p = dir.join("device.key");
    match std::fs::read(&p) {
        Ok(b) => b
            .try_into()
            .map_err(|_| DaemonError::Config("device.key corrompu".into())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let k = random32()?;
            s3m_protocol::vault::write_private(&p, &k)?;
            Ok(k)
        }
        Err(e) => Err(e.into()),
    }
}

/// Identifiant public de l'appareil (`DeviceRecord.device_id`).
pub(crate) fn device_id(device: &[u8; 32]) -> [u8; 16] {
    let mut s = s3m_protocol::network::tag_bytes(b"s3m/appareil-id");
    s.extend_from_slice(device);
    s3m_core::symmetric_suite::hash_sha256(&s)[..16].try_into().unwrap()
}

/// L'autorisation est conservée sous forme de réponse `GrantIssued`.
fn load_grant(dir: &Path) -> Option<SignedGrant> {
    match decode_response(&std::fs::read(dir.join("grant.bin")).ok()?).ok()? {
        Response::GrantIssued(g) => Some(g),
        _ => None,
    }
}

fn save_grant(dir: &Path, g: &SignedGrant) -> std::io::Result<()> {
    std::fs::write(
        dir.join("grant.bin"),
        encode_response(&Response::GrantIssued(g.clone())),
    )
}

// ------------------------------------------------------------- état

/// `BlockIo` du lecteur sur la session réseau (appels bloquants).
pub struct NodeIo {
    pub session: NodeSession,
    pub runtime: tokio::runtime::Handle,
    /// Nœud injoignable : reconstruction depuis la parité des partenaires.
    pub rescue: Option<Arc<crate::rescue::Rescue>>,
    /// Copies des blocs envoyés, gardées jusqu'à leur dispersion.
    pub unsent: Option<Arc<crate::unsent::Unsent>>,
}

/// Durée maximale de reconstruction d'un bloc depuis les partenaires.
pub const RESCUE_TIMEOUT: Duration = Duration::from_secs(20);
/// Pause de la lecture de secours après un échec.
pub const RESCUE_HOLD: Duration = Duration::from_secs(60);

impl NodeIo {
    fn wait<F: std::future::Future>(&self, f: F) -> F::Output {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.runtime.block_on(f))
        } else {
            self.runtime.block_on(f)
        }
    }
}

impl BlockIo for NodeIo {
    fn get(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        // Envoyé, pas encore dispersé : copie chiffrée de cet appareil.
        if let Some(b) = self.unsent.as_ref().and_then(|u| u.read(hash)) {
            if s3m_core::symmetric_suite::hash_sha256(&b) == *hash {
                return Some(b);
            }
        }
        match self.wait(self.session.get_block(hash)) {
            Ok(b) => Some(b),
            // Nœud injoignable : lecture de secours, sans nouvelle tentative.
            Err(ExchangeError::Network(_)) => self.reconstruct(hash),
            // Bloc absent : `fetch_verified` appelle `reconstruct`.
            Err(_) => None,
        }
    }

    fn reconstruct(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        let r = self.rescue.as_ref()?;
        // Échec récent : pas d'attente bloc après bloc.
        if r.is_down() {
            return None;
        }
        let got = self.wait(async { tokio::time::timeout(RESCUE_TIMEOUT, r.get(hash)).await.ok().flatten() });
        *r.down.lock().unwrap() = got.is_none().then(std::time::Instant::now);
        got
    }

    fn put(&self, hash: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        let copy = self.unsent.as_ref().map(|_| frame.clone());
        match self.wait(self.session.put_block(frame)) {
            Ok(h) if h == hash.to_vec() => {
                if let (Some(u), Some(f)) = (&self.unsent, copy) {
                    u.keep(hash, &f);
                }
                Ok(())
            }
            Ok(_) => Err("hash refusé par le Nœud".into()),
            Err(e) => Err(e.to_string()),
        }
    }

    fn holds(&self, hash: &BlockHash) -> bool {
        self.unsent.as_ref().is_some_and(|u| u.has(hash))
    }

    fn note_root(&self, root: &Root) {
        self.session
            .note_root(&root.fs_root_hash, &root.encryption_salt, root.key_version);
    }

    fn commit(&self, base: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String> {
        let (ok, current) = self
            .wait(self.session.commit_root(base, new))
            .map_err(|e| e.to_string())?;
        if ok {
            Ok(None)
        } else {
            Ok(Some(current.try_into().unwrap_or([0; 32])))
        }
    }
}

/// État du lecteur monté.
#[derive(Debug, Clone, Default)]
pub struct DriveStatus {
    pub mounted: bool,
    /// Mode dossier : emplacement du dossier synchronisé connecté.
    pub folder: Option<String>,
    pub mount_error: Option<String>,
    pub last_sync: Option<u64>,
    pub last_sync_error: Option<String>,
    /// Copies gardées lors de la dernière résolution de conflit.
    pub conflict_copies: Vec<String>,
}

/// Observations de la surveillance.
#[derive(Debug, Clone, Default)]
pub struct Health {
    pub reachable: Option<bool>,
    pub last_contact: Option<u64>,
    /// Début de l'indisponibilité courante du Nœud.
    pub inactivity_detected_at: Option<u64>,
    pub last_error: Option<String>,
    /// Le Nœud a répondu à la dernière sonde, mais refuse cette identité
    /// (pas ou plus rattachée).
    pub refused: bool,
    /// Nœud hors ligne : partenaires en ligne `(en ligne, total)` ; `None`
    /// si l'annuaire est injoignable (hors réseau).
    pub partners_online: Option<(usize, usize)>,
    /// Partenaires sondés depuis le début de la panne du Nœud : sans cela,
    /// `partners_online` à `None` veut dire « pas encore connu ».
    pub partners_checked: bool,
    /// Partenaires du Nœud hébergeant les stripes de l'Utilisateur
    /// (catalogue de dispersion) ; erreur de lecture sinon.
    pub dispersal_partners: Option<Result<usize, String>>,
    /// Le Nœud n'a pas le bloc racine des fichiers (Nœud recréé sans
    /// restauration) : la racine ne lui est pas transmise.
    pub files_missing: bool,
    /// Le Nœud sert une version plus ancienne que la dernière validée
    /// (`protocols.historique-versions#retour-arriere`) : refusée.
    pub rollback: bool,
}

/// Retour arrière imposé par le Nœud : alerte.
pub const ROLLBACK_TEXT: &str = "Votre Nœud présente une version ANCIENNE de vos fichiers, sans trace de la plus récente que vous aviez validée : elle n'est pas adoptée. Contactez l'opérateur du Nœud ; vos modifications restent sur cet appareil.";

/// Fichiers introuvables chez le Nœud : conseil à l'Utilisateur.
pub const FILES_MISSING: &str = "Vos fichiers sont introuvables chez votre Nœud (Nœud recréé sans restauration ?). Demandez à son opérateur de le restaurer depuis sa phrase secrète, ou changez de Nœud (page « Changer de Nœud ») : vos fichiers y seront reconstruits depuis la parité.";

/// Demande de remontage du lecteur : `(lettre, réponse)`.
pub type RemountTx = std::sync::mpsc::Sender<(String, std::sync::mpsc::Sender<Result<(), String>>)>;

/// Contexte partagé par le dashboard et la surveillance.
pub struct Shared {
    pub config: Config,
    /// Nœuds sous identité temporaire du même réseau S3m trouvés sur le
    /// réseau local (`network.bootstrap#reseau-local`), recherchés en
    /// permanence.
    pub lan_to_configure: Mutex<Vec<crate::lan::FoundNode>>,
    /// Tous les Nœuds annoncés sur le réseau local (dernière recherche).
    pub lan_found: Mutex<Vec<crate::lan::FoundNode>>,
    /// Nœuds proposés : réseau local, même IP publique, 20 plus proches
    /// (`network.decouverte-noeuds`).
    pub proposed: Mutex<Vec<crate::lan::FoundNode>>,
    /// Adresses d'ouverture du tableau de bord sans jeton (navigateur lancé
    /// par S3m sous Linux et macOS).
    pub opener: Mutex<Option<crate::local_http::Opener>>,
    /// « Changer de Nœud » demandé (l'application redémarre sur l'assistant).
    pub change_node: std::sync::atomic::AtomicBool,
    /// Accès aux fichiers changé : l'identité redémarre seule (S3m).
    pub restart_identity: std::sync::atomic::AtomicBool,
    /// Session vers le Nœud de destination d'une migration en cours.
    pub move_session: Mutex<Option<(String, NodeSession)>>,
    /// Libération automatique (secondes, 0 : jamais), modifiable à chaud.
    pub free_after_s: Arc<std::sync::atomic::AtomicU64>,
    /// « Toujours libérer l'espace » (réglable à chaud).
    pub always_free: std::sync::atomic::AtomicBool,
    /// « Libérer l'espace seulement si le fichier existe en deux copies » (à chaud).
    pub free_dispersed_only: std::sync::atomic::AtomicBool,
    /// Runtime du démon (appels réseau depuis un fil hors runtime).
    pub runtime: tokio::runtime::Handle,
    /// Dernière libération automatique : `(instant, bilan)`.
    pub last_free: Arc<Mutex<Option<(u64, crate::folder_sync::Freed)>>>,
    /// Gardés sur cet appareil (chemins du lecteur), modifiable à chaud.
    pub keep_offline: Arc<Mutex<Vec<String>>>,
    /// Lettre courante du lecteur.
    pub mount_point: Mutex<Option<String>>,
    /// Remontage du lecteur sur une autre lettre : `(lettre, réponse)`.
    pub remount: Mutex<Option<RemountTx>>,
    pub pub_user: [u8; 32],
    pub session: NodeSession,
    pub keeper: tokio::sync::Mutex<GrantKeeper>,
    /// Lecture de secours (Nœud injoignable).
    pub rescue: Arc<crate::rescue::Rescue>,
    pub grant_expiry: Mutex<Option<u64>>,
    pub health: Mutex<Health>,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    pub drive: Option<Arc<Mutex<Drive>>>,
    pub scheduler: Arc<Mutex<Scheduler>>,
    pub drive_status: Mutex<DriveStatus>,
    /// Synchronisation suspendue (menu de la barre des tâches) : les
    /// modifications restent journalisées localement.
    pub paused: std::sync::atomic::AtomicBool,
    /// Modification massive retenue (rançongiciel ?) : rien ne part avant la
    /// décision de l'Utilisateur ([`Self::mass_approved`]).
    pub mass_change: std::sync::atomic::AtomicBool,
    /// Accord donné : vaut pour les éléments alors en attente, retenus dans
    /// [`Self::mass_ok`] jusqu'à leur envoi (Nœud absent : plus tard).
    pub mass_approved: std::sync::atomic::AtomicBool,
    pub mass_ok: Mutex<std::collections::HashSet<String>>,
    /// Éléments retenus pas encore signalés au Nœud (injoignable) ; 0 : rien
    /// à signaler.
    pub mass_unreported: std::sync::atomic::AtomicUsize,
    /// Éléments touchés récemment par cet appareil, et par les autres
    /// (`protocols.historique-versions#seuil`).
    pub mass_recent: Mutex<crate::mass_change::Recent>,
    pub mass_recent_remote: Mutex<crate::mass_change::Recent>,
    /// Modification retenue ici signalée au Nœud : l'espace est bloqué pour
    /// tous les appareils (`protocols.historique-versions#blocage`).
    pub held_freeze: std::sync::atomic::AtomicBool,
    /// Seuil de modification massive `(valeur, date)`, commun aux appareils
    /// par l'entrée User (`protocols.historique-versions#seuil`).
    pub mass_threshold: Mutex<(u32, u64)>,
    /// Historique des versions (`protocols.historique-versions`) : dernière
    /// lecture chez le Nœud.
    pub history: Mutex<Option<HistoryView>>,
    /// Dernières versions connues, gardées sur le disque
    /// ([`KNOWN_HISTORY_FILE`]) : affichées quand le Nœud est injoignable.
    pub history_known: Mutex<Option<HistoryView>>,
    /// Copies des blocs pas encore dispersés par le Nœud.
    pub unsent: Option<Arc<crate::unsent::Unsent>>,
    /// 2FA (`securite.incidents-compromissions#2fa`) : activation en cours
    /// `(secret, codes de secours)`, sans codes si le MFA est déjà actif ;
    /// état lu chez le Nœud : `security`.
    pub twofa_setup: Mutex<Option<(Vec<u8>, Vec<String>)>>,
    /// Stockage local (`deploiement.packaging#stockage-local`).
    pub local_storage: Mutex<crate::local_storage::State>,
    /// Audit de la dispersion (`securite.audit-dispersion`).
    pub audit: Mutex<crate::audit::State>,
    /// Audit demandé depuis le tableau de bord : commencé aussitôt.
    pub audit_wake: tokio::sync::Notify,
    /// Preuve de la phrase avant l'activation du 2FA
    /// (`securite.incidents-compromissions#preuve-phrase`).
    pub phrase_proof: Mutex<s3m_protocol::phrase_proof::State>,
    /// Affichages et vérifications de la phrase
    /// (`deploiement.packaging#historique-phrase`).
    pub phrase_history: Mutex<History>,
    pub security: Mutex<Option<crate::exchange::Security>>,
    /// Défis de clés de sécurité en cours.
    pub mfa: crate::mfa::Pending,
    /// Dernière connexion de chaque appareil vue par le Nœud (`PeerId` →).
    pub device_seen: Mutex<std::collections::HashMap<Vec<u8>, s3m_protocol::exchange::DeviceSeen>>,
    /// Remplaçant annoncé par le Nœud (pointeur de migration vérifié),
    /// jamais suivi sans l'accord de l'utilisateur ; `(proposition, vérifié le)`.
    pub migration_offer: Mutex<(crate::bootstrap::Migration, u64)>,
    /// Réveil de la surveillance (le Nœud vient de changer d'état).
    pub wake: tokio::sync::Notify,
    /// Synchronisation en cours.
    pub syncing: std::sync::atomic::AtomicBool,
    /// Synchronisation demandée par [`sync_now`] : la tâche qui tourne
    /// refera un tour (jamais une tâche par fichier).
    pub sync_requested: std::sync::atomic::AtomicBool,
    /// Tâche de [`sync_now`] en cours.
    pub sync_running: std::sync::atomic::AtomicBool,
    /// Une seule [`sync_drive`] à la fois (tâche de [`sync_now`] et
    /// surveillance) : deux envois d'avance simultanés enverraient chacun
    /// les mêmes fichiers.
    pub sync_gate: Mutex<()>,
    /// Copies en cours de l'Explorateur.
    pub uploads: crate::uploads::Uploads,
    /// Début de la synchronisation en cours (voir [`sync_since`]).
    pub sync_started_at: Mutex<u64>,
    /// Nettoyage chez le Nœud : en cours depuis, résultat du dernier.
    pub cleanup: Mutex<Cleanup>,
    /// Une opération garde l'espace local en attendant le réseau : le tableau
    /// de bord affiche son dernier état connu ([`page_status`]).
    pub drive_held: std::sync::atomic::AtomicBool,
    /// Dernier état calculé pour le tableau de bord.
    pub last_status: Mutex<Option<Value>>,
    /// Nœuds de secours prévus, cherchés pendant l'absence du Nœud hôte
    /// (`protocols.mesures-flux#connecteur`) : `(instant, node_id)`.
    pub rescue_planned: Mutex<(u64, Vec<[u8; 32]>)>,
    /// Partenaires interrogés pendant l'absence du Nœud hôte
    /// (`protocols.mesures-flux#joignabilite`).
    pub partner_watch: crate::partner_watch::Watch,
    pub user_entry: Mutex<UserEntryState>,
    pub attach: Mutex<AttachState>,
    /// Un seul calcul de la preuve d'identité à la fois.
    proof_lock: tokio::sync::Mutex<()>,
    /// Preuve d'identité en cours de calcul.
    pub proof_computing: std::sync::atomic::AtomicBool,
    /// Client DHT (si `dht_bootstrap`), pour relire l'entrée du Nœud.
    pub dht: std::sync::OnceLock<DhtClient>,
    /// Écriture d'urgence (`protocols.espace-secours`).
    pub emergency: Mutex<EmergencyStatus>,
    /// Canal Nœud ↔ Utilisateurs (`protocols.canal-noeud`).
    pub channel: Mutex<crate::channel::ChannelState>,
    /// Noms de l'identité et du Nœud (`deploiement.pseudos`) ; `names_known`
    /// : `names.json` existait, sinon les noms sont adoptés de l'entrée User.
    pub names: Mutex<crate::channel::Names>,
    /// Noms créés par le lecteur Linux et que Windows ne peut pas afficher.
    pub odd_names: Arc<crate::windows_names::Watch>,
    pub names_known: std::sync::atomic::AtomicBool,
    /// Appareils de l'identité (noms partagés par l'entrée User) et
    /// identifiant stable de celui-ci.
    pub devices: Mutex<Vec<s3m_protocol::entries::DeviceRec>>,
    pub device_id: [u8; 16],
    /// Dernière lecture de l'entrée du Nœud (0 : jamais).
    pub node_entry_read_at: Mutex<u64>,
    pub(crate) priv_user: [u8; 32],
    /// Phrase de récupération (dérivation des clés maîtresses de chaque
    /// version, `crypto.master-key-chain`).
    pub(crate) mnemonic: String,
    pub(crate) pub_node: [u8; 32],
    salt: Vec<u8>,
    /// Partages donnés et reçus (`protocols.partage`).
    pub shares: Arc<Mutex<crate::shares::ShareStore>>,
    /// Contacts (`contacts.json`).
    pub contacts: Mutex<crate::contacts::Contacts>,
    /// Clés des contacts (`cles-contacts.json`).
    pub contact_keys: Mutex<crate::contact_keys::ContactKeys>,
    /// API compatible S3 (`protocols.api-s3`).
    pub s3: crate::s3_api::S3Api,
    /// Un seul tour de partages à la fois : deux prendraient le même `seq`.
    pub share_turn: tokio::sync::Mutex<()>,
    /// Blocs réparés et fichiers illisibles (`repairs`).
    pub integrity: Mutex<crate::repairs::State>,
    /// Éléments encore à l'ancienne clé (`old_keys`).
    pub old_items: Mutex<Option<crate::old_keys::Counted>>,
    /// Client des Nœuds des propriétaires de partages reçus.
    pub share_client: Option<Arc<crate::exchange::BlockClient>>,
    /// Démarrage du Connecteur (instant Unix).
    pub started_at: u64,
    /// Tâches de fond, annulées par [`stop`].
    pub tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    /// Arrêts du lecteur, du dossier synchronisé et du tableau de bord.
    pub stoppers: Mutex<Vec<Box<dyn FnOnce() + Send>>>,
}

/// Copies locales des blocs pas encore dispersés.
fn unsent_status(sh: &Shared) -> Value {
    let Some(u) = &sh.unsent else { return Value::Null };
    let (n, bytes) = u.usage();
    let r = std::sync::atomic::Ordering::Relaxed;
    json!({
        "blocs pas encore protégés par le réseau": n,
        "taille de leur copie locale (octets)": bytes,
        "blocs renvoyés au Nœud qui les avait perdus": u.resent.load(r),
        "copies abandonnées faute de place": u.dropped.load(r),
        "_note": "Chaque bloc envoyé reste copié sur cet appareil jusqu'à ce que votre Nœud l'ait dispersé chez ses partenaires (dans la limite du budget hors ligne).",
    })
}

fn queue_status(sh: &Shared) -> Value {
    let c = &sh.config;
    // Modifications réelles : journal du lecteur / dossier synchronisé.
    if let Some(d) = &sh.drive {
        let d = d.lock().unwrap();
        return json!({
            "modifications en attente": d.pending(),
            "volume en attente (octets)": d.pending_bytes(),
            "budget hors ligne (octets)": c.q_max_bytes,
        });
    }
    let p = c.data_dir.join("write-queue.bin");
    match std::fs::read(&p) {
        Err(_) => {
            json!({ "modifications en attente": 0, "volume en attente (octets)": 0, "budget hors ligne (octets)": c.q_max_bytes })
        }
        Ok(b) => match WriteQueue::decode(&b, c.q_max_bytes) {
            Ok(q) => json!({
                "modifications en attente": q.mutations.len(),
                "volume en attente (octets)": q.used_bytes(),
                "budget hors ligne (octets)": c.q_max_bytes,
            }),
            Err(e) => json!({ "erreur": e.to_string() }),
        },
    }
}

/// État présenté par le dashboard Connecteur.
pub fn status(sh: &Shared) -> Value {
    let mut v = full_status(sh);
    mark_running(sh, &mut v);
    mark_mass_change(sh, &mut v);
    v
}

/// État pour le tableau de bord : jamais bloqué par une opération qui garde
/// l'espace local en attendant le réseau. Pendant celle-ci, dernier état
/// connu, avec les opérations en cours à jour.
pub fn page_status(sh: &Arc<Shared>) -> Value {
    use std::sync::atomic::Ordering::SeqCst;
    let known = || {
        let mut v = sh.last_status.lock().unwrap().clone()?;
        mark_running(sh, &mut v);
        mark_mass_change(sh, &mut v);
        Some(v)
    };
    if sh.drive_held.load(SeqCst) {
        if let Some(v) = known() {
            return v;
        }
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let s2 = sh.clone();
    let rt = tokio::runtime::Handle::try_current().ok();
    std::thread::spawn(move || {
        let _rt = rt.as_ref().map(|h| h.enter());
        let v = status(&s2);
        *s2.last_status.lock().unwrap() = Some(v.clone());
        let _ = tx.send(v);
    });
    // L'espace peut être pris pendant le calcul.
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(v) => return v,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if sh.drive_held.load(SeqCst) {
                    if let Some(v) = known() {
                        return v;
                    }
                }
            }
            Err(_) => return known().unwrap_or_else(|| json!({})),
        }
    }
}

/// Nettoyage chez le Nœud (« Nettoyer les blocs inutilisés »).
#[derive(Default, Clone)]
pub struct Cleanup {
    pub started_at: Option<u64>,
    /// `(fin, résultat ou erreur)`.
    pub last: Option<(u64, String)>,
}

const SYNCING: &str = "Synchronisation en cours";
const CLEANING: &str = "Nettoyage en cours";
const WAIT_SYNC: &str = "Indisponible pendant la synchronisation en cours";
const WAIT_CLEANUP: &str = "Indisponible pendant le nettoyage en cours";
const CLEANUP_NODE_DOWN: &str = "Votre Nœud est hors ligne : le nettoyage a besoin de lui.";

const MASS_BANNER: &str = "Beaucoup de fichiers modifiés ou supprimés : synchronisation bloquée";

/// Bandeau et boutons de la modification massive retenue, ou de l'espace
/// bloqué. Remis à jour même sur un état gardé ([`page_status`]) : la décision
/// de l'Utilisateur se voit aussitôt, sans attendre la synchronisation.
fn mark_mass_change(sh: &Shared, v: &mut Value) {
    // Texte, et modification retenue ici (pas une version déjà chez le Nœud).
    let alert = sh.session.space_guard().alert.map(|a| (space_frozen_text(sh, &a), a.suspect_root.is_empty()));
    let held = sh.mass_change.load(std::sync::atomic::Ordering::Relaxed);
    let mut all = banners(v);
    all.retain(|b| b["texte"] != MASS_BANNER);
    if let Some(text) = alert.as_ref().map(|a| a.0.clone()).or_else(|| held.then(|| MASS_CHANGE_TEXT.to_string())) {
        // Le plus urgent : en premier.
        all.insert(0, json!({
            "texte": MASS_BANNER,
            "détail": [text],
            "page": "fichiers",
            "bouton": "Valider ou restaurer",
            "montrer": "historique des versions",
            "action": "mass_change",
        }));
    }
    if let Some(o) = v.as_object_mut() {
        o.remove("bandeau");
        if !all.is_empty() {
            o.insert("bandeau".into(), Value::Array(all));
        }
    }
    let Some(forms) = v.pointer_mut("/historique des versions/_formulaires").and_then(Value::as_array_mut) else { return };
    forms.retain(|f| f["nom"] != "mass_change");
    // Un seul bloc : le message une fois, puis chaque choix et son effet.
    let discard = json!({ "nom": "discard_mass_change", "libellé": "Annuler ces changements", "style": "danger",
        "texte": "Les fichiers modifiés, supprimés ou déplacés sur cet appareil et pas encore envoyés reviennent à leur état d'avant. Les nouveaux fichiers restent.",
        "confirmer": "Annuler toutes les modifications, suppressions et déplacements pas encore envoyés de cet appareil ? Ces changements seront perdus." });
    let (title, text, choices) = match alert {
        Some((text, in_hold)) => {
            let mut c = vec![json!({ "nom": "approve_mass_change", "libellé": "C'est normal : valider",
                "texte": "Ces changements seront appliqués sur tous vos appareils." })];
            if held && in_hold {
                c.push(discard);
            }
            c.push(json!({ "nom": "lift_space_freeze", "libellé": "Ce n'était pas voulu : lever le blocage", "style": "secondary",
                "texte": if in_hold {
                    "Vos autres appareils reprennent leur synchronisation ; ces changements restent retenus sur l'appareil d'origine."
                } else {
                    "À faire après avoir restauré vos fichiers (Explorateur, Versions) et vérifié l'appareil d'origine. Ces changements ne sont pas validés."
                },
                "confirmer": "Lever le blocage sans valider la modification ?" }));
            ("Espace bloqué", text, c)
        }
        None if held => (
            "Synchronisation suspendue",
            MASS_CHANGE_TEXT.to_string(),
            vec![json!({ "nom": "resume_after_mass_change", "libellé": "C'est normal : reprendre",
                "texte": "Ces changements seront appliqués sur tous vos appareils." }), discard],
        ),
        None => return,
    };
    forms.insert(0, json!({ "nom": "mass_change", "titre": title, "texte": text, "décisions": choices }));
}

/// Début de la synchronisation en cours, demandée ou automatique.
pub fn sync_since(sh: &Shared) -> Option<u64> {
    use std::sync::atomic::Ordering::SeqCst;
    (sh.sync_running.load(SeqCst) || sh.syncing.load(SeqCst))
        .then(|| *sh.sync_started_at.lock().unwrap())
}

/// Boutons « Synchroniser maintenant » et « Nettoyer les blocs inutilisés »
/// grisés tant que l'une des deux opérations dure. Sous le bouton de celle
/// qui tourne : date du lancement et temps écoulé (`depuis`, tenus à jour par
/// la page) ; sous l'autre : ce qu'il faut attendre.
fn mark_running(sh: &Shared, v: &mut Value) {
    let sync = sync_since(sh).map(|at| (SYNCING, Some(at)));
    let cleanup = sh.cleanup.lock().unwrap().started_at.map(|at| (CLEANING, Some(at)));
    let down = match shown_health(sh) {
        (_, Some(why)) => Some((why, None)),
        (h, _) => (h.reachable == Some(false)).then_some((CLEANUP_NODE_DOWN, None)),
    };
    let Some(list) = v.get_mut("actions").and_then(|a| a.as_array_mut()) else { return };
    for a in list {
        let why = match a["nom"].as_str() {
            Some("sync_now") => sync.or(cleanup.map(|_| (WAIT_CLEANUP, None))),
            Some("release_old_versions") => cleanup.or(sync.map(|_| (WAIT_SYNC, None))).or(down),
            _ => continue,
        };
        let Some(o) = a.as_object_mut() else { continue };
        o.remove("désactivé");
        o.remove("depuis");
        if let Some((text, at)) = why {
            o.insert("désactivé".into(), json!(text));
            if let Some(at) = at {
                o.insert("depuis".into(), json!(at));
            }
        }
    }
}

fn full_status(sh: &Shared) -> Value {
    let mut v = status_base(sh);
    channel_status(sh, &mut v);
    node_move_page(sh, &mut v);
    attachment_key_page(sh, &mut v);
    crate::share_ops::status(sh, &mut v);
    {
        let n = sh.names.lock().unwrap().clone();
        let a = v.get_mut("actions").and_then(|a| a.as_array_mut()).expect("actions");
        a.push(json!({ "nom": "set_pseudo", "section": "utilisateur", "remplace": { "pseudo": "nom" }, "libellé": "Enregistrer le pseudo",
              "champs": ["pseudo"], "valeurs": { "pseudo": n.pseudo },
              "aide": { "pseudo": "Visible par vous seul, sur tous vos appareils (64 octets au plus) ; vide pour aucun pseudo" } }));
        a.push(json!({ "nom": "set_node_label", "section": "nœud rattaché", "remplace": { "nom": "nom" }, "libellé": "Enregistrer",
            "champs": ["nom"], "valeurs": { "nom": n.node_label },
            "aide": { "nom": "Remplace pour vous le nom choisi par l'opérateur ; l'empreinte reste toujours affichée" } }));
    }
    // Réglages affichés et modifiés dans leur section
    // (`deploiement.packaging#organisation`).
    {
        let mut access = crate::setup::access_form(&current_access(sh), &identity_dir(sh));
        if let Some(o) = access.as_object_mut() {
            o.remove("titre");
        }
        access["section"] = json!("accès aux fichiers");
        access["remplace"] = json!({ "accès": "accès choisi", "dossier": "dossier", "lettre": "lettre", "point de montage": "point de montage" });
        let extra = v.as_object_mut().and_then(|o| o.remove("_réglages de l'accès"));
        let storage = crate::local_storage::forms(sh);
        if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
            a.push(access);
            if let Some(Value::Array(x)) = extra {
                a.extend(x);
            }
            a.extend(storage);
            a.push(crate::audit::form(sh));
        }
    }
    if let Some((at, text)) = &sh.cleanup.lock().unwrap().last {
        v["dernier nettoyage"] = json!({ "terminé": format!("le {at}"), "résultat": text });
    }
    v["stockage local"] = crate::local_storage::status(sh);
    v["audit de la dispersion"] = crate::audit::status(sh);
    // Audit non fiable : prioritaire sur les autres bandeaux.
    if let Some(findings) = crate::audit::alert(sh) {
        let mut detail = findings;
        detail.push("Vos fichiers ne sont peut-être pas protégés comme prévu. Changez de Nœud (écran « Mon Nœud », « Changer de Nœud ») ; vos fichiers restent lisibles sur cet appareil et chez votre Nœud actuel.".into());
        v["bandeau"] = json!({
            "texte": "Votre Nœud ne disperse pas correctement vos fichiers",
            "détail": detail,
            "page": "noeud",
            "bouton": "Voir l'audit de la dispersion",
            "montrer": "audit de la dispersion",
        });
    }
    // Rien n'est échangé avec le Nœud tant que ce n'est pas fait.
    if sh.session.update_required() {
        let mut all = banners(&mut v);
        all.insert(0, json!({
            "texte": "Mise à jour de S3m nécessaire",
            "détail": ["Votre Nœud n'accepte plus cette version de S3m, trop ancienne. Installez la nouvelle version : votre phrase, vos fichiers et vos réglages sont conservés, et les modifications en attente seront envoyées ensuite."],
            "page": "accueil",
        }));
        v["bandeau"] = Value::Array(all);
    }
    v["santé"] = health_status(sh);
    contacts_status(sh, &mut v);
    crate::s3_api::status(sh, &mut v);
    if sh.drive.is_some() {
        v["historique des versions"] = history_status(sh);
        if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
            a.push(json!({ "nom": "set_mass_change_threshold", "section": "historique des versions",
                "remplace": { "seuil": "seuil de modification massive" }, "libellé": "Enregistrer le seuil",
                "champs": ["seuil"], "valeurs": { "seuil": mass_threshold(sh).to_string() }, "types": { "seuil": "number" },
                "libellés": { "seuil": "seuil de modification massive" },
                "aide": { "seuil": "Fichiers existants modifiés ou supprimés d'un coup à partir desquels l'espace est bloqué sur tous vos appareils (10 au moins ; réglage commun à vos appareils)" } }));
        }
    }
    if sh.drive.is_some() {
        if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
            // Ne touche jamais aux versions gardées (≠ « Purger tout
            // l'historique », protégée par le 2FA) : blocs que plus rien
            // n'utilise, ni la version actuelle ni l'historique.
            a.push(json!({ "nom": "release_old_versions", "titre": "Nettoyage chez le Nœud", "libellé": "Nettoyer les blocs inutilisés",
                "texte": "Rend au quota la place des blocs que plus rien n'utilise chez votre Nœud (ni vos fichiers actuels, ni les versions gardées de l'historique : rien de récupérable n'est perdu). Pour effacer aussi l'historique, c'est « Purger tout l'historique », protégé par le 2FA. Vos autres appareils doivent être à jour et ne rien envoyer pendant l'opération.",
                "champs": [],
                "confirmer": "Libérer chez le Nœud les blocs que ni la version actuelle ni l'historique n'utilisent ?\n\nVos autres appareils doivent être synchronisés et ne rien envoyer pendant l'opération : un envoi en cours pourrait perdre des blocs." }));
        }
    }
    if access_mode(&sh.config) == "dossier" {
        v["libération d'espace"] = free_status(sh);
        v["toujours sur cet appareil"] = keep_status(sh);
        let days = sh.free_after_s.load(std::sync::atomic::Ordering::Relaxed) / 86_400;
        if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
            a.push(json!({ "nom": "set_auto_free", "section": "libération d'espace",
                "remplace": { "après (jours)": "libération automatique" }, "libellé": "Enregistrer la libération automatique",
                "champs": ["après (jours)"], "types": { "après (jours)": "durée" }, "unités": { "après (jours)": "j" }, "libellés": { "après (jours)": "libération automatique après" },
                "valeurs": { "après (jours)": days },
                "aide": { "après (jours)": "Place libérée pour les fichiers ni ouverts ni téléchargés depuis ce nombre de jours (vérifié chaque heure) ; 0 : jamais" } }));
        }
    }
    let days = logs_dir(sh).map_or(LOG_DAYS, |l| log_days(&l));
    v["journal"] = journal_rows(sh);
    if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
        a.push(json!({ "nom": "set_log_retention", "section": "journal", "libellé": "Enregistrer",
            "champs": ["conservation (jours)"], "types": { "conservation (jours)": "durée" },
            "unités": { "conservation (jours)": "j" }, "libellés": { "conservation (jours)": "conservation" },
            "valeurs": { "conservation (jours)": days },
            "aide": { "conservation (jours)": "Les lignes plus anciennes sont retirées chaque jour (90 jours par défaut)" } }));
    }
    home_lists(sh, &mut v);
    security_status(sh, &mut v);
    if let Some(s) = keyring_status(&sh.config.seed_file) {
        v["trousseau du bureau"] = s;
    }
    phrase_status(sh, &mut v);
    let setup = onboarding(sh);
    v["résumé"] = connector_summary(&v);
    if let Some(m) = &setup {
        let steps = m["étapes"].as_array().cloned().unwrap_or_default();
        let done = steps.iter().filter(|s| s["état"] == "fait").count();
        let current = steps
            .iter()
            .find(|s| s["état"] != "fait")
            .map(|s| s["description"].clone())
            .unwrap_or(Value::Null);
        if let Some(cards) = v["résumé"].as_array_mut() {
            cards.insert(0, json!({ "libellé": "Mise en route", "valeur": format!("{done} étape(s) sur {}", steps.len() - 1),
                "détail": current, "état": "attention", "page": "accueil" }));
        }
        v["mise en route"] = m.clone();
    }
    // Titre (onglet du navigateur) : pseudo de l'identité s'il est saisi.
    let pseudo = sh.names.lock().unwrap().pseudo.clone();
    let web = access_mode(&sh.config) == "web";
    // Bas du menu (`deploiement.packaging#version`).
    v["logiciel"] = json!({ "version": crate::BUILD.version, "date de build": crate::BUILD.unix });
    v["titre"] = json!(match (pseudo.is_empty(), web) {
        (true, false) => "Connecteur S3m".to_string(),
        (false, false) => format!("Connecteur S3m — {pseudo}"),
        (true, true) => format!("Connecteur S3m {WEB_ONLY_SUFFIX}"),
        (false, true) => format!("Connecteur S3m — {pseudo} {WEB_ONLY_SUFFIX}"),
    });
    // Après les bandeaux de sécurité ; l'écran Messages a déjà son
    // encadré, avec « Tout marquer comme lu ».
    let unread = sh.channel.lock().unwrap().unread();
    if unread > 0 {
        let mut all = banners(&mut v);
        all.push(json!({
            "niveau": "info",
            "texte": unread_text(unread),
            "page": "messages",
            "sauf": "messages",
            "bouton": "Lire les messages",
        }));
        v["bandeau"] = Value::Array(all);
    }
    // `groupe` : entrée du menu ; ses écrans en sont les onglets. Les
    // réglages s'affichent et se modifient dans leur section (`section` de
    // chaque action) : aucun écran ne les regroupe.
    v["pages"] = json!([
        { "id": "accueil", "titre": "Accueil", "résumé": true,
          "sections": if setup.is_some() { json!(["mise en route", "favoris", "récents"]) } else { json!(["favoris", "récents"]) }, "actions": ["sync_now"] },
        { "id": "explorateur", "titre": "Mes fichiers", "groupe": "Fichiers", "cadre": "explorer.html", "sections": [], "actions": [] },
        { "id": "fichiers", "titre": "Synchronisation", "groupe": "Fichiers",
          "sections": ["accès aux fichiers", "historique des versions", "libération d'espace", "toujours sur cet appareil", "lecteur", "file d'écriture", "blocs pas encore dispersés", "dernier nettoyage"],
          "actions": ["sync_now", "release_old_versions"] },
        { "id": "partages", "titre": "Partages", "groupe": "Fichiers",
          "sections": [crate::share_ops::RENEWAL, "partages donnés", "partages reçus"], "actions": [] },
        { "id": "contacts", "titre": "Contacts", "groupe": "Fichiers", "sections": ["contacts", "mon identifiant"],
          "actions": [] },
        { "id": "api-s3", "titre": "API S3", "groupe": "Fichiers", "sections": [crate::s3_api::SECTION, crate::s3_api::BUCKETS, crate::s3_api::KEYS],
          "actions": [] },
        { "id": "noeud", "titre": "Mon Nœud", "groupe": "Mon Nœud",
          "sections": ["remplacement de mon nœud annoncé", "nœud rattaché", "audit de la dispersion", "clé d'annonce du nœud", "espace", "rattachement automatique", "nœuds à configurer sur le réseau local", "nœuds proposés"], "actions": ["admin_node"] },
        { "id": "messages", "titre": "Messages", "groupe": "Mon Nœud",
          "sections": ["remplacement de la clé d'alerte", "alerte du nœud", "messages du nœud", "écrire à mon nœud", "messages envoyés au nœud"],
          "actions": ["mark_all_read"] },
        { "id": "changer-noeud", "titre": "Changer de Nœud", "groupe": "Mon Nœud",
          "sections": ["migration", "nœuds de destination"],
          "actions": ["start_node_move", "cancel_node_move", "dismiss_node_move", "wait_node_move", "fresh_node_move"] },
        { "id": "urgence", "titre": "Écriture d'urgence", "groupe": "Mon Nœud",
          "sections": ["écriture d'urgence"], "actions": [] },
        { "id": "flux", "titre": "Flux et espace", "groupe": "Mon Nœud", "cadre": "flux.html?source=connector", "sections": [], "actions": [] },
        { "id": "securite", "titre": "Mon compte", "groupe": "Mon compte",
          "sections": ["opérations de sécurité en attente", "2FA à réactiver", "utilisateur", phrase_backup::SECTIONS_USER.0, phrase_backup::SECTIONS_USER.1, "trousseau du bureau", crate::old_keys::SECTION, "mes appareils", "sécurité renforcée (2FA)", "mes clés de sécurité", "clé d'attachement"], "actions": ["rotate_identity"], "titre des actions": "Identité compromise" },
        { "id": "stockage-local", "titre": "Stockage local", "groupe": "Mon compte", "sections": ["stockage local"], "actions": [] },
        { "id": "diagnostic", "titre": "État de santé", "groupe": "Système", "autres": true,
          "sections": ["santé", "incidents d'intégrité", "autorisation de secours", "annuaire (entrée User)", "configuration"], "actions": [] },
        { "id": "journal", "titre": "Journal", "groupe": "Système", "sections": ["journal"], "actions": [] }
    ]);
    simple_pages(sh, &mut v, setup.is_some());
    v
}

fn unread_text(n: usize) -> String {
    let s = if n > 1 { "s" } else { "" };
    format!("{n} message{s} de votre Nœud non lu{s}")
}

/// Favoris et éléments récents, sur l'accueil (`deploiement.packaging#favoris`).
fn home_lists(sh: &Shared, v: &mut Value) {
    let favs = crate::explorer::favorites(sh);
    if !favs.is_empty() {
        v["favoris"] = json!({ "_repliable": true, "_contenu": favs.iter().map(|f| json!({
            "nom": f.nom, "emplacement": f.chemin,
            "_explorer": crate::explorer::folder_of(&f.chemin, f.dossier),
            "_actions": [
                { "nom": "explorer_fav_rename", "libellé": "Renommer", "panneau": { "titre": "Renommer le favori",
                    "formulaires": [{ "nom": "explorer_fav_rename", "libellé": "Enregistrer", "champs": ["nom"],
                        "valeurs": { "nom": f.nom }, "fixes": { "chemin": f.chemin } }] } },
                { "nom": "explorer_fav_remove", "libellé": "Retirer", "style": "secondary", "valeurs": { "chemin": f.chemin } }
            ] })).collect::<Vec<_>>() });
    }
    let rec = crate::explorer::recents(sh);
    if !rec.is_empty() {
        v["récents"] = json!({ "_repliable": true, "_contenu": rec.iter().map(|r| json!({
            "nom": r.chemin.rsplit('/').next().unwrap_or(""), "emplacement": r.chemin,
            "action": r.action, "le": format!("le {}", r.le),
            "_explorer": crate::explorer::folder_of(&r.chemin, false) })).collect::<Vec<_>>() });
    }
}

/// Mode simple (`deploiement.packaging#modes`) : écrans essentiels (et
/// Messages s'il y en a), état en une phrase avec la conduite à tenir. Le
/// mode expert garde tous les écrans.
fn simple_pages(sh: &Shared, v: &mut Value, setup: bool) {
    let t = tray_view(sh);
    let (etat, faire) = match t.state {
        TrayState::Ok => ("🟢 Tout est à jour : vos fichiers sont protégés.".to_string(), "Rien à faire.".to_string()),
        TrayState::Syncing => (format!("🔵 {}", t.text), "Rien à faire : l'envoi se poursuit tout seul.".into()),
        TrayState::Starting => (format!("⚪ {}", t.text), "Patientez quelques instants.".into()),
        TrayState::Offline => (
            "🟠 Votre Nœud est hors ligne : vos modifications sont gardées sur cet ordinateur.".into(),
            "Rien à faire : l'envoi reprendra tout seul. Si cela dure plusieurs jours, contactez l'opérateur de votre Nœud.".into(),
        ),
        TrayState::Paused => (
            format!("⏸ {}", t.text),
            "Reprenez la synchronisation depuis l'icône S3m (barre des tâches).".into(),
        ),
        TrayState::Error => (format!("🔴 {}", t.text), "Suivez l'indication ci-dessus ; le mode expert donne les détails techniques.".into()),
    };
    let space = match sh.session.space() {
        Some((quota, used)) => json!(format!(
            "{} utilisés sur {} ({:.0} %)",
            human_bytes(used),
            human_bytes(quota),
            used as f64 * 100.0 / quota.max(1) as f64
        )),
        None => Value::Null,
    };
    v["en un coup d'œil"] = json!({
        "état": etat,
        "que faire": faire,
        "mon espace": space,
        "modifications en attente d'envoi": t.pending,
        "messages non lus de mon Nœud": t.unread_messages,
    });
    let mut accueil = vec![];
    if setup {
        accueil.push("mise en route");
    }
    // Décisions à prendre : en tête de l'accueil.
    if v.get("2FA à réactiver").is_some() {
        accueil.insert(0, "2FA à réactiver");
    }
    if v.get("remplacement de mon nœud annoncé").is_some() {
        accueil.insert(0, "remplacement de mon nœud annoncé");
    }
    for s in [crate::share_ops::RENEWAL].into_iter().chain(crate::rotation::SECTIONS) {
        if v.get(s).is_some() {
            accueil.insert(0, s);
        }
    }
    if v.get("opérations de sécurité en attente").is_some() {
        accueil.insert(0, "opérations de sécurité en attente");
    }
    if v.get("nouvelle clé d'alerte à vérifier").is_some() {
        accueil.insert(0, "nouvelle clé d'alerte à vérifier");
    }
    if v.pointer("/alerte du nœud/_formulaires").is_some() {
        accueil.insert(0, "alerte du nœud");
    }
    accueil.push("en un coup d'œil");
    accueil.push("favoris");
    accueil.push("récents");
    let mut pages = vec![
        json!({ "id": "accueil", "titre": "Accueil", "sections": accueil, "actions": ["sync_now"] }),
        json!({ "id": "explorateur", "titre": "Mes fichiers", "groupe": "Fichiers", "cadre": "explorer.html", "sections": [], "actions": [] }),
        json!({ "id": "fichiers", "titre": "Synchronisation", "groupe": "Fichiers",
                "sections": ["accès aux fichiers", "libération d'espace", "historique des versions"], "actions": ["sync_now"] }),
        json!({ "id": "partages", "titre": "Partages", "groupe": "Fichiers",
                "sections": [crate::share_ops::RENEWAL, "partages donnés", "partages reçus"], "actions": [] }),
        json!({ "id": "contacts", "titre": "Contacts", "groupe": "Fichiers",
                "sections": ["contacts", "mon identifiant"], "actions": [] }),
        json!({ "id": "noeud", "titre": "Mon Nœud", "groupe": "Mon Nœud",
                "sections": ["nœud rattaché", "espace", "audit de la dispersion"], "actions": [] }),
    ];
    let mut messages = vec!["messages du nœud", "écrire à mon nœud"];
    if v.pointer("/alerte du nœud/message").is_some_and(|m| !m.is_null()) {
        messages.insert(0, "alerte du nœud");
    }
    pages.push(json!({ "id": "messages", "titre": "Messages", "groupe": "Mon Nœud",
        "sections": messages, "actions": ["mark_all_read"] }));
    pages.extend([
        json!({ "id": "changer-noeud", "titre": "Changer de Nœud", "groupe": "Mon Nœud", "sections": ["migration", "nœuds de destination"],
                "actions": ["start_node_move", "cancel_node_move", "dismiss_node_move", "wait_node_move", "fresh_node_move"] }),
        json!({ "id": "compte", "titre": "Mon compte", "groupe": "Mon compte",
                "sections": ["opérations de sécurité en attente", "2FA à réactiver", "utilisateur", phrase_backup::SECTIONS_USER.0, phrase_backup::SECTIONS_USER.1, "trousseau du bureau", crate::old_keys::SECTION, "mes appareils", "sécurité renforcée (2FA)", "mes clés de sécurité", "clé d'attachement"],
                "actions": ["rotate_identity"], "titre des actions": "Identité compromise" }),
        json!({ "id": "stockage-local", "titre": "Stockage local", "groupe": "Mon compte", "sections": ["stockage local"], "actions": [] }),
    ]);
    v["pages simples"] = json!(pages);
}

/// Taille lisible (Kio, Mio, Gio, Tio).
pub(crate) fn human_bytes(n: u64) -> String {
    let units = ["o", "Kio", "Mio", "Gio", "Tio"];
    let mut x = n as f64;
    let mut i = 0;
    while x >= 1024.0 && i < units.len() - 1 {
        x /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} o")
    } else {
        format!("{x:.1} {}", units[i])
    }
}

/// Étapes d'une identité nouvelle avant de pouvoir l'utiliser pleinement ;
/// `None` une fois le Nœud joint et l'accès aux fichiers prêt.
fn onboarding(sh: &Shared) -> Option<Value> {
    let (h, blocked) = shown_health(sh);
    let a = sh.attach.lock().unwrap().clone();
    let ds = sh.drive_status.lock().unwrap().clone();
    let attached = attached(sh, &h);
    let computing = sh.proof_computing.load(std::sync::atomic::Ordering::SeqCst);
    let access = sh.drive.is_some();
    if attached && (ds.mounted || !access) {
        return None;
    }
    let step = |n: u32, label: &str, state: &str, detail: String| {
        json!({ "étape": n, "description": label, "état": state, "détail": detail })
    };
    let proof = if attached {
        "fait"
    } else if computing {
        "en cours"
    } else if sh.config.data_dir.join("vdf_proof.bin").exists() {
        "fait"
    } else {
        "à faire"
    };
    let (attach, attach_detail) = if attached {
        ("fait", "Votre Nœud a vérifié la preuve et vous a attribué un espace.".to_string())
    } else if computing {
        ("en attente", "Votre preuve d'identité est en cours de calcul. Votre Nœud en a besoin pour vous authentifier : la connexion se fera toute seule ensuite.".to_string())
    } else if let (false, Some(e)) = (a.in_progress, &a.last_error) {
        ("erreur", format!("Refusé : {e}. Nouvel essai automatique toutes les 10 minutes ; si le refus persiste, demandez à l'opérateur du Nœud d'accepter votre identité."))
    } else if blocked == Some(ATTACH_REFUSED) {
        ("erreur", ATTACH_REFUSED_HELP.to_string())
    } else if h.reachable == Some(false) {
        ("en attente", "Votre Nœud ne répond pas encore : nouvel essai automatique.".to_string())
    } else if proof == "fait" {
        ("en cours", "Votre Nœud vérifie la preuve puis vous attribue un espace (quelques secondes).".to_string())
    } else {
        ("à faire", "Après la preuve d'identité.".to_string())
    };
    let (files, files_detail) = if !access {
        ("à faire", "Aucun accès choisi : écran « Synchronisation ».".to_string())
    } else if ds.mounted {
        ("fait", match &ds.folder {
            Some(f) => format!("Dossier synchronisé {f}"),
            None if access_mode(&sh.config) == "web" => "Accès web : vos fichiers dans le tableau de bord (page Mes fichiers).".to_string(),
            None => format!("Lecteur {}", drive_letter(sh).unwrap_or_default()),
        })
    } else if let Some(e) = &ds.mount_error {
        ("erreur", e.clone())
    } else {
        ("en attente", "Ouvert dès que votre Nœud vous a authentifié.".to_string())
    };
    Some(json!({
        "_note": "Une nouvelle identité doit d'abord prouver qu'elle n'est pas créée en masse, puis être acceptée par votre Nœud. Vos fichiers deviennent accessibles ensuite ; cette section disparaît alors.",
        "étapes": [
            step(1, "Identité créée", "fait",
                "Votre phrase de récupération est le seul moyen de retrouver vos fichiers : gardez-la en lieu sûr.".into()),
            step(2, "Preuve d'identité", proof,
                "Calcul fait une seule fois par identité, sur cet appareil (1 à 2 min) : il empêche de créer des identités en masse.".into()),
            step(3, "Rattachement à votre Nœud", attach, attach_detail),
            step(4, "Accès à vos fichiers", files, files_detail),
            step(5, "Protection de vos fichiers", "continu",
                "Chaque fichier est chiffré sur cet appareil, gardé par votre Nœud puis dispersé chez ses partenaires dans les minutes qui suivent.".into()),
        ],
    }))
}

/// Connexion au Nœud suspendue à la preuve d'identité.
pub const AWAITING_PROOF: &str = "En attente de votre preuve d'identité";

/// Le Nœud répond, mais n'accepte pas cette identité.
pub const ATTACH_REFUSED: &str = "Rattachement refusé par votre Nœud";
const ATTACH_REFUSED_HELP: &str = "Votre Nœud répond mais refuse votre rattachement : demandez à son opérateur d'accepter votre identité.";

/// Message d'état du Nœud hors ligne : partenaires en ligne (lecture de
/// secours possible) ou hors réseau (seul le stockage local reste).
fn offline_message(h: &Health) -> Value {
    if h.reachable != Some(false) {
        return Value::Null;
    }
    match h.partners_online {
        Some((up, n)) if up > 0 && n > 0 => json!(format!(
            "Nœud hors ligne, Partenaires en ligne : {} %",
            up * 100 / n
        )),
        None if !h.partners_checked => json!("Nœud hors ligne, recherche des partenaires…"),
        _ => json!("Hors réseau, stockage local"),
    }
}

/// Indicateurs de la vue d'ensemble (`état` : ok, attention, probleme, neutre).
fn connector_summary(v: &Value) -> Value {
    let p = |path: &str| v.pointer(path).cloned().unwrap_or(Value::Null);
    let (node, node_state) = match p("/nœud rattaché/joignable") {
        Value::Bool(true) => ("en ligne", "ok"),
        Value::Bool(false) => ("hors ligne", "probleme"),
        _ if p("/connexion au nœud en attente") == json!(true) => ("connexion en attente", "neutre"),
        _ if p("/rattachement refusé") == json!(true) => ("rattachement refusé", "probleme"),
        _ => ("connexion en cours…", "neutre"),
    };
    let offline = p("/nœud rattaché/état");
    let pending = p("/lecteur/modifications en attente").as_u64().unwrap_or(0);
    let (sync, sync_state) = if !p("/lecteur/erreur de synchronisation").is_null() {
        ("erreur".to_string(), "probleme")
    } else if p("/lecteur/conflit (racine du Nœud)").as_bool() == Some(true) {
        ("conflit".to_string(), "probleme")
    } else if pending > 0 {
        (format!("{pending} en attente"), "attention")
    } else {
        ("à jour".to_string(), "ok")
    };
    let mount = p("/lecteur/point de montage");
    let folder = p("/lecteur/dossier synchronisé");
    let (drive, drive_state) = if let Some(f) = folder.as_str() {
        (format!("dossier {f}"), "ok")
    } else if p("/lecteur/monté").as_bool() == Some(true) {
        (format!("{} monté", mount.as_str().unwrap_or("")), "ok")
    } else if !p("/lecteur/erreur de montage").is_null() {
        ("erreur de montage".to_string(), "probleme")
    } else {
        ("non monté".to_string(), "neutre")
    };
    let queue = p("/file d'écriture/mutations en attente")
        .as_u64()
        .unwrap_or(0);
    let (space, space_state) = match (
        p("/espace/libre (octets, blocs)/0").as_u64(),
        p("/espace/% utilisé").as_f64(),
    ) {
        (Some(free), Some(pct)) => (
            format!("{} libres ({pct} % utilisé)", gib_text(free)),
            if pct >= 95.0 {
                "probleme"
            } else if pct >= 85.0 {
                "attention"
            } else {
                "ok"
            },
        ),
        _ => ("inconnu".to_string(), "neutre"),
    };
    let deposits = p("/écriture d'urgence/blocs déposés à libérer")
        .as_u64()
        .unwrap_or(0);
    let alert = p("/alerte du nœud/message");
    let unread = p("/alerte du nœud/acquittée").as_bool() == Some(false);
    let mut cards = vec![];
    let unread_messages = v
        .get("messages du nœud")
        .and_then(|x| x.as_array())
        .map_or(0, |a| a.iter().filter(|m| m["lu"] == json!(false)).count());
    if unread_messages > 0 {
        cards.push(
            json!({ "libellé": "Messages non lus", "valeur": unread_messages,
            "détail": "Messages de votre Nœud : ouvrez « Messages du Nœud »",
            "état": "attention", "page": "messages" }),
        );
    }
    if !p("/remplacement de la clé d'alerte/nouvelle clé").is_null() {
        cards.push(json!({ "libellé": "Clé d'alerte du Nœud", "valeur": "remplacement à accepter",
            "détail": "Votre Nœud demande à remplacer sa clé d'alerte : ouvrez « Messages du Nœud »",
            "état": "attention", "page": "messages" }));
    }
    if let Some(t) = alert.as_str() {
        cards.push(json!({ "libellé": "Alerte du Nœud", "valeur": t,
            "détail": "Votre Nœud signale une compromission : ouvrez « Messages du Nœud »",
            "état": if unread { "probleme" } else { "attention" }, "page": "messages" }));
    }
    let base = json!([
        { "libellé": "Espace", "valeur": space, "état": space_state, "page": "noeud" },
        { "libellé": "Écriture d'urgence",
          "valeur": if deposits > 0 { format!("{deposits} bloc(s) chez les partenaires") } else { "aucun dépôt".to_string() },
          "état": if deposits > 0 { "attention" } else { "ok" }, "page": "urgence" },
        { "libellé": "Mon Nœud", "valeur": node, "détail": offline, "état": node_state, "page": "noeud" },
        { "libellé": "Synchronisation", "valeur": sync, "état": sync_state, "page": "fichiers" },
        { "libellé": "Lecteur", "valeur": drive, "état": drive_state, "page": "fichiers" },
        { "libellé": "File d'écriture", "valeur": queue, "détail": "modifications hors ligne",
          "état": if queue == 0 { "ok" } else { "attention" }, "page": "fichiers" }
    ]);
    cards.extend(base.as_array().cloned().unwrap_or_default());
    Value::Array(cards)
}

/// Canal Nœud ↔ Utilisateurs : sections du dashboard.
/// Messages envoyés au Nœud dans les dernières 24 h (fenêtre glissante du
/// Nœud, `protocols.canal-noeud`) : `(restants, prochaine remise à zéro)`.
pub fn daily_quota(sent: &[(u64, String)], now: u64) -> (usize, Option<u64>) {
    use s3m_protocol::message::{DAY_S, POSTS_PER_DAY};
    let recent: Vec<u64> = sent
        .iter()
        .map(|(t, _)| *t)
        .filter(|t| t.saturating_add(DAY_S) > now)
        .collect();
    let left = POSTS_PER_DAY.saturating_sub(recent.len());
    (left, recent.iter().min().map(|t| t + DAY_S))
}

fn channel_status(sh: &Shared, v: &mut Value) {
    let now = (sh.clock)();
    let c = sh.channel.lock().unwrap();
    let (left, reset) = daily_quota(&c.sent, now);
    let quota_text = match reset {
        Some(_) => format!(
            "{left} message(s) sur {} encore possibles sur 24 h",
            s3m_protocol::message::POSTS_PER_DAY
        ),
        None => format!(
            "{} messages possibles sur 24 h",
            s3m_protocol::message::POSTS_PER_DAY
        ),
    };
    // Envoi différé de 5 s (annulable), zone vidée après l'envoi.
    let send_form = |titre: Option<&str>, libelle: &str| {
        let mut f = json!({ "nom": "send_node_message", "libellé": libelle,
            "champs": ["message"], "types": { "message": "texte" }, "différer": 5,
            "texte": quota_text,
            "aide": { "message": "Lu par l'opérateur de votre Nœud (4 096 octets au plus) ; chaque message occupe 4 Kio de votre quota pendant 30 jours" } });
        if let Some(t) = titre {
            f["titre"] = json!(t);
        }
        f
    };
    v["écrire à mon nœud"] = json!({
        "_contenu": {
            "messages restants sur 24 h": format!("{left} sur {}", s3m_protocol::message::POSTS_PER_DAY),
            "quota réinitialisé le": reset,
        },
        "_formulaires": [send_form(None, "Envoyer")],
    });
    // Décisions, présentées dans la fenêtre du message concerné et sur
    // l'accueil (`protocols.canal-noeud`).
    let ack_form = json!({ "nom": "acknowledge_alert", "libellé": "J'ai lu l'alerte", "champs": [] });
    let announce_forms = json!([
        { "nom": "accept_announce_replacement", "libellé": "Accepter la nouvelle clé", "champs": [],
          "confirmer": "Accepter la nouvelle clé d'alerte de votre Nœud ?\n\nFaites-le seulement si son opérateur vous a confirmé ce changement par un autre moyen (de vive voix, par téléphone…)." },
        { "nom": "refuse_announce_replacement", "libellé": "Refuser", "style": "secondary", "champs": [],
          "confirmer": "Refuser la nouvelle clé ? L'ancienne reste retenue ; votre Nœud devra refaire sa demande si elle était légitime." }
    ]);
    let announce_text = json!([
        "Votre Nœud (le serveur qui garde vos fichiers) possède une « clé d'alerte » : elle lui permet de vous prévenir de façon sûre s'il est un jour piraté. Son opérateur indique l'avoir perdue et vous en propose une nouvelle.",
        "✔ Acceptez si l'opérateur vous a confirmé ce changement par un autre moyen : de vive voix, par téléphone, ou par un message dont vous êtes sûr qu'il vient de lui.",
        "✖ Sinon, refusez : un pirate qui aurait pris le contrôle du Nœud pourrait faire cette même demande pour empêcher les vraies alertes de vous parvenir.",
        "Dans les deux cas, vos fichiers restent accessibles. Après un refus, votre Nœud devra refaire sa demande."
    ]);
    let announce_panel = c.pending_announce.map(|(k, _)| json!({
        "titre": "Nouvelle clé d'alerte de votre Nœud",
        "texte": announce_text,
        "contenu": {
            "empreinte de la nouvelle clé": s3m_protocol::pseudo::fingerprint(&k),
            "empreinte de la clé actuelle": c.announce.map(|a| s3m_protocol::pseudo::fingerprint(&a)),
            "_note": "Vous pouvez comparer l'empreinte de la nouvelle clé avec celle que l'opérateur vous communique.",
        },
        "formulaires": announce_forms,
    }));
    v["alerte du nœud"] = match &c.alert {
        None => json!({ "état": "aucune alerte" }),
        Some(a) => json!({
            "message": a.text, "émise le": a.timestamp, "acquittée": c.alert_acknowledged,
            "nœud de remplacement": a.successor.map(hex::encode),
            "conduite à tenir": if a.successor.is_some() {
                "Votre Nœud est compromis. Utilisez « Changer de Nœud » (page Mon Nœud) avec l'identifiant du Nœud de remplacement."
            } else {
                "Votre Nœud est compromis. Choisissez un autre Nœud avec « Changer de Nœud » (page Mon Nœud)."
            },
            "pointeur de migration": "ignoré (l'alerte l'emporte)",
        }),
    };
    v["messages du nœud"] = json!(c.received.iter().rev().map(|m| {
        let kind = if m.kind == s3m_protocol::message::Kind::Alert { "alerte" }
            else if m.announce_replacement.is_some() { "remplacement de la clé d'alerte" } else { "information" };
        let alert = m.kind == s3m_protocol::message::Kind::Alert;
        let mut reply_form = send_form(Some("Répondre"), "Envoyer la réponse");
        reply_form["libellés"] = json!({ "message": "réponse" });
        let mut forms = vec![];
        let mut texte = json!([]);
        // Alerte : « J'ai lu l'alerte » dans sa fenêtre ; remplacement de
        // clé en attente : la décision dans sa fenêtre.
        if alert && c.alert.is_some() && !c.alert_acknowledged {
            forms.push(ack_form.clone());
        }
        if m.announce_replacement.is_some() && c.pending_announce.is_some_and(|(_, s)| s == m.seq) {
            texte = announce_text.clone();
            forms.extend(announce_forms.as_array().cloned().unwrap_or_default());
        }
        let text = s3m_protocol::i18n::render_fr(&m.text);
        if text.starts_with("Sécurité : ") {
            forms.extend(cancel_forms(sh, &text));
        }
        forms.push(reply_form);
        let reply = json!({
            "titre": format!("Message de votre Nœud ({kind})"),
            "texte": texte,
            "contenu": { "reçu le": m.timestamp, "pour": if m.personal { "vous seul" } else { "tous les utilisateurs" } },
            "message": name_devices(sh, &text),
            "ouverture": { "nom": "mark_message_read", "valeurs": { "sorte": if alert { "alerte" } else { "info" }, "n°": m.seq } },
            "formulaires": forms,
        });
        json!({
            "sorte": kind,
            "pour": if m.personal { "vous seul" } else { "tous les utilisateurs" },
            "reçu le": m.timestamp,
            "lu": m.read,
            "_gras": !m.read,
            "_ouvrir": reply.clone(),
            "_actions": [{ "nom": "reply_node", "libellé": "Répondre", "panneau": reply }],
        })
    }).collect::<Vec<_>>());
    if let Some((k, seq)) = c.pending_announce {
        v["remplacement de la clé d'alerte"] = json!({
            "_contenu": {
                "nouvelle clé": s3m_protocol::pseudo::fingerprint(&k),
                "clé actuelle": c.announce.map(|a| s3m_protocol::pseudo::fingerprint(&a)),
                "message n°": seq,
                "à savoir": "Votre Nœud demande à remplacer la clé qui signe ses alertes de compromission (sa phrase d'annonce a été perdue). Acceptez seulement si son opérateur vous l'a confirmé par un autre moyen (téléphone, courriel…) : un pirate qui aurait volé l'identité du Nœud pourrait faire la même demande. Tant que vous n'acceptez pas, l'ancienne clé reste retenue.",
            },
            "_formulaires": announce_forms,
        });
    }
    // Mode simple : panneau sur l'accueil.
    if let Some(p) = &announce_panel {
        v["nouvelle clé d'alerte à vérifier"] = json!({
            "_contenu": { "à faire": "Votre Nœud propose une nouvelle clé d'alerte : lisez l'explication puis acceptez ou refusez." },
            "_formulaires": [{ "nom": "accept_announce_replacement", "libellé": "Lire et décider", "panneau": p }],
        });
    }
    if c.alert.is_some() && !c.alert_acknowledged {
        let a = v["alerte du nœud"].take();
        v["alerte du nœud"] = json!({ "_contenu": a, "_formulaires": [ack_form.clone()] });
    }
    v["messages envoyés au nœud"] = json!(c
        .sent
        .iter()
        .rev()
        .map(|(t, m)| json!({
        "envoyé le": t, "message": m }))
        .collect::<Vec<_>>());
    v["clé d'annonce du nœud"] = json!(c.announce.map(hex::encode));
    if let Some(a) = v.get_mut("actions").and_then(|a| a.as_array_mut()) {
        let unread = c.unread();
        if unread > 0 {
            a.push(json!({ "nom": "mark_all_read", "mise_en_avant": true,
                "titre": unread_text(unread),
                "texte": "Cliquez sur un message pour le lire, ou marquez-les tous comme lus.",
                "libellé": "Tout marquer comme lu", "style": "secondary", "champs": [] }));
        }
    }
}

/// Un tour du canal : épinglage de la clé d'annonce, lecture des messages
/// (Nœud joignable), alerte relue dans l'annuaire (Nœud injoignable, ou une
/// fois par jour) et republiée telle quelle.
/// Nom du Nœud (`deploiement.pseudos`), conservé s'il change.
fn set_node_name(sh: &Shared, name: Option<String>) {
    let changed = {
        let mut n = sh.names.lock().unwrap();
        let changed = n.node_name != name;
        n.node_name = name;
        changed
    };
    if changed {
        let _ = save_names(sh);
    }
}

/// Sessions des Nœuds hôtes : le Nœud rattaché, et le nouveau pendant une
/// migration.
fn host_sessions(sh: &Shared) -> Vec<([u8; 32], NodeSession, bool)> {
    let mut v = vec![(sh.pub_node, sh.session.clone(), true)];
    if let Some((_, s)) = sh.move_session.lock().unwrap().clone() {
        if let Some(n) = s.node_id().filter(|n| *n != sh.pub_node) {
            v.push((n, s, false));
        }
    }
    v
}

/// `GetUsage` sans historique à chaque Nœud hôte joignable ; un Nœud qui
/// ignore la requête (`Malformed`) n'est plus interrogé.
async fn poll_usage(sh: &Shared, main_reachable: bool) {
    use s3m_protocol::exchange::UsageSubject;
    let meter = sh.session.client().meter();
    for (node, s, main) in host_sessions(sh) {
        let k = hex::encode(node);
        if (main && !main_reachable) || meter.lock().unwrap().unsupported.contains(&k) {
            continue;
        }
        match s.get_usage(UsageSubject::Current).await {
            Ok(r) => {
                let now = (sh.clock)();
                meter.lock().unwrap().remember(&k, now, r);
            }
            Err(ExchangeError::Refused(Refusal::Malformed)) => {
                meter.lock().unwrap().unsupported.insert(k);
            }
            Err(_) => {}
        }
    }
}

/// Nœud hôte injoignable : ses partenaires sont interrogés par cet appareil ;
/// à son retour, son rapport fait foi (`protocols.mesures-flux#joignabilite`).
async fn watch_partners(sh: &Shared, main_reachable: bool) {
    if main_reachable {
        sh.partner_watch.lock().unwrap().clear();
        return;
    }
    let known = sh.session.client().meter().lock().unwrap().last_report(&hex::encode(sh.pub_node));
    let ids: Vec<[u8; 32]> = known.map(|(_, r)| r.partners.iter().map(|p| p.node_id).collect()).unwrap_or_default();
    crate::partner_watch::probe_all(sh.session.client(), sh.dht.get(), &ids, &sh.partner_watch).await;
}

/// Enregistre les mesures de l'appareil (toutes les 5 minutes) après
/// effacement de ce qui ne sert plus.
fn save_usage(sh: &Shared) {
    let now = (sh.clock)();
    let hosts: Vec<[u8; 32]> = host_sessions(sh).iter().map(|x| x.0).collect();
    let pending: std::collections::BTreeSet<String> =
        sh.emergency.lock().unwrap().not_taken.iter().map(|x| x.0.clone()).collect();
    let meter = sh.session.client().meter();
    let mut m = meter.lock().unwrap();
    m.prune(now, &hosts, &pending);
    if let Err(e) = m.save(&sh.config.data_dir) {
        eprintln!("{}", s3m_protocol::i18n::tr(&format!("enregistrement des mesures d'usage : {e}")));
    }
}

fn series_json(s: &s3m_protocol::exchange::UsageSeries) -> Value {
    json!({ "end_at": s.end_at, "values": s.values })
}

fn opt_series(s: &Option<s3m_protocol::exchange::UsageSeries>) -> Value {
    s.as_ref().map_or(Value::Null, series_json)
}

/// Écran « Flux et espace » du Connecteur (`deploiement.packaging#flux`) :
/// mesures de cet appareil et derniers rapports des Nœuds hôtes ; avec
/// `subject` (`{kind, id}`), l'historique de cet acteur est demandé au Nœud.
fn usage_view(sh: &Shared, v: &Value) -> Result<Value, String> {
    use s3m_protocol::exchange::{MigrationRole, UsageReport, UsageSubject};
    use s3m_protocol::usage::Series;
    let now = (sh.clock)();
    let meter = sh.session.client().meter();
    let hosts = host_sessions(sh);
    let main_up = sh.health.lock().unwrap().reachable == Some(true);
    // Historique demandé : un seul acteur, au Nœud qui le connaît.
    let subject = v.get("subject").filter(|x| !x.is_null()).and_then(|x| {
        let id = <[u8; 32]>::try_from(hex::decode(x.get("id")?.as_str()?).ok()?).ok()?;
        Some(match x.get("kind")?.as_str()? {
            "host" => (Some(id), UsageSubject::Host),
            "partner" => (None, UsageSubject::Partner(id)),
            "rescue" => (None, UsageSubject::Rescue(id)),
            _ => return None,
        })
    });
    let mut fresh: Option<([u8; 32], UsageReport)> = None;
    if let Some((target, subj)) = subject {
        let reports = meter.lock().unwrap().reports.clone();
        let knows = |n: &[u8; 32]| {
            let k = hex::encode(n);
            target.is_some_and(|t| t == *n)
                || reports.get(&k).is_some_and(|(_, r)| match subj {
                    UsageSubject::Partner(p) => r.partners.iter().any(|x| x.node_id == p),
                    UsageSubject::Rescue(p) => r.rescue.iter().any(|x| x.node_id == p),
                    _ => false,
                })
        };
        if let Some((n, s, _)) = hosts.iter().find(|(n, _, _)| knows(n)).or(hosts.first()) {
            if let Ok(r) = tokio::runtime::Handle::current().block_on(s.get_usage(subj)) {
                fresh = Some((*n, r));
            }
        }
    }
    let m = meter.lock().unwrap().clone();
    let names = sh.names.lock().unwrap().clone();
    let main_report = m.last_report(&hex::encode(sh.pub_node)).map(|x| x.1);
    let mut host_list = Vec::new();
    let mut node_rescue: Vec<s3m_protocol::exchange::RescueUsage> = Vec::new();
    for (node, s, main) in &hosts {
        let k = hex::encode(node);
        let cached = m.reports.get(&k);
        let reachable = if *main { main_up } else { cached.is_some_and(|(t, _)| now.saturating_sub(*t) <= 3 * MESSAGES_POLL_S) };
        let report = match &fresh {
            Some((n, r)) if n == node => Some((now, r.clone())),
            _ => m.last_report(&k),
        };
        // Sans rapport (Nœud injoignable ou d'une version antérieure) : le
        // dernier espace connu de la session, sinon rien de connu.
        let space = s.space().filter(|(quota, _)| *quota > 0);
        let known = report.is_some() || space.is_some();
        let known_at = report.as_ref().map(|x| x.0);
        let r = report.map(|x| x.1).unwrap_or_else(|| {
            let (quota, used) = space.unwrap_or((0, 0));
            UsageReport { used_blocks: used.div_ceil(65_536), quota_blocks: quota / 65_536, ..Default::default() }
        });
        if reachable {
            node_rescue.extend(r.rescue.iter().cloned());
        }
        let link_meter = if *main { m.clone() } else { s.client().meter().lock().unwrap().clone() };
        let link = link_meter.links.get(&k).cloned().unwrap_or_default();
        let partners: Vec<Value> = r
            .partners
            .iter()
            .map(|p| {
                let pk = hex::encode(p.node_id);
                let lat = m.partner_latency.get(&pk).copied().unwrap_or_default();
                let direct = m.partner_flow.get(&pk).cloned().unwrap_or_default();
                // Nœud hôte absent : seule la réponse obtenue par cet appareil
                // compte ; pas encore interrogé, « vérification… ».
                let up = if *main && !main_up { crate::partner_watch::reachable(&sh.partner_watch, &p.node_id) } else { Some(p.reachable) };
                json!({
                    "node_id": hex::encode(p.node_id), "name": p.name, "country": p.country,
                    "fingerprint": s3m_protocol::pseudo::fingerprint(&p.node_id),
                    "reachable": up == Some(true), "checking": up.is_none(),
                    "latency_ms": p.latency_ms,
                    "connector_latency_ms": lat.ms, "connector_latency_at": lat.at,
                    "fragments": p.fragments, "fragments_history": opt_series(&p.fragments_history),
                    "rate_up": p.rate_up, "rate_down": p.rate_down, "up_24h": p.up_24h, "down_24h": p.down_24h,
                    "up_history": opt_series(&p.up_history), "down_history": opt_series(&p.down_history),
                    "direct": {
                        "rate_up": direct.rate_up.get(now), "rate_down": direct.rate_down.get(now),
                        "up_24h": direct.up.total(now), "down_24h": direct.down.total(now),
                        "up": json!({ "end_at": direct.up.at(now).end_at, "values": direct.up.at(now).values }),
                        "down": json!({ "end_at": direct.down.at(now).end_at, "values": direct.down.at(now).values }),
                    },
                })
            })
            .collect();
        let name = if *main {
            [names.node_label.clone(), names.node_name.clone().unwrap_or_default()].into_iter().find(|x| !x.is_empty()).unwrap_or_default()
        } else {
            String::new()
        };
        let full = matches!(&subject, Some((Some(t), UsageSubject::Host)) if t == node);
        host_list.push(json!({
            "node_id": k, "name": name, "fingerprint": s3m_protocol::pseudo::fingerprint(node), "reachable": reachable, "supported": !m.unsupported.contains(&k),
            "known": known, "known_at": known_at,
            "maintenance": r.maintenance,
            "migration": match r.migration { MigrationRole::None => "none", MigrationRole::MovingOut => "moving_out", MigrationRole::MovingIn => "moving_in" },
            "used_blocks": r.used_blocks, "quota_blocks": r.quota_blocks,
            "dispersed_blocks": r.dispersed_blocks, "undispersed_blocks": r.undispersed_blocks,
            "used": opt_series(&r.used_history), "dispersed": opt_series(&r.dispersed_history),
            "link": {
                "latency_ms": link.latency.ms,
                "rate_up": link.flow.rate_up.get(now), "rate_down": link.flow.rate_down.get(now),
                "up_24h": link.flow.up.total(now), "down_24h": link.flow.down.total(now),
                "up": full.then(|| link.flow.up.at(now)).map_or(Value::Null, |s| json!({ "end_at": s.end_at, "values": s.values })),
                "down": full.then(|| link.flow.down.at(now)).map_or(Value::Null, |s| json!({ "end_at": s.end_at, "values": s.values })),
            },
            "partners": partners,
        }));
    }
    // Nœuds de secours : suivi local des blocs non repris, dépôts mesurés
    // ici, état et récupération selon le Nœud hôte.
    let local = sh.emergency.lock().unwrap().not_taken.clone();
    let mut ids: Vec<String> = local.iter().map(|x| x.0.clone()).collect();
    ids.extend(m.rescue_up.keys().cloned());
    ids.extend(node_rescue.iter().map(|r| hex::encode(r.node_id)));
    let planned: Vec<String> = sh.rescue_planned.lock().unwrap().1.iter().map(hex::encode).collect();
    ids.extend(planned.iter().cloned());
    ids.sort();
    ids.dedup();
    let rescue_subject = match &subject {
        Some((_, UsageSubject::Rescue(r))) => Some(hex::encode(r)),
        _ => None,
    };
    let rescue: Vec<Value> = ids
        .iter()
        .map(|k| {
            let l = local.iter().find(|x| &x.0 == k);
            let n = node_rescue.iter().find(|r| &hex::encode(r.node_id) == k);
            let up = m.rescue_up.get(k).cloned().unwrap_or_else(Series::volume);
            let full = rescue_subject.as_deref() == Some(k.as_str());
            let used = l.is_some() || n.is_some() || !up.is_zero(now);
            json!({
                "node_id": k,
                "planned": !used && planned.contains(k),
                "fingerprint": hex::decode(k).map(|b| s3m_protocol::pseudo::fingerprint(&b)).unwrap_or_default(),
                "fetching": n.is_some_and(|r| r.fetching),
                "pending_blocks": n.map(|r| r.pending_blocks).or(l.map(|x| x.2)).unwrap_or(0),
                "declared_bytes": l.map_or(0, |x| x.3),
                "up_24h": up.total(now),
                "down_24h": n.map_or(0, |r| r.down_24h),
                "up": if full { json!({ "end_at": up.at(now).end_at, "values": up.at(now).values }) } else { Value::Null },
                "down": n.map_or(Value::Null, |r| opt_series(&r.down_history)),
                "pending": n.map_or(Value::Null, |r| opt_series(&r.pending_history)),
            })
        })
        .collect();
    let q = queue_status(sh);
    let used = q.get("volume en attente (octets)").and_then(Value::as_u64).unwrap_or(0);
    let budget = sh.config.q_max_bytes;
    Ok(json!({
        "connector": {
            "pseudo": names.pseudo,
            "fingerprint": s3m_protocol::pseudo::fingerprint(&sh.pub_user),
            "ip": main_report.as_ref().map(|r| r.device_ip.clone()).unwrap_or_default(),
            "country": main_report.as_ref().map(|r| r.device_country.clone()).unwrap_or_default(),
            "online": main_up,
            "emergency": {
                "used": used, "available": budget.saturating_sub(used),
                "deposited": used > 0 && sh.drive.as_ref().is_some_and(|d| d.lock().unwrap().emergency_current()),
                "held": sh.mass_change.load(std::sync::atomic::Ordering::Relaxed),
            },
        },
        "hosts": host_list,
        "rescue": rescue,
    }))
}

/// Délai de relève des messages du Nœud, indépendant de la surveillance
/// (`protocols.canal-noeud`).
pub const MESSAGES_POLL_S: u64 = 30;

/// Relève les messages du Nœud (et son nom) ; conserve l'état s'il change.
async fn poll_messages(sh: &Shared) {
    let cur = sh.channel.lock().unwrap().cursor;
    if let Ok((list, node_name)) = sh.session.read_messages(cur.info, cur.alert).await {
        let fresh = {
            let mut c = sh.channel.lock().unwrap();
            c.signer = sh.session.node_signer();
            list.iter()
                .filter(|s| c.accept(s, Some(&sh.pub_user)))
                .count()
        };
        set_node_name(sh, node_name);
        if fresh > 0 {
            save_channel(sh);
        }
    }
}

async fn channel_tick(sh: &Shared, now: u64, reachable: bool) {
    use s3m_protocol::message::{alert_key, open_alert_entry, ALERT_POLL_S};
    let before = sh.channel.lock().unwrap().clone();
    sh.channel.lock().unwrap().pin(&sh.pub_node, None);
    let poll_due = {
        let c = sh.channel.lock().unwrap();
        !reachable || now >= c.alert_polled_at.saturating_add(ALERT_POLL_S)
    };
    let dht = sh.dht.get();
    // Entrée Node, au démarrage puis toutes les 10 minutes : clé d'annonce
    // à épingler, nom publié par l'opérateur.
    let entry_due = {
        let mut at = sh.node_entry_read_at.lock().unwrap();
        let due = *at == 0 || now >= at.saturating_add(NODE_ENTRY_READ_S);
        if due && dht.is_some() {
            *at = now;
        }
        due
    };
    if let (true, Some(client)) = (entry_due, dht) {
        if let Ok(Some(env)) = client.get(sh.pub_node.to_vec()).await {
            let ann = s3m_protocol::entries::node_entry_announce(&env);
            sh.channel.lock().unwrap().pin(&sh.pub_node, ann);
            // Nœud joignable : son nom arrive avec ses messages.
            if !reachable {
                set_node_name(sh, s3m_protocol::entries::node_entry_name(&env));
            }
        }
    }
    if let (true, Some(client)) = (poll_due, dht) {
        let announce = sh.channel.lock().unwrap().announce;
        if let Some(announce) = announce {
            if let Ok(Some(env)) = client.get(alert_key(&announce).to_vec()).await {
                if let Ok((k, alert)) = open_alert_entry(&env, now) {
                    sh.channel.lock().unwrap().accept_entry(&k, &alert, env);
                }
            }
        }
        sh.channel.lock().unwrap().alert_polled_at = now;
    }
    if reachable {
        poll_messages(sh).await;
    }
    let republish = sh.channel.lock().unwrap().republish_due(now);
    let announce = sh.channel.lock().unwrap().announce;
    if let (Some(env), Some(announce), Some(client)) = (republish, announce, dht) {
        if client.put(alert_key(&announce).to_vec(), env).await.is_ok() {
            sh.channel.lock().unwrap().alert_republished_at = now;
        }
    }
    if *sh.channel.lock().unwrap() != before {
        save_channel(sh);
    }
}

/// Actions du canal (fil bloquant du serveur du dashboard).
fn channel_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    match name {
        "send_node_message" => {
            let text = v
                .get("message")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .ok_or("message vide")?;
            tokio::runtime::Handle::current()
                .block_on(sh.session.post_message(text))
                .map_err(|e| match e {
                    ExchangeError::Refused(Refusal::RateLimited) => {
                        "10 messages par jour au plus : réessayez demain".to_string()
                    }
                    ExchangeError::Refused(Refusal::QuotaExceeded) => {
                        "quota plein : libérez de l'espace pour écrire à votre Nœud (chaque message occupe 4 Kio pendant 30 jours)".to_string()
                    }
                    e => format!("envoi impossible : {e}"),
                })?;
            sh.channel
                .lock()
                .unwrap()
                .sent
                .push(((sh.clock)(), text.to_string()));
            save_channel(sh);
            Ok(json!({ "ok": true, "message": "Message envoyé à votre Nœud" }))
        }
        "mark_message_read" => {
            let kind = match v.get("sorte").and_then(Value::as_str) {
                Some("alerte") => s3m_protocol::message::Kind::Alert,
                _ => s3m_protocol::message::Kind::Info,
            };
            let seq = v
                .get("n°")
                .and_then(Value::as_u64)
                .ok_or("numéro manquant")?;
            if sh.channel.lock().unwrap().mark_read(kind, seq) {
                save_channel(sh);
            }
            Ok(json!({ "ok": true, "message": "Message lu" }))
        }
        "mark_all_read" => {
            let n = sh.channel.lock().unwrap().mark_all_read();
            save_channel(sh);
            Ok(json!({ "ok": true, "message": format!("{n} message(s) marqué(s) lu(s)") }))
        }
        "accept_announce_replacement" | "refuse_announce_replacement" => {
            let accept = name == "accept_announce_replacement";
            let pending = sh.channel.lock().unwrap().pending_announce.is_some();
            if !pending {
                return Err("aucun remplacement de clé en attente".into());
            }
            sh.channel.lock().unwrap().decide_replacement(accept);
            save_channel(sh);
            Ok(json!({ "ok": true, "message": if accept {
                "Nouvelle clé d'alerte retenue"
            } else {
                "Remplacement refusé : l'ancienne clé d'alerte reste retenue"
            } }))
        }
        _ => {
            sh.channel.lock().unwrap().alert_acknowledged = true;
            save_channel(sh);
            Ok(json!({ "ok": true, "message": "Alerte acquittée" }))
        }
    }
}

fn status_base(sh: &Shared) -> Value {
    let now = (sh.clock)();
    let (h, blocked) = shown_health(sh);
    let names = sh.names.lock().unwrap().clone();
    json!({
        "titre": "Connecteur S3m",
        // En-tête : `null` tant que le Nœud n'a pas été sondé.
        "nœud en ligne": h.reachable,
        "connexion au nœud en attente": blocked == Some(AWAITING_PROOF),
        "rattachement refusé": blocked == Some(ATTACH_REFUSED),
        // Réseau du Connecteur (`network.reseaux#executables`).
        "Réseau": s3m_protocol::network::current().name(),
        "nœud rattaché": {
            "nom": names.node_display(&sh.pub_node),
            "nom publié par l'opérateur": names.node_name,
            "node_id": sh.config.node.node_id,
            "adresse configurée": sh.config.node.addr,
            "adresse utilisée": sh.session.node_addr().to_string(),
            "joignable": h.reachable,
            "état": blocked.map_or_else(|| offline_message(&h), |why| json!(why)),
            "dernier contact": h.last_contact,
            "indisponible depuis (s)": h.inactivity_detected_at.map(|t| now.saturating_sub(t)),
            "lectures de secours (blocs reconstruits)": sh.rescue.served.load(std::sync::atomic::Ordering::Relaxed),
            "dernière erreur de lecture de secours": sh.rescue.last_error.lock().unwrap().clone(),
            "dernière erreur": h.last_error,
        },
        "utilisateur": {
            "nom": s3m_protocol::pseudo::display(&[Some(names.pseudo.as_str())], &sh.pub_user),
            "empreinte": s3m_protocol::pseudo::fingerprint(&sh.pub_user),
            "user_id": hex::encode(sh.pub_user),
            "empreinte de cet appareil": s3m_protocol::pseudo::fingerprint(&sh.session.client().peer_id().to_bytes()),
            "phrase de récupération rangée": match s3m_protocol::vault::storage(&sh.config.seed_file) {
                s3m_protocol::vault::Storage::Plain => "⚠ fichier en clair sur cet ordinateur",
                s => s.label(),
            },
        },
        "autorisation de secours": { "expire le": *sh.grant_expiry.lock().unwrap() },
        "file d'écriture": queue_status(sh),
        "blocs pas encore dispersés": unsent_status(sh),
        "incidents d'intégrité": crate::repairs::status(sh),
        "lecteur": drive_status(sh),
        "espace": space_status(sh),
        "annuaire (entrée User)": user_entry_status(sh),
        "rattachement automatique": attach_status(sh),
        "configuration": {
            "budget hors ligne (octets)": sh.config.q_max_bytes,
            "intervalle de surveillance (s)": sh.config.watch_interval_s,
            "accès aux fichiers": access_label(access_mode(&sh.config)),
            // Selon le mode : lettre du lecteur, ou dossier synchronisé.
            "lecteur monté": (access_mode(&sh.config) == "lecteur").then(|| drive_letter(sh)).flatten(),
            "dossier synchronisé": (access_mode(&sh.config) == "dossier").then(|| folder_path(&sh.config).display().to_string()),
        },
        "accès aux fichiers": crate::setup::access_summary(&current_access(sh), &identity_dir(sh)),
        "_réglages de l'accès": [
                { "nom": "set_always_free", "section": "accès aux fichiers", "libellé": "Enregistrer la protection contre le vol", "expert": true,
                  "champs": ["toujours libérer l'espace"], "types": { "toujours libérer l'espace": "bool" },
                  // Périphérique ou Web : cochée, grisée et désactivée.
                  "valeurs": { "toujours libérer l'espace": access_mode(&sh.config) != "dossier" || sh.always_free.load(std::sync::atomic::Ordering::Relaxed) },
                  "inactifs": if access_mode(&sh.config) == "dossier" { json!({}) } else { json!({ "toujours libérer l'espace": ALWAYS_FREE_FOLDER_ONLY }) },
                  "aide": { "toujours libérer l'espace": "Ne garde aucun fichier lisible sur cet appareil une fois reçu par votre Nœud, ou déposé chez des Nœuds de secours s'il est hors ligne : un voleur de l'ordinateur ne trouve que des blocs chiffrés quand S3m n'est pas lancé. Chaque ouverture retélécharge le fichier ; hors connexion, seuls restent lisibles les éléments « gardés sur cet appareil » et les fichiers récents pas encore dispersés." } },
                { "nom": "set_free_dispersed_only", "section": "accès aux fichiers", "libellé": "Enregistrer la règle de libération", "expert": true,
                  "champs": [FREE_DISPERSED_ONLY], "types": { FREE_DISPERSED_ONLY: "bool" },
                  "valeurs": { FREE_DISPERSED_ONLY: sh.free_dispersed_only.load(std::sync::atomic::Ordering::Relaxed) },
                  "aide": { FREE_DISPERSED_ONLY: FREE_DISPERSED_ONLY_HELP } }],
        "écriture d'urgence": emergency_status(sh, now),
        "nœuds à configurer sur le réseau local": lan_to_configure_status(sh),
        "nœuds proposés": proposed_status(sh),
        "actions": [
            { "nom": "sync_now", "libellé": "Synchroniser maintenant", "champs": [] },
            { "nom": "admin_node", "titre": "Administrer mon Nœud à distance",
              "libellé": "Ouvrir son tableau de bord", "champs": ["code 2FA", "adresse d'administration", "phrase de passe"],
              "mfa": { "key": true },
              "types": { "phrase de passe": "secret" },
              "valeurs": { "adresse d'administration": crate::admin_client::suggested_admin_addr(&sh.config.data_dir.join(ADMIN_ADDR_FILE), &sh.config.node.addr) },
              // Vide : seulement avec la phrase de passe (vérifié à l'envoi).
              "formats": { "code 2FA": s3m_protocol::code_2fa::format(false, true) },
              "aide": { "code 2FA": "Code à 6 chiffres de votre application d'authentification",
                        "phrase de passe": "Seulement si le Nœud attend d'être déverrouillé (phrase rangée sous phrase de passe) : il démarre, puis reconnectez-vous avec le code 2FA",
                        "adresse d'administration": "IP et port du Nœud, préremplis avec la dernière adresse qui a fonctionné. Vide : son IP connue et le port 4003. L'identité du Nœud est toujours vérifiée." } },
            { "nom": "rotate_identity", "titre": "Ma phrase de récupération a été compromise",
              "libellé": "Changer d'identité", "style": "danger", "champs": ["je confirme", "code 2FA"], "types": { "je confirme": "bool" },
              "formats": { "code 2FA": s3m_protocol::code_2fa::format(true, true) },
              "aide": { "code 2FA": "Si le 2FA est activé : code de votre application (ou de secours), ou clé de sécurité. Sans 2FA : le changement prend effet dans 72 h, annulable." },
              "texte": "Une nouvelle phrase de récupération est créée et votre Nœud transfère votre compte (fichiers, quota, historique) à la nouvelle identité ; l'ancienne phrase ne donne plus accès à votre Nœud. Vos fichiers restent lisibles ; rechiffrez-les ensuite avec la nouvelle clé depuis l'Explorateur. Agissez vite : la personne qui détient l'ancienne phrase pourrait le faire avant vous.",
              "confirmer": "Changer d'identité maintenant ? Vous devrez noter la nouvelle phrase de 24 mots qui va s'afficher : l'ancienne ne servira plus." }
        ]
    })
}

/// Section « Trousseau du bureau » (Linux,
/// `deploiement.packaging#trousseau-linux`) : absente quand il n'y a rien à
/// proposer.
fn keyring_status(seed: &Path) -> Option<Value> {
    use s3m_protocol::vault::{automatic, storage, system_available, Storage};
    if automatic() {
        return None;
    }
    let (state, note, form) = match storage(seed) {
        Storage::System => (
            "✔ dans le trousseau",
            "S3m la lit à chaque démarrage. Si le trousseau est verrouillé, votre bureau en demande le mot de passe. Hors de votre session graphique (SSH, démarrage de l'ordinateur), S3m ne pourra pas la lire : remettez-la d'abord dans un fichier.",
            json!({ "nom": "phrase_plain", "libellé": "Remettre dans un fichier", "style": "secondary", "champs": [],
                "confirmer": "Remettre la phrase de récupération dans un fichier en clair ? Toute personne qui lit ce disque pourra accéder à vos fichiers." }),
        ),
        Storage::Plain if system_available() => (
            "⚠ fichier en clair sur cet ordinateur",
            "Le trousseau protège votre phrase de récupération si l'ordinateur, son disque ou une sauvegarde est volé. Il ne protège pas contre un programme malveillant lancé sous votre compte. Des traces du fichier effacé peuvent rester sur le disque.",
            json!({ "nom": "phrase_keyring", "libellé": "Ranger dans le trousseau", "champs": [],
                "confirmer": "Avez-vous noté vos 24 mots hors de cet ordinateur ? Le fichier sera effacé : si le trousseau est perdu ou réinitialisé, eux seuls redonnent accès à vos fichiers." }),
        ),
        _ => return None,
    };
    Some(json!({ "_contenu": { "phrase de récupération rangée": state }, "_note": note, "_formulaires": [form] }))
}

fn gib_text(b: u64) -> String {
    let g = b as f64 / (1u64 << 30) as f64;
    if g >= 10.0 {
        format!("{g:.0} Gio")
    } else {
        format!("{g:.1} Gio")
    }
}

/// Espace de l'Utilisateur chez son Nœud (`RootState`).
/// Unité d'allocation expliquée dans la section « Espace ».
pub const SPACE_UNIT_NOTE: &str = "L'espace se compte en blocs de 64 Kio : chaque fichier occupe un nombre entier de blocs, le dernier compté en entier même s'il n'est rempli qu'en partie. Les petits fichiers consomment donc plus que leur taille : un fichier de 1 Kio occupe 64 Kio (1 bloc), et 1 000 fichiers de 2 Kio occupent 62,5 Mio (1 000 blocs) au lieu d'environ 2 Mio.";

fn space_status(sh: &Shared) -> Value {
    match sh.session.space() {
        None => json!("non communiqué par le Nœud"),
        Some((quota, used)) => {
            let pct = (used as f64 * 1000.0 / quota.max(1) as f64).round() / 10.0;
            // Tailles et blocs de 64 Kio (`deploiement.packaging#unite-allocation`).
            let pair = |o: u64| json!([o, o.div_ceil(65_536)]);
            json!({
                "libre (octets, blocs)": pair(quota.saturating_sub(used)),
                "total (octets, blocs)": pair(quota),
                "utilisé (octets, blocs)": pair(used),
                "% utilisé": pct,
                "_note": SPACE_UNIT_NOTE,
            })
        }
    }
}

/// Écriture d'urgence vue du dashboard.
fn emergency_status(sh: &Shared, now: u64) -> Value {
    if !sh.config.emergency_write {
        return json!("désactivée");
    }
    let e = sh.emergency.lock().unwrap().clone();
    let (h, _) = shown_health(sh);
    let (pending, deposited) = match &sh.drive {
        Some(d) => {
            let d = d.lock().unwrap();
            (d.pending(), d.emergency_current())
        }
        None => (0, false),
    };
    let blocks: usize = e.deposits.iter().map(|(_, _, h)| h.len()).sum();
    let etat = if sh.mass_change.load(std::sync::atomic::Ordering::Relaxed) {
        "modification massive retenue : aucun dépôt avant votre décision".to_string()
    } else if deposited {
        "modifications déposées chez les partenaires de secours".to_string()
    } else if h.reachable == Some(false) && pending > 0 {
        let since = now.saturating_sub(h.inactivity_detected_at.unwrap_or(now));
        if since < EMERGENCY_DELAY_S {
            format!(
                "Nœud injoignable : dépôt dans {} s",
                EMERGENCY_DELAY_S - since
            )
        } else {
            "Nœud injoignable : dépôt en cours ou en échec".to_string()
        }
    } else if h.reachable == Some(false) {
        "Nœud injoignable : aucune modification en attente".to_string()
    } else if blocks > 0 {
        "Nœud revenu : libération des Nœuds de secours en cours".to_string()
    } else if h.reachable.is_none() {
        "inactive (joignabilité du Nœud en cours de vérification)".to_string()
    } else {
        "inactive (Nœud joignable)".to_string()
    };
    let partners: Vec<Value> = e
        .deposits
        .iter()
        .map(|(n, a, h)| json!({ "partenaire": n, "adresse": a, "blocs": h.len() }))
        .collect();
    json!({
        "état": etat,
        "partenaires de dispersion du Nœud (stripes de l'Utilisateur)": match &h.dispersal_partners {
            Some(Ok(n)) => json!(n),
            Some(Err(e)) => json!(format!("inconnu ({e})")),
            None => json!("lecture en cours…"),
        },
        "partenaires de dispersion en ligne": h.partners_online.map(|(up, n)| format!("{up}/{n}")),
        "partenaires de secours (n_secours)": sh.config.n_secours,
        "budget hors ligne (octets)": sh.config.q_max_bytes,
        "dernier dépôt": e.last_deposit_at,
        "dernière tentative": e.last_attempt,
        "séquence publiée": e.published_seq,
        "blocs déposés à libérer": blocks,
        "dépôts par Nœud de secours": partners,
        "blocs non repris par votre Nœud": not_taken_status(&e),
        "blocs libérés": e.released_blocks,
        "dernière réconciliation": e.reconciled_at,
        "erreur": e.last_error,
    })
}

fn drive_status(sh: &Shared) -> Value {
    let st = sh.drive_status.lock().unwrap().clone();
    let (pending, conflict, odd) = match &sh.drive {
        Some(d) => {
            let mut d = d.lock().unwrap();
            let odd = sh.odd_names.review(&mut d);
            (Some(d.pending()), d.conflict.map(hex::encode), odd)
        }
        None => (None, None, Vec::new()),
    };
    let odd = if odd.is_empty() { Value::Null } else { json!(odd) };
    json!({
        "point de montage": drive_letter(sh),
        "dossier synchronisé": st.folder,
        "monté": st.mounted,
        "erreur de montage": st.mount_error,
        "modifications en attente": pending,
        "synchronisations planifiées": sh.scheduler.lock().unwrap().pending_count(),
        "dernière synchronisation": st.last_sync,
        "erreur de synchronisation": st.last_sync_error,
        "conflit (racine du Nœud)": conflict,
        "copies de conflit (dernière résolution)": st.conflict_copies.clone(),
        "noms que Windows ne peut pas afficher": odd,
    })
}

fn user_entry_status(sh: &Shared) -> Value {
    if sh.config.dht_bootstrap.is_empty() {
        return json!("désactivé (dht_bootstrap vide)");
    }
    let s = sh.user_entry.lock().unwrap().clone();
    json!({
        "connecté à la DHT": s.dht_connected,
        "preuve VDF": if s.proof_ready { json!("prête") } else {
            json!(s.proof_error.clone().unwrap_or_else(|| "calcul en cours (≈ 1 min)".into())) },
        "racine publiée": s.published_root.map(hex::encode),
        "publiée le": s.published_at,
        "racine restaurée depuis la DHT": s.restored_from_dht,
        "erreur": s.last_error,
    })
}

/// Date du premier rattachement, conservée sur disque.
fn attached_at(dir: &Path, now: u64) -> u64 {
    let p = dir.join("attached_at");
    if let Some(t) = std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| s.trim().parse().ok())
    {
        return t;
    }
    let _ = std::fs::write(&p, now.to_string());
    now
}

/// Nœuds de l'annuaire vus en dernier (`dht_peers.json`), au plus 32.
const DHT_PEERS_FILE: &str = "dht_peers.json";

fn load_dht_peers(dir: &std::path::Path) -> Vec<Multiaddr> {
    std::fs::read(dir.join(DHT_PEERS_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<String>>(&b).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|a| a.parse().ok())
        .collect()
}

fn save_dht_peers(dir: &std::path::Path, peers: &[Multiaddr]) {
    if peers.is_empty() {
        return;
    }
    let mut list: Vec<String> = Vec::new();
    for a in peers.iter().map(|a| a.to_string()) {
        if !list.contains(&a) && list.len() < 32 {
            list.push(a);
        }
    }
    if let Ok(b) = serde_json::to_vec_pretty(&list) {
        let _ = std::fs::write(dir.join(DHT_PEERS_FILE), b);
    }
}

/// Reprend ce que les autres appareils ont publié : appareils, seuil de
/// modification massive, contacts (`deploiement.contacts#publication`).
fn adopt_published(sh: &Shared, p: &UserPlain) {
    adopt_devices(sh, &p.devices);
    if let Some(a) = p.attachments.iter().find(|a| a.node_id == sh.pub_node) {
        sh.session.adopt_node_keys(&a.node_keys);
    }
    adopt_mass_threshold(sh, (p.mass_change_threshold, p.mass_change_threshold_at));
    if let Err(e) = sh.phrase_history.lock().unwrap().adopt(&p.phrase_events) {
        journal_line(sh, &format!("historique de la phrase : {e}"));
    }
    let mut c = sh.contacts.lock().unwrap();
    if c.adopt(&p.contacts, (sh.clock)()) {
        if let Err(e) = c.save(&sh.config.data_dir) {
            journal_line(sh, &format!("contacts.json : {e}"));
        }
    }
}

/// Un tour de publication de l'entrée User (toutes les 30 s : une rafale de
/// modifications ne publie qu'une fois). `reread` : relit d'abord ce que les
/// autres appareils ont publié.
pub async fn publish_user_entry(
    sh: &Arc<Shared>,
    client: &DhtClient,
    proof: &s3m_core::vdf::VdfProof,
    salt: &[u8],
    since: u64,
    reread: bool,
) {
    let entry = if reread { read_user_entry(client, &sh.priv_user, &sh.pub_user).await } else { None };
    if let Some(p) = &entry {
        adopt_published(sh, p);
    }
    let root = match &sh.drive {
        Some(d) => Some(with_drive(d, |g| g.root()).await),
        None => None,
    };
    let (fs_root_hash, encryption_salt, key_version) = match root {
        Some(r) => (r.fs_root_hash, r.encryption_salt, r.key_version),
        None => ([0; 32], [0; 16], KEY_VERSION),
    };
    let inactivity = sh.health.lock().unwrap().inactivity_detected_at.unwrap_or(0);
    let names = sh.names.lock().unwrap().clone();
    let devices = sh.devices.lock().unwrap().clone();
    let contacts = sh.contacts.lock().unwrap().records();
    let threshold = *sh.mass_threshold.lock().unwrap();
    // Nœud jamais joint depuis cet appareil : la clé publiée par un autre.
    let node_keys = sh.session.node_keys().or_else(|| {
        let a = entry.as_ref()?.attachments.iter().find(|a| a.node_id == sh.pub_node)?;
        Some(a.node_keys.clone())
    });
    let plain = UserPlain {
        fs_root_hash,
        encryption_salt,
        key_version,
        attachments: vec![Attachment {
            node_id: sh.pub_node,
            salt: salt.to_vec(),
            node_keys: node_keys.unwrap_or_default(),
            timestamp: since,
            inactivity_detected_at: inactivity,
            node_label: names.node_label,
        }],
        pseudo: names.pseudo,
        devices,
        contacts,
        mass_change_threshold: threshold.0,
        mass_change_threshold_at: threshold.1,
        phrase_events: sh.phrase_history.lock().unwrap().events().to_vec(),
    };
    if entry.is_some_and(|e| crate::publish::lacks(&e, &plain)) {
        sh.user_entry.lock().unwrap().outdated = true;
    }
    let read = publish_if_changed(client, &sh.priv_user, &sh.pub_user, proof, &plain, &sh.user_entry, (sh.clock)()).await;
    if let Some(p) = read {
        adopt_published(sh, &p);
    }
}

/// Entrée DHT User : restauration de la racine, preuve VDF, publication à
/// chaque nouvelle racine.
fn spawn_user_entry(sh: Arc<Shared>, priv_user: [u8; 32], pub_node: [u8; 32], salt: Vec<u8>) {
    spawn_tracked(&sh.clone(), async move {
        // Noms (`network.bootstrap#noms`) : résolus une fois le client lancé,
        // sans retarder les adresses IP.
        let boot = s3m_protocol::boot_names::split(&sh.config.dht_bootstrap);
        for r in &boot.refused {
            journal_line(&sh, r);
        }
        let mut bootstrap: Vec<Multiaddr> = boot.direct.iter().filter_map(|a| a.parse().ok()).collect();
        // Nœuds vus lors des sessions précédentes : l'annuaire reste
        // joignable si le Nœud d'amorçage est hors ligne au démarrage.
        bootstrap.extend(load_dht_peers(&sh.config.data_dir));
        let config = DhtClientConfig {
            bootstrap,
            vdf: chiavdf_verifier(),
            clock: sh.clock.clone(),
        };
        let started = if boot.names.is_empty() {
            DhtClient::start(config).await
        } else {
            DhtClient::start_without_peers(config).await
        };
        let client = match started {
            Ok(c) => c,
            Err(e) => {
                sh.user_entry.lock().unwrap().last_error = Some(e.to_string());
                return;
            }
        };
        sh.user_entry.lock().unwrap().dht_connected = true;
        let _ = sh.dht.set(client.clone());
        if !boot.names.is_empty() {
            use crate::boot_names::{run, system_resolver, RETRY};
            let sh2 = sh.clone();
            let log = move |m: String| journal_line(&sh2, &m);
            spawn_tracked(&sh, run(client.clone(), boot.names, system_resolver(), RETRY, false, log));
            // L'entrée User est lue une seule fois, juste après : laisser aux
            // noms le temps d'aboutir si aucune adresse IP ne répond.
            for _ in 0..100 {
                if client.connected_peers().await.unwrap_or(0) > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        // Nouvel appareil : racine relue dans l'entrée User publiée.
        if let Some(plain) = read_user_entry(&client, &priv_user, &sh.pub_user).await {
            adopt_published(&sh, &plain);
            // Nouvel appareil : noms repris de l'entrée User.
            if !sh.names_known.load(std::sync::atomic::Ordering::SeqCst) {
                let label = plain
                    .attachments
                    .iter()
                    .find(|a| a.node_id == pub_node)
                    .map(|a| a.node_label.clone())
                    .unwrap_or_default();
                sh.names.lock().unwrap().adopt(&plain.pseudo, &label);
                if save_names(&sh).is_ok() {
                    sh.names_known
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
            if let Some(d) = &sh.drive {
                let root = Root {
                    fs_root_hash: plain.fs_root_hash,
                    encryption_salt: plain.encryption_salt,
                    key_version: plain.key_version,
                };
                let adopted = with_drive(d, move |g| g.adopt_root(root)).await;
                if adopted.unwrap_or(false) {
                    sh.user_entry.lock().unwrap().restored_from_dht = true;
                }
            }
        }
        let proof = match user_proof(&sh).await {
            Ok(p) => p,
            Err(e) => {
                sh.user_entry.lock().unwrap().proof_error = Some(e);
                return;
            }
        };
        sh.user_entry.lock().unwrap().proof_ready = true;
        let since = attached_at(&sh.config.data_dir, (sh.clock)());
        let mut round = 0u64;
        loop {
            // Appareils et contacts des autres : relus toutes les 5 minutes.
            round += 1;
            publish_user_entry(&sh, &client, &proof, &salt, since, round.is_multiple_of(10)).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
}

/// Surveillance puis synchronisation immédiates (menu, dashboard), même si
/// la synchronisation automatique est suspendue.
pub fn sync_now(sh: &Arc<Shared>) {
    use std::sync::atomic::Ordering::SeqCst;
    let sh = sh.clone();
    sh.scheduler.lock().unwrap().sync_now();
    // Une seule tâche à la fois : les demandes reçues pendant un tour (un
    // dossier importé en fait une par fichier) en font faire un de plus.
    // « Demandée » et « en cours » sont deux états distincts : la tâche
    // efface la demande au début de chaque tour, tout en restant en cours.
    sh.sync_requested.store(true, SeqCst);
    if !sh.syncing.load(SeqCst) && !sh.sync_running.load(SeqCst) {
        *sh.sync_started_at.lock().unwrap() = (sh.clock)();
    }
    if sh.sync_running.swap(true, SeqCst) {
        return;
    }
    spawn_tracked(&sh.clone(), async move {
        loop {
            while sh.sync_requested.swap(false, SeqCst) {
                watch_once(&sh).await;
                let s2 = sh.clone();
                let _ = tokio::task::spawn_blocking(move || sync_drive(&s2)).await;
            }
            sh.sync_running.store(false, SeqCst);
            // Demande arrivée entre le dernier tour et la fin : reprise ici,
            // sauf si une nouvelle tâche s'en charge déjà.
            if !sh.sync_requested.load(SeqCst) || sh.sync_running.swap(true, SeqCst) {
                break;
            }
        }
    });
}

/// Espace local depuis du code asynchrone : toujours hors des fils du
/// runtime. Une synchronisation garde l'espace en attendant le réseau ;
/// attendre l'espace sur un fil du runtime peut priver le réseau de fils
/// et tout bloquer.
pub async fn with_drive<R: Send + 'static>(
    d: &Arc<Mutex<Drive>>,
    f: impl FnOnce(&mut Drive) -> R + Send + 'static,
) -> R {
    let d = d.clone();
    tokio::task::spawn_blocking(move || f(&mut d.lock().unwrap()))
        .await
        .expect("tâche de l'espace local")
}

/// État résumé pour l'icône de la barre des tâches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayState {
    Starting,
    Ok,
    Syncing,
    Paused,
    Offline,
    Error,
}

/// Vue de l'état pour l'icône, l'infobulle et les notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayView {
    pub state: TrayState,
    pub text: String,
    pub pending: usize,
    pub conflict: bool,
    pub sync_error: Option<String>,
    pub reachable: Option<bool>,
    pub offline_since: Option<u64>,
    pub attached_quota: Option<u64>,
    pub attach_error: Option<String>,
    pub mounted: bool,
    pub mount_point: Option<String>,
    /// Messages du Nœud reçus depuis toujours, et le dernier ; non lus.
    pub messages_received: u64,
    pub unread_messages: usize,
    pub last_message: Option<String>,
    pub files_missing: bool,
    /// 2FA non activé (connu une fois le Nœud joint).
    pub twofa_missing: Option<bool>,
    /// Audit de la dispersion non fiable (`securite.audit-dispersion`).
    pub audit_alert: bool,
}

/// Page « Contacts » : liste, panneau d'édition, ajout.
fn contacts_status(sh: &Shared, v: &mut Value) {
    let list = sh.contacts.lock().unwrap().list.clone();
    let keys = sh.contact_keys.lock().unwrap().clone();
    v["contacts"] = json!(list
        .iter()
        .map(|c| {
            let fp = hex::decode(&c.user_id)
                .map(|b| s3m_protocol::pseudo::fingerprint(&b))
                .unwrap_or_default();
            let name = if c.pseudo.is_empty() { fp.clone() } else { c.pseudo.clone() };
            let (given, received) = crate::share_ops::shares_with(sh, &c.user_id);
            let code = if keys.code_of(&c.user_id).is_some() { "reçu" } else { "à demander pour l'inviter à un partage" };
            let panel = json!({
                "titre": format!("Contact {name}"),
                "contenu": { "pseudo": c.pseudo, "empreinte": fp, "identifiant": c.user_id, "code de contact": code,
                             "partagés avec lui": given, "reçus de lui": received },
                "formulaires": [
                    { "nom": "edit_contact", "titre": "Modifier", "libellé": "Enregistrer",
                      "champs": ["pseudo", "identifiant"],
                      "valeurs": { "pseudo": c.pseudo, "identifiant": c.user_id },
                      "fixes": { "ancien": c.user_id },
                      "aide": { "pseudo": "Visible par vous seul ; vide pour aucun",
                                "identifiant": "Collez ici son code de contact S3MC1:… pour pouvoir l'inviter ; vérifiez l'empreinte avec la personne" } },
                    { "nom": "delete_contact", "libellé": "Supprimer le contact", "style": "danger",
                      "champs": [], "fixes": { "identifiant": c.user_id },
                      "confirmer": "Supprimer ce contact ? Les partages déjà faits ne changent pas." }
                ],
            });
            json!({ "pseudo": if c.pseudo.is_empty() { Value::Null } else { json!(c.pseudo) },
                    "empreinte": fp, "identifiant": c.user_id, "code de contact": code,
                    "_ouvrir": panel.clone(),
                    "_actions": [{ "nom": "edit_contact", "libellé": "Éditer", "panneau": panel }] })
        })
        .collect::<Vec<_>>());
    // Mon code de contact, à communiquer pour qu'on m'ajoute.
    let me = hex::encode(sh.pub_user);
    let code = my_code(sh);
    v["mon identifiant"] = json!({
        "_contenu": {
            "identifiant": me,
            "empreinte": s3m_protocol::pseudo::fingerprint(&sh.pub_user),
            "QR code": { "_qr": code_qr_svgs(&code) },
        },
        "_formulaires": [{ "nom": "copy_my_id", "libellé": "Copier mon code de contact", "style": "secondary",
            "texte": "Communiquez votre code de contact (ou faites scanner le QR code à l'écran : il défile, une photo ne suffit pas) : on vous ajoute à ses contacts, puis on peut vous partager des fichiers. Vérifiez ensemble l'empreinte.",
            "champs": [] },
            { "nom": "save_my_qr", "libellé": "Enregistrer le QR code (GIF)", "style": "secondary",
              "texte": "Image animée à envoyer. Pour vous ajouter, la personne l'affiche sur un autre écran et la scanne avec S3m.",
              "champs": [] }],
    });
    let contacts = v["contacts"].take();
    v["contacts"] = json!({ "_contenu": contacts, "_formulaires": [{ "nom": "add_contact", "libellé": "Ajouter un contact",
        "panneau": { "titre": "Ajouter un contact", "formulaires": [{ "nom": "add_contact", "libellé": "Ajouter",
            "texte": "Le pseudo remplace l'identifiant dans S3m (partages) ; il n'est visible que par vous.",
            "champs": ["pseudo", "identifiant"], "scanner": "identifiant", "fixes": { "prévenir": true },
            "aide": { "pseudo": "Nom de votre choix, unique dans vos contacts ; facultatif",
                      "identifiant": "Code de contact S3MC1:… de la personne (page « Contacts » de son S3m, « Copier mon code de contact ») ; vérifiez ensemble l'empreinte" } }] } },
        // Export : fichier JSON téléchargé ; import : fichier choisi sur l'appareil.
        { "nom": "export_contacts", "libellé": "Exporter", "style": "secondary", "champs": [] },
        { "nom": "import_contacts", "libellé": "Importer", "style": "secondary", "champs": [],
          "fichier": "contacts", "accepte": ".json,application/json" }] });
}

fn text_of(v: &Value, k: &str) -> String {
    v.get(k)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Code de contact de cette identité.
fn my_code(sh: &Shared) -> String {
    s3m_protocol::contact_card::own_card(&sh.priv_user).map(|c| s3m_protocol::contact_card::text(&c)).unwrap_or_default()
}

/// QR code animé d'un code de contact (`protocols.partage#qr-anime`) : un seul
/// (125 × 125) ne se lisait que sur une image parfaite.
fn code_qrs(code: &str) -> Vec<qrcode::QrCode> {
    let qr = |t: String| qrcode::QrCode::with_error_correction_level(t.as_bytes(), qrcode::EcLevel::L).ok();
    s3m_protocol::contact_card::qr_parts(code).into_iter().filter_map(qr).collect()
}

fn code_qr_svgs(code: &str) -> Vec<String> {
    let svg = |c: qrcode::QrCode| c.render::<qrcode::render::svg::Color>().module_dimensions(1, 1).quiet_zone(true).build();
    code_qrs(code).into_iter().map(svg).collect()
}

/// Le même, en image GIF à transmettre (`protocols.partage#qr-image`).
fn code_qr_gif(code: &str) -> Result<Vec<u8>, gif::EncodingError> {
    /// Côté d'un point, et marge blanche en points.
    const PX: usize = 10;
    const QUIET: usize = 4;
    let qrs = code_qrs(code);
    let side = (qrs.first().map_or(0, |q| q.width()) + 2 * QUIET) * PX;
    let size = u16::try_from(side).expect("petit QR code");
    let mut out = Vec::new();
    let mut e = gif::Encoder::new(&mut out, size, size, &[255, 255, 255, 0, 0, 0])?;
    e.set_repeat(gif::Repeat::Infinite)?;
    for q in &qrs {
        let (w, points) = (q.width(), q.to_colors());
        let dark = |i: usize| {
            let (x, y) = ((i % side / PX).checked_sub(QUIET)?, (i / side / PX).checked_sub(QUIET)?);
            (x < w && y < w && points[y * w + x] == qrcode::Color::Dark).then_some(())
        };
        let buffer = (0..side * side).map(|i| u8::from(dark(i).is_some())).collect::<Vec<u8>>().into();
        // 25 centièmes de seconde, comme à l'écran.
        e.write_frame(&gif::Frame { width: size, height: size, delay: 25, buffer, ..Default::default() })?;
    }
    drop(e);
    Ok(out)
}

/// QR code (SVG) d'un texte.
fn qr_svg(text: &str) -> String {
    match qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M) {
        Ok(c) => c
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(180, 180)
            .quiet_zone(true)
            .build(),
        Err(_) => String::new(),
    }
}

/// Ajout, modification et suppression de contacts.
pub fn contact_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    let text = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    if name == "copy_my_id" {
        let me = my_code(sh);
        return Ok(
            json!({ "ok": true, "message": "Code de contact affiché", "révéler": {
            "titre": "Mon code de contact S3m",
            "texte": [format!("Empreinte à vérifier ensemble : {}", s3m_protocol::pseudo::fingerprint(&sh.pub_user)),
                      "La personne l'ajoute dans S3m, page Contacts, « Ajouter un contact ».".to_string()],
            "à copier": me } }),
        );
    }
    if name == "save_my_qr" {
        let gif = code_qr_gif(&my_code(sh)).map_err(|e| e.to_string())?;
        return Ok(json!({ "ok": true, "message": "QR code enregistré",
            "télécharger": { "nom": "mon-contact-s3m.gif", "hex": hex::encode(gif), "type": "image/gif" } }));
    }
    let now = (sh.clock)();
    let mut c = sh.contacts.lock().unwrap();
    if name == "export_contacts" {
        let text = c.export(&sh.contact_keys.lock().unwrap());
        let dir = text_of(v, "dossier");
        if dir.is_empty() {
            return Ok(
                json!({ "ok": true, "message": format!("{} contact(s) exporté(s)", c.list.len()),
                "télécharger": { "nom": "contacts-s3m.json", "contenu": text, "type": "application/json" } }),
            );
        }
        let path = Path::new(&dir).join("contacts-s3m.json");
        std::fs::write(&path, text).map_err(|e| format!("{} : {e}", path.display()))?;
        return Ok(
            json!({ "ok": true, "message": format!("{} contact(s) exporté(s) dans {}", c.list.len(), path.display()) }),
        );
    }
    if name == "import_contacts" {
        let raw = text_of(v, "contacts");
        let content = if raw.starts_with('{') || raw.starts_with('[') {
            raw
        } else {
            std::fs::read_to_string(raw.trim_matches('"'))
                .map_err(|e| format!("fichier illisible : {e}"))?
        };
        let other = crate::contacts::Contacts::parse(&content)?;
        let (added, skipped) = c.merge(&other, now);
        c.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
        for code in crate::contact_keys::codes_in(&content) {
            let _ = crate::contact_keys::learn(sh, &code);
        }
        return Ok(
            json!({ "ok": true, "message": format!("{added} contact(s) ajouté(s), {skipped} ignoré(s)") }),
        );
    }
    // Code de contact, ou identifiant seul (code à demander plus tard).
    let (id, code) = crate::contact_keys::read_input(&text("identifiant"))?;
    if let Some(code) = &code {
        sh.contact_keys.lock().unwrap().check(code)?;
    }
    let msg = match name {
        "add_contact" if code.is_some() && c.list.iter().any(|x| x.user_id == id) => {
            // Contact connu par son seul identifiant : son code le complète.
            let pseudo = c.pseudo_of(&id).unwrap_or_else(|| text("pseudo"));
            c.upsert(Some(&id), &pseudo, &id, now)?;
            "Code de contact ajouté"
        }
        "add_contact" => {
            let mut next = c.clone();
            next.upsert(None, &text("pseudo"), &id, now)?;
            // Identifiant seul, saisi dans la page : confirmation d'abord
            // (`deploiement.contacts#identifiant-seul`).
            let known = || sh.contact_keys.lock().unwrap().code_of(&id.to_lowercase()).is_some();
            if v["prévenir"] == true && code.is_none() && !known() {
                return Ok(json!({ "ok": true, "à confirmer": {
                    "texte": "Ceci est un identifiant, pas un code de contact. Vous ne pourrez rien partager avec cette personne tant que vous n'aurez pas son code.",
                    "oui": "Ajouter quand même", "valeurs": { "prévenir": false } } }));
            }
            *c = next;
            "Contact ajouté"
        }
        "edit_contact" => {
            c.upsert(Some(&text("ancien")), &text("pseudo"), &id, now)?;
            "Contact modifié"
        }
        _ => {
            if !c.remove(&id, now) {
                return Err("contact introuvable".into());
            }
            let mut k = sh.contact_keys.lock().unwrap();
            k.forget(&id);
            k.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
            "Contact supprimé"
        }
    };
    c.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
    if let Some(code) = &code {
        crate::contact_keys::learn(sh, code)?;
    }
    Ok(json!({ "ok": true, "message": msg }))
}

/// État de santé du Connecteur (Diagnostic) : chaque point dit ce qui va
/// et, sinon, depuis quand et pourquoi.
pub fn health_status(sh: &Shared) -> Value {
    use std::sync::atomic::Ordering::Relaxed;
    let now = (sh.clock)();
    let view = tray_view(sh);
    let (h, _) = shown_health(sh);
    let ds = sh.drive_status.lock().unwrap().clone();
    let a = sh.attach.lock().unwrap().clone();
    let (received, broken) = {
        let s = sh.shares.lock().unwrap();
        let broken = s
            .received
            .iter()
            .filter(|r| r.warning.is_some() || (r.pointer.is_none() && r.last_error.is_some()))
            .count();
        (s.received.len(), broken)
    };
    let given_errors = sh
        .shares
        .lock()
        .unwrap()
        .given
        .iter()
        .filter(|g| g.last_error.is_some())
        .count();
    json!({
        "état général": view.text,
        "nœud": {
            "joignable": h.reachable,
            "dernier contact": h.last_contact,
            "injoignable depuis le": h.inactivity_detected_at,
            "dernière erreur": h.last_error,
        },
        "synchronisation": {
            "dernière synchronisation réussie": ds.last_sync,
            "dernière erreur": ds.last_sync_error,
            "modifications en attente": view.pending,
            "suspendue": sh.paused.load(Relaxed),
            "conflit": view.conflict,
        },
        "accès aux fichiers": {
            "mode": access_label(access_mode(&sh.config)),
            "connecté": ds.mounted,
            "emplacement": ds.folder.clone().or_else(|| view.mount_point.clone()),
            "erreur": ds.mount_error,
        },
        "rattachement": {
            "en cours": a.in_progress,
            "quota accordé (octets)": a.attached_quota,
            "dernière erreur": a.last_error,
        },
        "annuaire": if sh.dht.get().is_some() { "connecté" } else { "pas encore connecté" },
        "partages": {
            "reçus": received,
            "reçus jamais lus (annuaire)": broken,
            "donnés en erreur": given_errors,
        },
        "messages non lus": view.unread_messages,
        "incidents d'intégrité": sh.integrity.lock().unwrap().count(),
        "processus": {
            "version": crate::BUILD.version,
            "date de build": crate::BUILD.unix,
            "démarré le": sh.started_at,
            "en marche depuis (min)": now.saturating_sub(sh.started_at) / 60,
        },
    })
}

/// Journal de S3m (`logs\s3m.log` du dossier de l'application), le plus
/// récent d'abord ; vide pour `s3m-connector` lancé seul.
/// Conservation par défaut du journal (jours).
pub const LOG_DAYS: u64 = 90;

/// Conservation du journal de S3m (`logs/conservation-jours`), en jours.
pub fn log_days(logs: &Path) -> u64 {
    std::fs::read_to_string(logs.join("conservation-jours"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(LOG_DAYS)
}

/// Purge d'un journal `<instant> <texte>` : lignes plus anciennes que
/// `days` jours retirées (remplacement atomique). Rend leur nombre.
pub fn purge_log(path: &Path, days: u64, now: u64) -> std::io::Result<usize> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Ok(0);
    };
    let limit = now.saturating_sub(days.saturating_mul(86_400));
    let mut dropped = 0;
    let kept: Vec<&str> = text
        .lines()
        .filter(|l| {
            let old = l
                .split_once(' ')
                .and_then(|(t, _)| t.parse::<u64>().ok())
                .is_some_and(|t| t < limit);
            if old {
                dropped += 1;
            }
            !old
        })
        .collect();
    if dropped > 0 {
        let tmp = path.with_extension("log.tmp");
        std::fs::write(&tmp, kept.join("\n") + "\n")?;
        std::fs::rename(tmp, path)?;
    }
    Ok(dropped)
}

/// Dossier des journaux de S3m.
fn logs_dir(sh: &Shared) -> Option<std::path::PathBuf> {
    let src = sh.config.source.as_deref()?;
    let dir = src.parent()?;
    let base = match identity_number(src) {
        Some(_) => dir.parent().and_then(Path::parent).unwrap_or(dir),
        None => dir,
    };
    Some(base.join("logs"))
}

/// Ligne du moteur : console dans la langue choisie et, lancé par `S3m`,
/// journal `s3m.log` en anglais (`deploiement.packaging#journal`).
fn journal_line(sh: &Shared, msg: &str) {
    use std::io::Write;
    eprintln!("{}", s3m_protocol::i18n::tr(msg));
    let Some(f) = logs_dir(sh).map(|d| d.join("s3m.log")) else { return };
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(f) {
        let _ = writeln!(f, "{} {}", (sh.clock)(), s3m_protocol::i18n::english(msg));
    }
}

/// Règle la conservation du journal de S3m et purge aussitôt.
fn set_log_retention(sh: &Shared, v: &Value) -> Result<Value, String> {
    let days = v
        .get("conservation (jours)")
        .and_then(crate::share_ops::parse_days)
        .filter(|d| *d > 0)
        .ok_or("durée invalide (au moins 1 jour)")?;
    let logs = logs_dir(sh).ok_or("journal de S3m introuvable")?;
    std::fs::write(logs.join("conservation-jours"), days.to_string()).map_err(|e| e.to_string())?;
    let n = purge_log(&logs.join("s3m.log"), days, (sh.clock)()).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "message": format!("Journal conservé {days} jours ; {n} ligne(s) plus ancienne(s) retirée(s)") }))
}

fn journal_rows(sh: &Shared) -> Value {
    let Some(src) = sh.config.source.as_deref() else {
        return json!([]);
    };
    let Some(dir) = src.parent() else {
        return json!([]);
    };
    let base = match identity_number(src) {
        Some(_) => dir.parent().and_then(Path::parent).unwrap_or(dir),
        None => dir,
    };
    let Ok(text) = std::fs::read_to_string(base.join("logs").join("s3m.log")) else {
        return json!([]);
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(500);
    json!(lines[start..]
        .iter()
        .rev()
        .map(|l| match l.split_once(' ') {
            Some((t, m)) if t.parse::<u64>().is_ok() =>
                json!({ "date": t.parse::<u64>().unwrap_or(0), "événement": m }),
            _ => json!({ "date": Value::Null, "événement": l }),
        })
        .collect::<Vec<_>>())
}

/// Calcule la vue de l'état courant.
pub fn tray_view(sh: &Shared) -> TrayView {
    use std::sync::atomic::Ordering::Relaxed;
    let (h, blocked) = shown_health(sh);
    let ds = sh.drive_status.lock().unwrap().clone();
    let (pending, conflict) = match &sh.drive {
        Some(d) => {
            let d = d.lock().unwrap();
            (d.pending(), d.conflict.is_some())
        }
        None => (0, false),
    };
    let a = sh.attach.lock().unwrap().clone();
    let (state, text) = if blocked == Some(AWAITING_PROOF) || a.in_progress {
        (
            TrayState::Starting,
            "Preuve d'identité en cours de calcul (1 à 2 min, une seule fois) : la connexion à votre Nœud se fera ensuite.".to_string(),
        )
    } else if blocked == Some(ATTACH_REFUSED) {
        (TrayState::Error, ATTACH_REFUSED_HELP.into())
    } else if sh.session.update_required() {
        (TrayState::Error, UPDATE_REQUIRED_TEXT.into())
    } else if h.reachable.is_none() {
        (TrayState::Starting, "Démarrage…".to_string())
    } else if h.rollback {
        (TrayState::Error, ROLLBACK_TEXT.into())
    } else if let Some(a) = sh.session.space_guard().alert {
        (TrayState::Error, space_frozen_text(sh, &a))
    } else if sh.mass_change.load(Relaxed) {
        (TrayState::Error, MASS_CHANGE_TEXT.into())
    } else if h.files_missing {
        (TrayState::Error, FILES_MISSING.into())
    } else if let Some(t) = sh.integrity.lock().unwrap().alert() {
        (TrayState::Error, t)
    } else if let Some(e) = &ds.mount_error {
        (TrayState::Error, format!("Lecteur non monté : {e}"))
    } else if conflict {
        (
            TrayState::Error,
            "Conflit : la version du Nœud a changé (voir le tableau de bord)".into(),
        )
    } else if h.reachable == Some(false) {
        (
            TrayState::Offline,
            "Nœud injoignable — modifications conservées localement".into(),
        )
    } else if let Some(e) = &ds.last_sync_error {
        (TrayState::Error, format!("Erreur de synchronisation : {e}"))
    } else if sh.syncing.load(Relaxed) {
        (TrayState::Syncing, "Synchronisation en cours…".into())
    } else if sh.paused.load(Relaxed) {
        (
            TrayState::Paused,
            format!("Synchronisation suspendue ({pending} modification(s) en attente)"),
        )
    } else if pending > 0 {
        (
            TrayState::Syncing,
            format!("{pending} modification(s) en attente"),
        )
    } else {
        (TrayState::Ok, "À jour".into())
    };
    // Un seul verrou à la fois : dans une même expression, les gardes
    // temporaires vivent jusqu'à sa fin (deux `lock()` = blocage).
    let (messages_received, unread_messages, last_message) = {
        let c = sh.channel.lock().unwrap();
        (
            c.received_total,
            c.unread(),
            c.received.last().map(|m| s3m_protocol::i18n::render_fr(&m.text)),
        )
    };
    TrayView {
        state,
        text,
        pending,
        conflict,
        sync_error: ds.last_sync_error,
        reachable: h.reachable,
        offline_since: h.inactivity_detected_at,
        attached_quota: a.attached_quota,
        attach_error: a.last_error,
        mounted: ds.mounted,
        mount_point: drive_letter(sh),
        messages_received,
        unread_messages,
        last_message,
        files_missing: h.files_missing,
        twofa_missing: sh
            .security
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| !s.active && sh.twofa_setup.lock().unwrap().is_none()),
        audit_alert: crate::audit::alert(sh).is_some(),
    }
}

/// Synchronise le lecteur (appel bloquant).
/// Racine écrite par un autre appareil, lue dans l'entrée User : rejoue
/// les modifications locales dessus. `None` si l'annuaire ne la donne pas
/// (pas encore publiée, injoignable) : nouvel essai à la synchronisation
/// suivante.
/// Le Nœud sert-il une version ancienne ? `current` figure dans son
/// historique alors que `ours` (dernière racine validée ici) n'y figure pas :
/// un autre appareil qui écrit ou restaure laisse `ours` dans l'historique.
pub fn rollback_suspected(sh: &Shared, ours: &BlockHash, current: &BlockHash) -> bool {
    if ours == current || *ours == [0; 32] {
        return false;
    }
    let Ok(h) = read_versions(sh) else { return false };
    let known = |x: &BlockHash| h.versions.iter().any(|v| v.hash == *x);
    known(current) && !known(ours)
}

fn resolve_conflict(sh: &Shared, drive: &mut crate::drive::Drive) -> Option<Vec<String>> {
    let current = drive.conflict?;
    if rollback_suspected(sh, &drive.root_hash(), &current) {
        sh.health.lock().unwrap().rollback = true;
        return None;
    }
    let root = root_from_node(sh, current)
        .or_else(|| root_from_dht(sh, current))
        .or_else(|| root_from_set_aside(sh, current))?;
    drive.rebase(root, (sh.clock)()).ok()
}

/// Racine `current` d'après le descripteur gardé par le Nœud.
fn root_from_node(sh: &Shared, current: BlockHash) -> Option<Root> {
    let (encryption_salt, key_version) = sh.session.root_from_node(&current)?;
    Some(Root {
        fs_root_hash: current,
        encryption_salt,
        key_version,
    })
}

/// Racine `current` d'après l'entrée User publiée.
fn root_from_dht(sh: &Shared, current: BlockHash) -> Option<Root> {
    let client = sh.dht.get()?.clone();
    let rt = tokio::runtime::Handle::try_current().ok()?;
    let plain = rt.block_on(crate::publish::read_user_entry(
        &client,
        &sh.priv_user,
        &sh.pub_user,
    ))?;
    (plain.fs_root_hash == current).then_some(Root {
        fs_root_hash: plain.fs_root_hash,
        encryption_salt: plain.encryption_salt,
        key_version: plain.key_version,
    })
}

/// Racine `current` d'après un ancien espace local mis de côté
/// (`data.<horodatage>`, changement de Nœud) qui l'avait validée.
fn root_from_set_aside(sh: &Shared, current: BlockHash) -> Option<Root> {
    let dir = sh.config.data_dir.parent()?;
    let want = hex::encode(current);
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        if !e.file_name().to_string_lossy().starts_with("data.") {
            continue;
        }
        let Some(j) = std::fs::read(e.path().join("workspace").join("journal.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        else {
            continue;
        };
        if j["fs_root_hash"].as_str() != Some(want.as_str()) {
            continue;
        }
        let Some(salt) = j["encryption_salt"]
            .as_str()
            .and_then(|x| hex::decode(x).ok())
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
        else {
            continue;
        };
        return Some(Root {
            fs_root_hash: current,
            encryption_salt: salt,
            key_version: j["key_version"].as_u64().unwrap_or(0) as u16,
        });
    }
    None
}

/// Espace local gardé pendant des échanges réseau ([`Shared::drive_held`]) ;
/// rendu même en cas d'erreur.
struct Held<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> Held<'a> {
    fn new(b: &'a std::sync::atomic::AtomicBool) -> Self {
        b.store(true, std::sync::atomic::Ordering::SeqCst);
        Held(b)
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Lance le nettoyage chez le Nœud en tâche de fond, un seul à la fois ; le
/// résultat s'affiche dans la section « dernier nettoyage ».
pub fn start_cleanup(sh: &Arc<Shared>) -> Result<Value, String> {
    if sh.drive.is_none() {
        return Err("accès aux fichiers non configuré".into());
    }
    if sync_since(sh).is_some() {
        return Err(WAIT_SYNC.into());
    }
    if sh.health.lock().unwrap().reachable == Some(false) {
        return Err(CLEANUP_NODE_DOWN.into());
    }
    {
        let mut c = sh.cleanup.lock().unwrap();
        if c.started_at.is_some() {
            return Err(CLEANING.into());
        }
        c.started_at = Some((sh.clock)());
    }
    let s2 = sh.clone();
    spawn_tracked(sh, async move {
        let s3 = s2.clone();
        let r = tokio::task::spawn_blocking(move || release_old_versions(&s3)).await;
        let text = match r {
            Ok(Ok(t)) => t,
            Ok(Err(e)) => format!("échec : {e}"),
            Err(e) => format!("échec : {e}"),
        };
        let mut c = s2.cleanup.lock().unwrap();
        c.started_at = None;
        c.last = Some(((s2.clock)(), text));
    });
    Ok(json!({ "ok": true, "message": "Nettoyage lancé" }))
}

/// Rattrapage manuel (`protocols.echange-blocs` § Libération) : blocs
/// encore comptés chez le Nœud que la version courante n'atteint pas.
fn release_old_versions(sh: &Shared) -> Result<String, String> {
    let d = sh
        .drive
        .as_ref()
        .ok_or("accès aux fichiers non configuré")?;
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let mut drive = d.lock().unwrap();
    let _held = Held::new(&sh.drive_held);
    if drive.pending() > 0 || drive.conflict.is_some() {
        return Err("synchronisez d'abord (modifications en attente ou conflit)".into());
    }
    // Versions gardées et blocs de l'historique : jamais libérés ici
    // (`protocols.historique-versions`).
    let h = read_versions(sh)?;
    let mut keep = history_keep(&mut drive, &h)
        .ok_or("version courante ou passée illisible en entier : rien n'est libéré")?;
    keep.extend(drive.held_hashes());
    let mut listed = Vec::new();
    let mut after: Vec<u8> = Vec::new();
    loop {
        let (page, more) = rt
            .block_on(
                sh.session
                    .list_blocks(&after, s3m_protocol::exchange::MAX_RELEASE_BLOCKS as u32),
            )
            .map_err(|e| format!("Nœud : {e}"))?;
        if let Some(last) = page.last() {
            after = last.to_vec();
        }
        listed.extend(page);
        if !more || after.is_empty() {
            break;
        }
    }
    let old: Vec<BlockHash> = listed.into_iter().filter(|h| !keep.contains(h)).collect();
    drive.queue_release(&old).map_err(|e| e.to_string())?;
    send_releases(sh, &mut drive);
    let left = drive.pending_release(usize::MAX).len();
    Ok(format!(
        "{} bloc(s) d'anciennes versions libéré(s) (environ {} Mo){}",
        old.len() - left.min(old.len()),
        (old.len() - left.min(old.len())) as u64 * 64 / 1024,
        if left > 0 { format!(" ; {left} en attente, renvoyés à la prochaine synchronisation") } else { String::new() }))
}

/// Espace local neuf (changement de Nœud, nouvel appareil) : reprend la
/// version des fichiers que le Nœud détient, d'après un ancien espace local
/// mis de côté, avant que des fichiers locaux ne soient enregistrés. À
/// défaut, l'entrée User de l'annuaire la donnera.
pub async fn adopt_known_root(sh: &Shared) {
    let Some(d) = &sh.drive else { return };
    if with_drive(d, |g| g.root().fs_root_hash != [0u8; 32] || g.pending() > 0).await {
        return;
    }
    // CommitRoot neutre : lit la racine courante sans rien changer.
    let read = sh.session.commit_root(&[0u8; 32], &[0u8; 32]);
    let Ok(Ok((_, cur))) = tokio::time::timeout(Duration::from_secs(10), read).await else {
        return;
    };
    let Ok(cur) = <BlockHash>::try_from(cur.as_slice()) else {
        return;
    };
    if cur == [0u8; 32] {
        return;
    }
    // Descripteur gardé par le Nœud d'abord : la phrase de récupération
    // suffit (`crypto.k-self#k-root`).
    if let Some(root) = root_from_node(sh, cur).or_else(|| root_from_set_aside(sh, cur)) {
        if with_drive(d, move |g| g.adopt_root(root).unwrap_or(false)).await {
            eprintln!("{}", s3m_protocol::i18n::tr("version de fichier récupérée"));
        }
    }
}

/// Intervalle de relève de la racine du Nœud par un appareil au repos.
pub const REMOTE_ROOT_POLL_S: u64 = 30;

/// Appareil au repos (aucune modification en attente) : adopte la racine
/// écrite par un autre appareil de la même identité
/// (`protocols.write-queue#appareil-au-repos`). Rend vrai si elle a changé.
pub async fn follow_remote_root(sh: &Arc<Shared>) -> bool {
    let Some(d) = &sh.drive else { return false };
    let Some(ours) = with_drive(d, |g| (g.pending() == 0).then(|| g.root_hash())).await else {
        return false; // modifications en attente : la synchronisation résout le conflit
    };
    // CommitRoot neutre : lit la racine courante sans rien changer.
    let read = sh.session.commit_root(&[0u8; 32], &[0u8; 32]);
    let Ok(Ok((_, cur))) = tokio::time::timeout(Duration::from_secs(10), read).await else {
        return false;
    };
    let Ok(cur) = <BlockHash>::try_from(cur.as_slice()) else {
        return false;
    };
    if cur == [0u8; 32] || cur == ours {
        return false;
    }
    // Adoptée seulement si le Nœud a connu notre racine et l'a remplacée
    // (elle figure dans son historique). Sinon : Nœud qui a perdu une
    // validation (arrêt brutal) ou qui sert une version ancienne — jamais
    // suivi ; la synchronisation suivante s'en charge.
    let s2 = sh.clone();
    let replaced = tokio::task::spawn_blocking(move || {
        read_versions(&s2).map(|h| {
            let known = |x: &BlockHash| h.versions.iter().any(|v| v.hash == *x);
            // Espace encore vide, connecté avant le premier fichier : rien à
            // perdre, et une racine vide n'entre jamais dans l'historique.
            (ours == [0; 32] || known(&ours), known(&cur) && !known(&ours))
        })
    })
    .await;
    match replaced {
        Ok(Ok((true, _))) => {}
        Ok(Ok((false, rollback))) => {
            if rollback && ours != [0u8; 32] {
                sh.health.lock().unwrap().rollback = true;
            }
            return false;
        }
        _ => return false,
    }
    // Contrôle avant adoption (`protocols.historique-versions#detection`).
    let guard = sh.session.space_guard();
    let check = match &guard.alert {
        // Espace bloqué sur cette version : rien n'est adopté.
        Some(a) if a.suspect_root == cur => return false,
        // Retour arrière décidé pendant le blocage : adopté sans contrôle.
        Some(_) => false,
        None => guard.approved_root != cur,
    };
    let Some(root) = root_from_node(sh, cur) else { return false };
    let mut touched = Vec::new();
    if check {
        let r2 = root.clone();
        touched = with_drive(d, move |g| {
            let old = g.root();
            g.touched_between(&old, &r2)
        })
        .await;
        // Versions adoptées depuis peu comprises : une modification massive
        // peut arriver en plusieurs versions.
        let n = sh.mass_recent_remote.lock().unwrap().count_with(&touched, (sh.clock)());
        if !touched.is_empty() && n >= mass_threshold(sh) {
            eprintln!("{}", s3m_protocol::i18n::tr("modification massive d'un autre appareil : version non adoptée, espace bloqué"));
            let _ = sh.session.freeze_space(Some(&cur), u32::try_from(n).unwrap_or(u32::MAX)).await;
            return false;
        }
    }
    let adopted = with_drive(d, move |g| g.follow_root(ours, root).unwrap_or(false)).await;
    if adopted {
        let mut recent = sh.mass_recent_remote.lock().unwrap();
        if check {
            recent.add(touched, (sh.clock)());
        } else {
            recent.clear();
        }
        drop(recent);
        eprintln!("{}", s3m_protocol::i18n::tr("fichiers modifiés sur un autre appareil : nouvelle version adoptée"));
    }
    adopted
}

/// Seuil de modification massive par défaut
/// (`protocols.historique-versions#seuil`).
pub const MASS_CHANGE: usize = s3m_protocol::entries::MASS_CHANGE_DEFAULT as usize;
const MASS_THRESHOLD_FILE: &str = "mass_change.json";

fn load_mass_threshold(dir: &Path) -> (u32, u64) {
    std::fs::read(dir.join(MASS_THRESHOLD_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or((0, 0))
}

fn save_mass_threshold(sh: &Shared) {
    let v = *sh.mass_threshold.lock().unwrap();
    let p = sh.config.data_dir.join(MASS_THRESHOLD_FILE);
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, serde_json::to_vec(&v).expect("sérialisable")).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
}

/// Seuil en vigueur sur cet appareil.
pub fn mass_threshold(sh: &Shared) -> usize {
    s3m_protocol::entries::mass_change_threshold(sh.mass_threshold.lock().unwrap().0) as usize
}

/// Seuil publié par un autre appareil : le plus récent l'emporte.
pub fn adopt_mass_threshold(sh: &Shared, published: (u32, u64)) {
    let changed = {
        let mut cur = sh.mass_threshold.lock().unwrap();
        let m = s3m_protocol::entries::merge_mass_change(*cur, published);
        let changed = m != *cur;
        *cur = m;
        changed
    };
    if changed {
        save_mass_threshold(sh);
    }
}

/// Nom de l'appareil `peer_id` avec son empreinte (sinon l'empreinte).
fn device_label(sh: &Shared, peer_id: &[u8]) -> String {
    let fp = s3m_protocol::pseudo::fingerprint(peer_id);
    let name = sh
        .devices
        .lock()
        .unwrap()
        .iter()
        .find(|d| !d.deleted && d.peer_id == peer_id)
        .map(|d| d.name.clone())
        .filter(|n| !n.is_empty());
    match name {
        Some(n) => format!("« {n} » {fp}"),
        None => fp,
    }
}

/// Alerte affichée sur chaque appareil pendant le blocage, avec le poste
/// d'origine.
pub fn space_frozen_text(sh: &Shared, a: &s3m_protocol::exchange::MassChangeAlert) -> String {
    let device = device_label(sh, &a.origin_peer_id);
    if sh.session.client().peer_id().to_bytes() == a.origin_peer_id {
        format!(
            "Espace bloqué : {} fichier(s) modifié(s) ou supprimé(s) d'un coup par cet appareil ({device}). {}",
            a.changed,
            if a.suspect_root.is_empty() {
                "Validez si c'est normal ; sinon annulez ces changements (tableau de bord, Fichiers, Synchronisation)."
            } else {
                "Validez si c'est normal ; sinon gardez le blocage et restaurez une version antérieure (Explorateur, Versions)."
            }
        )
    } else {
        format!(
            "Espace bloqué : {} fichier(s) modifié(s) ou supprimé(s) d'un coup par l'appareil {device}. Validez si c'est normal ; sinon gardez le blocage, restaurez une version antérieure (Explorateur, Versions) et vérifiez cet appareil.",
            a.changed
        )
    }
}

/// Modification retenue ici, espace bloqué : validée depuis un autre
/// appareil, la synchronisation reprend (`protocols.historique-versions#decision`).
pub async fn watch_held_freeze(sh: &Arc<Shared>) {
    use std::sync::atomic::Ordering::Relaxed;
    let read = sh.session.commit_root(&[0u8; 32], &[0u8; 32]);
    if !matches!(tokio::time::timeout(Duration::from_secs(10), read).await, Ok(Ok(_))) {
        return;
    }
    let guard = sh.session.space_guard();
    if guard.alert.is_none() {
        sh.held_freeze.store(false, Relaxed);
        // Levé sans valider : rien ne part, la modification reste retenue
        // ici jusqu'à la décision de l'Utilisateur sur cet appareil.
        if !guard.held_approved {
            return;
        }
        sh.mass_approved.store(true, Relaxed);
        sh.mass_change.store(false, Relaxed);
        sh.paused.store(false, Relaxed);
        sync_now(sh);
    }
}

/// Décisions de l'Utilisateur et réglage du seuil.
pub fn mass_change_action(sh: &Arc<Shared>, name: &str, v: &Value) -> Result<Value, String> {
    use std::sync::atomic::Ordering::Relaxed;
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    match name {
        "set_mass_change_threshold" => {
            let n: u32 = v["seuil"].as_str().map(str::trim).unwrap_or("").parse().map_err(|_| "Seuil : nombre entier attendu".to_string())?;
            if n < s3m_protocol::entries::MASS_CHANGE_MIN {
                return Err("Le seuil doit être d'au moins 10".into());
            }
            *sh.mass_threshold.lock().unwrap() = (n, (sh.clock)());
            save_mass_threshold(sh);
            Ok(json!({ "ok": true, "message": "Seuil enregistré (appliqué à vos autres appareils sous peu)" }))
        }
        "lift_space_freeze" => {
            rt.block_on(sh.session.unfreeze_space(false)).map_err(|e| e.to_string())?;
            sh.held_freeze.store(false, Relaxed);
            sh.mass_unreported.store(0, Relaxed);
            sh.mass_recent.lock().unwrap().clear();
            sh.mass_recent_remote.lock().unwrap().clear();
            Ok(json!({ "ok": true, "message": "Blocage levé" }))
        }
        // « Annuler ces changements » : blocage levé d'abord, pour ne rien
        // perdre ici si le Nœud ne répond pas.
        "discard_mass_change" => {
            if !sh.mass_change.load(Relaxed) {
                return Err("aucune modification retenue sur cet appareil".into());
            }
            let d = sh.drive.clone().ok_or("accès aux fichiers non configuré")?;
            if sh.session.space_guard().alert.is_some() || sh.held_freeze.load(Relaxed) {
                rt.block_on(sh.session.unfreeze_space(false)).map_err(|_| "Votre Nœud est hors ligne : l'annulation a besoin de lui pour débloquer vos autres appareils".to_string())?;
            }
            let n = {
                // Aucune synchronisation en cours pendant l'annulation.
                let _gate = sh.sync_gate.lock().unwrap_or_else(|e| e.into_inner());
                let n = d.lock().unwrap().revert_existing().map_err(|e| e.to_string())?;
                sh.held_freeze.store(false, Relaxed);
                sh.mass_unreported.store(0, Relaxed);
                sh.mass_ok.lock().unwrap().clear();
                sh.mass_recent.lock().unwrap().clear();
                sh.mass_change.store(false, Relaxed);
                sh.paused.store(false, Relaxed);
                n
            };
            sync_now(sh);
            Ok(json!({ "ok": true, "message": format!("{n} changement(s) annulé(s) : vos fichiers sont revenus à leur état d'avant") }))
        }
        // « C'est normal » : validée pour tous les appareils.
        _ => {
            if sh.session.space_guard().alert.is_some() || sh.held_freeze.load(Relaxed) {
                rt.block_on(sh.session.unfreeze_space(true)).map_err(|e| e.to_string())?;
            }
            sh.held_freeze.store(false, Relaxed);
            sh.mass_unreported.store(0, Relaxed);
            sh.mass_recent.lock().unwrap().clear();
            sh.mass_recent_remote.lock().unwrap().clear();
            if sh.mass_change.load(Relaxed) {
                sh.mass_approved.store(true, Relaxed);
                // Effet immédiat : la synchronisation peut tarder (Nœud absent).
                sh.mass_change.store(false, Relaxed);
                sh.paused.store(false, Relaxed);
            }
            sync_now(sh);
            let away = sh.health.lock().unwrap().reachable == Some(false);
            let message = if away {
                "Modification validée : elle partira au retour de votre Nœud"
            } else {
                "Modification validée"
            };
            Ok(json!({ "ok": true, "message": message }))
        }
    }
}
/// Conservation supposée de l'historique avant la réponse du Nœud.
pub const HISTORY_DEFAULT_S: u64 = 30 * 86_400;
pub const MASS_CHANGE_TEXT: &str = "Beaucoup de fichiers modifiés ou supprimés d'un coup : synchronisation suspendue et espace bloqué sur tous vos appareils. Rien n'est envoyé tant que vous n'avez pas décidé, dans le tableau de bord : si c'est normal, validez ; sinon, annulez ces changements (Fichiers, Synchronisation, historique des versions).";

/// Copies locales : supprimées une fois le bloc dispersé, renvoyées au
/// Nœud qui ne le détient plus
/// (`protocols.dispersion-transactionnelle#copie-locale`).
pub async fn unsent_tick(sh: &Shared) {
    let Some(u) = sh.unsent.clone() else { return };
    let list = u.list(s3m_protocol::exchange::MAX_RELEASE_BLOCKS);
    if list.is_empty() {
        return;
    }
    let Ok(states) = sh.session.block_status(&list).await else {
        return;
    };
    for (h, (present, pending)) in list.iter().zip(states) {
        if present && !pending {
            u.remove(h);
        } else if !present {
            if let Some(frame) = u.read(h) {
                if sh.session.put_block(frame).await.is_ok_and(|x| x == h.to_vec()) {
                    u.resent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }
}

/// Appareil neuf après une rotation : la racine adoptée est chiffrée sous
/// une clé de version plus récente ; elle est dérivée de la phrase, puis
/// les anciennes clés sont lues dans l'espace (`keychain::TREE_PATH`).
pub fn ensure_keys(sh: &Shared) {
    let Some(d) = &sh.drive else { return };
    let mut drive = d.lock().unwrap();
    let v = drive.root().key_version;
    if drive.keys().contains_key(&v) {
        return;
    }
    let Ok(master) = master_key(&sh.mnemonic, v) else { return };
    let mut keys = drive.keys();
    keys.insert(v, master);
    drive.set_keys(keys.clone(), v);
    // Tout rechiffré, trousseau supprimé (`old_keys`) : rien à retrouver.
    if matches!(drive.stat(crate::keychain::TREE_PATH), Ok(None)) && drive.old_key_items(crate::old_keys::MAX_ITEMS) == Some(0) {
        let _ = crate::keychain::Keychain { version: v, chain: Vec::new() }.save(&sh.config.data_dir);
        return;
    }
    let Ok(b) = drive.read(crate::keychain::TREE_PATH, 0, usize::MAX) else {
        eprintln!("{}", s3m_protocol::i18n::tr("trousseau introuvable dans l'espace : anciens fichiers illisibles"));
        return;
    };
    let Some(kc) = crate::keychain::Keychain::decode(&b) else { return };
    match kc.keys(&master) {
        Ok(all) => {
            drive.set_keys(all, kc.version.max(v));
            let _ = kc.save(&sh.config.data_dir);
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("trousseau récupéré depuis l'espace : {} ancienne(s) clé(s)", kc.chain.len())));
        }
        Err(e) => eprintln!("{}", s3m_protocol::i18n::tr(&e.to_string())),
    }
}

/// Phrase de récupération compromise : nouvelle identité, compte transféré
/// par le Nœud, ancienne révoquée ; anciennes clés gardées dans le
/// trousseau (`securite.incidents-compromissions#rotation-user`).
pub fn rotate_identity(sh: &Arc<Shared>, v: &Value) -> Result<Value, String> {
    rotation_confirmed(v)?;
    let factor = Factor::of(v)?;
    let crate::mfa::Rotation { words: new_words, salt, .. } = sh.mfa.rotation(&factor)?;
    let (new_priv, new_pub) = user_keys(&new_words, 0).map_err(|e| e.to_string())?;
    let envelopes = crate::rotation::envelopes(sh, v, &new_words, &new_pub, &salt)?;
    let (cur_keys, cur_version) = match &sh.drive {
        Some(d) => {
            let d = d.lock().unwrap();
            (d.keys(), d.key_version())
        }
        None => {
            let m = master_key(&sh.mnemonic, KEY_VERSION).map_err(|e| e.to_string())?;
            ([(KEY_VERSION, m)].into(), KEY_VERSION)
        }
    };
    let new_version = cur_version + 1;
    let new_master = master_key(&new_words, new_version).map_err(|e| e.to_string())?;
    let kc = crate::keychain::Keychain::wrap(&cur_keys, &new_master, new_version)?;
    sh.config.source.as_ref().ok_or("fichier de configuration inconnu")?;
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    // Copie du trousseau dans l'espace, écrite tant que l'ancienne identité
    // lit encore l'arborescence (synchronisée sous la nouvelle).
    let restore_keys = |sh: &Shared| {
        if let Some(d) = &sh.drive {
            let mut d = d.lock().unwrap();
            d.set_keys(cur_keys.clone(), cur_version);
            let _ = d.remove(crate::keychain::TREE_PATH);
        }
    };
    if let Some(d) = &sh.drive {
        let mut d = d.lock().unwrap();
        let all = kc.keys(&new_master)?;
        d.set_keys(all, new_version);
        let r = (|| -> Result<(), DriveError> {
            if d.stat(crate::keychain::TREE_DIR)?.is_none() {
                d.create(crate::keychain::TREE_DIR, true)?;
            }
            let p = crate::keychain::TREE_PATH;
            if d.stat(p)?.is_none() {
                d.create(p, false)?;
            }
            d.set_size(p, 0)?;
            d.write(p, 0, &kc.encode())?;
            Ok(())
        })();
        drop(d);
        if let Err(e) = r {
            restore_keys(sh);
            return Err(format!("trousseau : {e}"));
        }
    }
    // Rangée avant de prévenir le Nœud : s'il change l'identité et que la
    // suite échoue ici, la nouvelle phrase n'est pas perdue.
    let kept = s3m_protocol::vault::write_like(&sh.config.seed_file, &sh.config.data_dir.join(PENDING_PHRASE_FILE), &new_words)
        .map_err(|e| e.to_string())
        .and_then(|()| save_pending(sh, &salt, 0, (sh.clock)() + 600, 0));
    if let Err(e) = kept {
        restore_keys(sh);
        forget_pending(&sh.config.data_dir);
        return Err(e);
    }
    match rt.block_on(sh.session.rotate_user((&new_priv, &new_pub), &salt, &factor, envelopes)) {
        Err(e) => {
            restore_keys(sh);
            // Refus : rien n'a changé. Coupure : `rotation_tick` tranchera.
            if matches!(e, crate::exchange::ExchangeError::Refused(_)) {
                forget_pending(&sh.config.data_dir);
            }
            return Err(factor.refused(e));
        }
        Ok(crate::exchange::RotateOutcome::Deferred { id, due_at: due }) => {
            // Sans 2FA : programmé ; appliqué ici quand le Nœud l'exécute.
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                security_refresh(sh, &rt);
            }
            restore_keys(sh);
            save_pending(sh, &salt, id, due, (sh.clock)())?;
            return Ok(json!({ "ok": true,
                "message": format!("Changement d'identité programmé le {} (dans 72 h) : sans 2FA, votre Nœud attend ce délai, pendant lequel tous vos appareils sont prévenus et peuvent l'annuler (Mon compte). Notez dès maintenant la nouvelle phrase ; elle ne servira qu'après le changement.", local_date(due)),
                "révéler": phrase_backup::reveal(NEW_PHRASE_TITLE, &new_words) }));
        }
        Ok(crate::exchange::RotateOutcome::Done(succession)) => {
            rt.block_on(crate::rotation::carry_root(sh, &new_words, &salt));
            apply_rotation(sh, &new_words, &salt, Some(&kc), None, &succession)?
        }
    }
    rotated_phrase_history(sh, &new_words, Kind::Created, Some((sh.clock)()));
    // Redémarrage différé : la réponse (et la phrase) parvient d'abord à
    // la page.
    let later = sh.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(4));
        later
            .restart_identity
            .store(true, std::sync::atomic::Ordering::SeqCst);
    });
    Ok(json!({ "ok": true,
        "message": "Nouvelle identité en place : l'ancienne phrase est révoquée par votre Nœud. Notez la nouvelle phrase. L'identité redémarre ensuite (1 à 2 minutes : calcul de sa preuve d'identité) ; vos fichiers restent lisibles, et ceux encore protégés par l'ancienne clé sont marqués dans l'Explorateur.",
        "révéler": phrase_backup::reveal(NEW_PHRASE_TITLE, &new_words) }))
}

const NEW_PHRASE_TITLE: &str = "Votre nouvelle phrase de récupération";

/// Remplaçant ignoré par l'utilisateur.
const MIGRATION_IGNORED_FILE: &str = "remplacant-ignore.txt";

/// Vérifie (au plus une fois par heure) si le Nœud annonce un remplaçant.
pub async fn migration_tick(sh: &Shared, now: u64) {
    if sh.migration_offer.lock().unwrap().1 + 3_600 > now && now >= 3_600 {
        return;
    }
    let (Some(dht), Some(node)) = (
        sh.dht.get(),
        hex::decode(&sh.config.node.node_id).ok().and_then(|b| <[u8; 32]>::try_from(b).ok()),
    ) else {
        return;
    };
    let m = crate::bootstrap::migration_target(dht, &node).await;
    *sh.migration_offer.lock().unwrap() = (m, now);
}

/// Section « remplacement de mon Nœud annoncé » (N1).
fn migration_status(sh: &Shared, v: &mut Value) {
    let crate::bootstrap::Migration::Proposed { to, chained } = sh.migration_offer.lock().unwrap().0.clone() else {
        return;
    };
    let ignored = std::fs::read_to_string(sh.config.data_dir.join(MIGRATION_IGNORED_FILE)).unwrap_or_default();
    if ignored.trim() == hex::encode(to) || v.pointer("/alerte du nœud/message").is_some_and(|m| !m.is_null()) {
        return;
    }
    let mut notes = vec![
        "Votre Nœud annonce qu'il est remplacé par un autre Nœud. C'est normal si son opérateur l'a déplacé (machine changée, incident).".to_string(),
        "Mais une personne qui aurait volé la phrase secrète du Nœud pourrait publier la même annonce pour attirer vos fichiers vers un Nœud qu'elle contrôle : S3m ne la suit donc jamais tout seul.".to_string(),
        "Avant de suivre, vérifiez auprès de l'opérateur de votre Nœud que l'empreinte ci-dessous est bien celle de son nouveau Nœud. Pour suivre : « Changer de Nœud » (page Mon compte), avec cet identifiant.".to_string(),
    ];
    if chained {
        notes.push("⚠ Le Nœud proposé annonce lui-même un autre remplaçant : redoublez de prudence.".into());
    }
    v["remplacement de mon nœud annoncé"] = json!({
        "_contenu": {
            "empreinte du nouveau Nœud": s3m_protocol::pseudo::fingerprint(&to),
            "identifiant du nouveau Nœud": hex::encode(to),
            // Phrase par phrase : chacune passe sous sa clé.
            "_note": notes.iter().map(|n| s3m_protocol::i18n::keyed(n)).collect::<Vec<_>>().join(" "),
        },
        "_formulaires": [
            { "nom": "ignore_migration", "libellé": "Ignorer cette annonce", "style": "secondary", "champs": [],
              "valeurs": { "noeud": hex::encode(to) } }
        ],
    });
}

/// Case « je confirme » d'un changement d'identité.
pub(crate) fn rotation_confirmed(v: &Value) -> Result<(), String> {
    let ok = v
        .get("je confirme")
        .is_some_and(|x| x.as_bool() == Some(true) || x.as_str() == Some("true"));
    ok.then_some(()).ok_or_else(|| "cochez « je confirme »".into())
}

/// Le 2FA a été actif sur un Nœud de cette identité (aucun secret).
pub const TWOFA_FLAG_FILE: &str = "2fa-actif";

/// Retient, ou oublie, que le 2FA est actif.
pub(crate) fn twofa_flag(sh: &Shared, on: bool) {
    let p = sh.config.data_dir.join(TWOFA_FLAG_FILE);
    let _ = if on { std::fs::write(p, "1") } else { std::fs::remove_file(p) };
}

/// Relit les opérations différées chez le Nœud (bouton « Annuler » visible
/// aussitôt).
pub(crate) fn security_refresh(sh: &Shared, rt: &tokio::runtime::Handle) {
    if let Ok(st) = rt.block_on(sh.session.list_pending()) {
        *sh.security.lock().unwrap() = Some(st);
    }
}

/// Échéance d'une purge de l'historique programmée chez le Nœud.
fn scheduled_purge(sh: &Shared) -> Option<u64> {
    let sec = sh.security.lock().unwrap().clone()?;
    sec.ops.iter().find(|o| o.kind.contains("purge")).map(|o| o.due_at)
}

/// Boutons « Annuler » des opérations différées dont le libellé figure
/// dans `text` (tous si `text` est vide).
fn cancel_forms(sh: &Shared, text: &str) -> Vec<Value> {
    let sec = sh.security.lock().unwrap().clone();
    sec.map(|s| s.ops)
        .unwrap_or_default()
        .iter()
        .filter(|o| text.is_empty() || text.contains(o.kind.as_str()))
        .map(|o| json!({ "nom": "cancel_pending", "libellé": format!("Annuler : {} (prévue le {})", o.kind, local_date(o.due_at)),
            "style": "danger", "champs": [], "fixes": { "id": o.id.to_string() },
            "confirmer": "Annuler cette opération ? Si ce n'est pas vous qui l'avez demandée, activez aussi le 2FA et changez d'identité." }))
        .collect()
}

/// État affiché quand le Nœud refuse ce logiciel, trop ancien
/// (`agilite.migration-vehicule#information`).
pub const UPDATE_REQUIRED_TEXT: &str = "Mise à jour de S3m nécessaire : modifications conservées localement";

/// Bandeaux déjà posés dans l'état, retirés pour en compléter la liste.
fn banners(v: &mut Value) -> Vec<Value> {
    match v["bandeau"].take() {
        Value::Null => Vec::new(),
        Value::Array(a) => a,
        b => vec![b],
    }
}

/// Section « sécurité renforcée (2FA) » et opérations différées.
fn security_status(sh: &Shared, v: &mut Value) {
    let setup = sh.twofa_setup.lock().unwrap().clone();
    let sec = sh.security.lock().unwrap().clone();
    let enabled = sec.as_ref().is_some_and(|s| s.active);
    let (totp, has_keys) = sec.as_ref().map(|s| (s.totp, !s.keys.is_empty())).unwrap_or_default();
    v["mes clés de sécurité"] = crate::mfa::status(sh);
    migration_status(sh, v);
    crate::rotation::status(sh, v);
    crate::old_keys::status(sh, v);
    v["mes appareils"] = devices_status(sh);
    if sec.is_some() && !enabled && setup.is_none() {
        // Après les bandeaux plus urgents (modification massive, audit).
        let mut all = banners(v);
        all.push(json!({
            "texte": "Sécurité : votre compte n'est pas protégé par la double authentification (2FA)",
            "détail": [
                "Aujourd'hui, vos 24 mots de récupération suffisent pour agir sur votre compte. Si quelqu'un les obtient (photo, papier trouvé, ordinateur piraté), il peut demander à changer votre identité ou effacer l'historique de vos fichiers. Vous seriez prévenu et auriez 72 heures pour annuler — à condition de voir l'alerte à temps.",
                "Avec le 2FA, ces opérations demandent en plus un code affiché par une application de votre téléphone, ou une clé de sécurité (clé USB, empreinte, code de l'ordinateur) : les 24 mots ne suffisent plus. L'activation prend deux minutes.",
            ],
            "page": "securite", "page simple": "compte",
            "bouton": "Activer le 2FA maintenant",
            "montrer": "sécurité renforcée (2FA)",
            "action": "prepare_2fa",
        }));
        v["bandeau"] = Value::Array(all);
    }
    // 2FA perdu (changement de Nœud, Nœud reconstruit) : à réactiver.
    if sec.is_some() && !enabled && setup.is_none() && sh.config.data_dir.join(TWOFA_FLAG_FILE).exists() {
        v["2FA à réactiver"] = json!({
            "_contenu": {
                "_note": "Votre double authentification (2FA) était activée, mais votre Nœud actuel ne la connaît pas (changement de Nœud ou Nœud reconstruit). Tant qu'elle n'est pas réactivée, une personne qui volerait votre phrase de récupération pourrait demander à changer d'identité (avec 72 h de délai, annulable).",
            },
            "_formulaires": [
                { "nom": "prepare_2fa", "libellé": "Réactiver le 2FA", "champs": [] },
                { "nom": "forget_2fa", "libellé": "Je ne veux plus de 2FA", "style": "secondary", "champs": [] }
            ],
        });
    }
    v["sécurité renforcée (2FA)"] = match setup {
        Some((secret, codes)) => {
            let b32 = s3m_core::identity_derivation::base32_encode(&secret);
            let fp = s3m_protocol::pseudo::fingerprint(&sh.pub_user);
            let uri = format!("otpauth://totp/S3m:{fp}?secret={b32}&issuer=S3m&algorithm=SHA1&digits=6&period=30");
            let mut content = json!({
                "1. scanner": "Scannez ce QR code avec une application d'authentification (Aegis, 2FAS, Google Authenticator…).",
                "QR code": qr_svg(&uri),
                "clé à saisir à la main": b32,
            });
            let mut confirm = json!({ "nom": "confirm_2fa", "titre": "3. Confirmer", "libellé": "Activer le 2FA", "champs": ["code"],
                "formats": { "code": s3m_protocol::code_2fa::format(false, false) },
                "aide": { "code": "Code à 6 chiffres affiché par l'application" } });
            if codes.is_empty() {
                // MFA déjà actif : un facteur en vigueur autorise l'ajout.
                confirm["champs"] = json!(["code", "code 2FA"]);
                confirm["formats"]["code 2FA"] = s3m_protocol::code_2fa::format(true, true);
                confirm["libellés"] = json!({ "code 2FA": "code de secours" });
                confirm["aide"]["code 2FA"] = json!("Seulement sans votre clé de sécurité");
            } else {
                content["2. noter les codes de secours"] = json!(codes);
                content["_note"] = json!("Chaque code de secours ne sert qu'une fois, si vous perdez votre téléphone. Notez-les sur papier, hors de cet ordinateur.");
            }
            json!({
                "_contenu": content,
                "_formulaires": [confirm,
                    { "nom": "cancel_2fa_setup", "libellé": "Annuler", "style": "secondary", "champs": [] }],
            })
        }
        None => json!({
            "_contenu": {
                "état": if enabled { "🔒 activé" } else if sec.is_some() { "non activé" } else { shown_health(sh).1.unwrap_or("inconnu (Nœud injoignable)") },
                "application d'authentification": if totp { "activée" } else { "non activée" },
                "_note": if enabled {
                    "Changer d'identité, purger l'historique ou retirer le 2FA exige un code de votre application ou une clé de sécurité : une personne qui aurait volé votre phrase de récupération ne peut pas vous couper l'accès."
                } else {
                    "Recommandé : sans 2FA, une personne qui volerait votre phrase de récupération pourrait demander à changer d'identité à votre place (vous seriez prévenu 72 h avant et pourriez annuler)."
                },
            },
            "_formulaires": if enabled {
                let app = if totp {
                    has_keys.then(|| json!({ "nom": "remove_2fa", "titre": "Retirer l'application d'authentification", "libellé": "Retirer",
                        "style": "secondary", "champs": ["code 2FA"], "fixes": { "application seule": "oui" },
                        "formats": { "code 2FA": s3m_protocol::code_2fa::format(true, true) },
                        "aide": { "code 2FA": "Code de votre application, ou code de secours" } }))
                } else {
                    Some(json!({ "nom": "prepare_2fa", "libellé": "Ajouter une application d'authentification", "style": "secondary", "champs": [] }))
                };
                let all = json!({ "nom": "remove_2fa", "titre": "Retirer le 2FA", "libellé": "Retirer le 2FA", "style": "secondary", "champs": ["code 2FA"],
                    "formats": { "code 2FA": s3m_protocol::code_2fa::format(true, true) },
                    "aide": { "code 2FA": "Code de l'application ou de secours ; vide (tout est perdu) : retrait différé de 7 jours, annulable" },
                    "confirmer": "Retirer le 2FA, application et clés de sécurité comprises ? Votre compte sera moins protégé." });
                app.into_iter().chain([all]).collect::<Value>()
            } else {
                json!([{ "nom": "prepare_2fa", "libellé": "Activer le 2FA", "champs": [] }])
            },
        }),
    };
    if let Some(ops) = sec.map(|s| s.ops).filter(|o| !o.is_empty()) {
        v["opérations de sécurité en attente"] = json!({
            "_contenu": ops.iter().map(|o| json!({
                "opération": o.kind, "demandée le": format!("le {}", o.created_at), "effective le": format!("le {}", o.due_at),
                "_actions": [{ "nom": "cancel_pending", "libellé": "Annuler", "valeurs": { "id": o.id.to_string() },
                    "confirmer": "Annuler cette opération ? Si ce n'est pas vous qui l'avez demandée, activez aussi le 2FA et changez d'identité." }],
            })).collect::<Vec<_>>(),
            "_note": "Si vous n'avez pas demandé une de ces opérations, quelqu'un utilise votre phrase de récupération : annulez-la, activez le 2FA, puis changez d'identité.",
        });
    }
    let locked = sh.phrase_proof.lock().unwrap().locked_minutes((sh.clock)());
    // Premier facteur seulement ; ensuite, un facteur en vigueur est exigé.
    let mut proof = vec!["fresh_node_move"];
    if !enabled {
        proof.extend(["prepare_2fa", s3m_protocol::mfa::ADD_KEY_ACTION]);
    }
    s3m_protocol::phrase_proof::add_to_forms(v, &proof, locked);
    crate::mfa::offer_key(v, crate::mfa::no_key(sh));
}

const PROOF_FILE: &str = "preuve-phrase.json";

fn load_proof(dir: &std::path::Path) -> s3m_protocol::phrase_proof::State {
    std::fs::read(dir.join(PROOF_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_proof(dir: &std::path::Path, st: &s3m_protocol::phrase_proof::State) {
    let tmp = dir.join(format!("{PROOF_FILE}.tmp"));
    if std::fs::write(&tmp, serde_json::to_vec_pretty(st).expect("sérialisable")).is_ok() {
        let _ = std::fs::rename(tmp, dir.join(PROOF_FILE));
    }
}

/// Ouverture de la grille : nouvelles positions à chaque fois.
fn open_phrase_proof(sh: &Shared) -> Result<Value, String> {
    let r = backup(sh).open((sh.clock)());
    save_proof(&sh.config.data_dir, &sh.phrase_proof.lock().unwrap());
    r
}

/// Vérifie les mots de la phrase demandés par la grille
/// (`securite.incidents-compromissions#preuve-phrase`).
pub(crate) fn verify_phrase_proof(sh: &Shared, v: &Value) -> Result<(), String> {
    let r = {
        let mut st = sh.phrase_proof.lock().unwrap();
        let r = st.verify(&sh.mnemonic, &|p| s3m_protocol::phrase_proof::answer_of(v, p), (sh.clock)());
        save_proof(&sh.config.data_dir, &st);
        r
    };
    r.map_err(|e| e.to_string())
}

/// Actions du 2FA.
pub fn security_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    if name == s3m_protocol::phrase_proof::OPEN_ACTION {
        return open_phrase_proof(sh);
    }
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let text = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let refresh = |sh: &Shared| security_refresh(sh, &rt);
    let active = sh.security.lock().unwrap().as_ref().is_some_and(|s| s.active);
    match name {
        "prepare_2fa" => {
            // MFA déjà actif : codes de secours gardés, facteur exigé à la
            // confirmation.
            let codes = if active {
                Vec::new()
            } else {
                verify_phrase_proof(sh, v)?;
                crate::mfa::recovery_codes()?
            };
            let mut secret = vec![0u8; 20];
            getrandom::getrandom(&mut secret).map_err(|e| e.to_string())?;
            let first = !codes.is_empty();
            *sh.twofa_setup.lock().unwrap() = Some((secret, codes));
            if !first {
                return Ok(json!({ "ok": true, "message": "Scannez le QR code, puis confirmez avec un code" }));
            }
            Ok(json!({ "ok": true, "message": "Scannez le QR code, notez les codes de secours, puis confirmez avec un code" }))
        }
        "ignore_migration" => {
            let _ = std::fs::write(sh.config.data_dir.join(MIGRATION_IGNORED_FILE), text("noeud"));
            Ok(json!({ "ok": true, "message": "Annonce ignorée" }))
        }
        "forget_2fa" => {
            twofa_flag(sh, false);
            Ok(json!({ "ok": true, "message": "Rappel retiré" }))
        }
        "cancel_2fa_setup" => {
            *sh.twofa_setup.lock().unwrap() = None;
            Ok(json!({ "ok": true, "message": "Activation annulée" }))
        }
        "confirm_2fa" => {
            let (secret, codes) = sh.twofa_setup.lock().unwrap().clone().ok_or("aucune activation en cours")?;
            let code = s3m_protocol::code_2fa::totp(&text("code")).ok_or(s3m_protocol::code_2fa::TOTP_EXPECTED)?;
            let factor = Factor::of(v)?;
            if active && factor.is_empty() {
                return Err("utilisez votre clé de sécurité, ou saisissez un code de secours".into());
            }
            rt.block_on(sh.session.set_2fa(&secret, &code, crate::mfa::recovery_hashes(&codes), &factor)).map_err(|_| {
                if active {
                    "refusé : vérifiez le code affiché maintenant par l'application, et votre clé de sécurité ou votre code de secours"
                } else {
                    "code refusé : vérifiez l'heure du téléphone et saisissez le code affiché maintenant"
                }
            })?;
            *sh.twofa_setup.lock().unwrap() = None;
            twofa_flag(sh, true);
            refresh(sh);
            Ok(json!({ "ok": true, "message": "2FA activé : les opérations sensibles demanderont désormais un code" }))
        }
        "remove_2fa" => {
            let factor = Factor::of(v)?;
            let app_only = crate::mfa::app_only(v);
            let r = rt.block_on(sh.session.remove_2fa(&factor, app_only)).map_err(|e| factor.refused(e))?;
            if app_only {
                refresh(sh);
                return Ok(json!({ "ok": true, "message": "Application retirée : vos clés de sécurité restent actives" }));
            }
            twofa_flag(sh, false);
            refresh(sh);
            Ok(json!({ "ok": true, "message": match r {
                None => "2FA retiré".to_string(),
                Some((_, due)) => format!("Retrait du 2FA programmé le {} (dans 7 jours), annulable", local_date(due)),
            } }))
        }
        _ => {
            let id: u64 = text("id").parse().map_err(|_| "opération inconnue")?;
            rt.block_on(sh.session.cancel_pending(id)).map_err(|e| format!("Nœud : {e}"))?;
            refresh(sh);
            Ok(json!({ "ok": true, "message": "Opération annulée" }))
        }
    }
}

/// Rotation programmée sans 2FA, en attente de son exécution par le Nœud.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct PendingRotation {
    /// Jusqu'à la 0.1.0-beta.6 ; ensuite, la phrase est dans
    /// [`PENDING_PHRASE_FILE`], rangée comme celle de l'identité.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub words: String,
    pub salt: String,
    /// Opération programmée par le Nœud ; 0 : demande partie, réponse pas
    /// encore reçue (`due` : date à partir de laquelle la trancher).
    pub id: u64,
    pub due: u64,
    /// Date de l'affichage de la nouvelle phrase, pour son historique.
    #[serde(default)]
    pub shown_at: u64,
}
pub const PENDING_ROTATION_FILE: &str = "rotation-en-attente.json";
pub const PENDING_PHRASE_FILE: &str = "rotation.seed";

fn save_pending(sh: &Shared, salt: &[u8; 16], id: u64, due: u64, shown_at: u64) -> Result<(), String> {
    let p = PendingRotation { words: String::new(), salt: hex::encode(salt), id, due, shown_at };
    std::fs::write(sh.config.data_dir.join(PENDING_ROTATION_FILE), serde_json::to_vec(&p).expect("sérialisable")).map_err(|e| e.to_string())
}

fn forget_pending(data_dir: &Path) {
    let _ = std::fs::remove_file(data_dir.join(PENDING_ROTATION_FILE));
    s3m_protocol::vault::remove(&data_dir.join(PENDING_PHRASE_FILE));
}

/// Date lisible (UTC) d'un instant Unix : « 29/11/2026 à 14:05 UTC ».
pub fn local_date(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    // Jours depuis 1970 → date civile (algorithme de H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{d:02}/{m:02}/{y} à {:02}:{:02} UTC", secs / 3_600, secs % 3_600 / 60)
}

/// Écriture locale de la nouvelle identité (le Nœud a transféré le compte) ;
/// `kc` : trousseau déjà écrit dans l'espace, sinon calculé ici et écrit
/// dans l'espace au redémarrage (`ensure_tree_keychain`). `version` : clé
/// maîtresse courante de la nouvelle identité, si le Nœud l'a donnée (un
/// appareil peut avoir manqué plusieurs rotations). `succession` : signée par
/// le Nœud, pour les partages donnés (`protocols.partage#apres-rotation`).
pub(crate) fn apply_rotation(sh: &Shared, new_words: &str, salt: &[u8; 16], kc: Option<&crate::keychain::Keychain>, version: Option<u16>, succession: &[u8]) -> Result<(), String> {
    let path = sh.config.source.clone().ok_or("fichier de configuration inconnu")?;
    let kc = match kc {
        Some(k) => k.clone(),
        None => {
            let (cur_keys, cur_version) = match &sh.drive {
                Some(d) => {
                    let d = d.lock().unwrap();
                    (d.keys(), d.key_version())
                }
                None => {
                    let m = master_key(&sh.mnemonic, KEY_VERSION).map_err(|e| e.to_string())?;
                    ([(KEY_VERSION, m)].into(), KEY_VERSION)
                }
            };
            let next = version.unwrap_or(0).max(cur_version + 1);
            let new_master = master_key(new_words, next).map_err(|e| e.to_string())?;
            crate::keychain::Keychain::wrap(&cur_keys, &new_master, next)?
        }
    };
    // Partages avant la phrase : interrompu entre les deux, tout est rejoué.
    let (_, new_user) = user_keys(new_words, 0).map_err(|e| e.to_string())?;
    let shares = {
        let mut s = sh.shares.lock().unwrap();
        s.rotate(&sh.priv_user, &new_user, succession);
        s.clone()
    };
    shares.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
    let seed = &sh.config.seed_file;
    // Nouvelle identité : nouvelle preuve. L'ancienne part d'abord : elle
    // ferait refuser la nouvelle phrase (`setup::foreign_phrase`).
    let _ = std::fs::remove_file(sh.config.data_dir.join("vdf_proof.bin"));
    let _ = std::fs::remove_file(sh.config.data_dir.join("vdf_proof.id"));
    // Ancienne phrase remplacée, pas conservée (compromise : le trousseau
    // garde les anciennes clés, `securite.incidents-compromissions#rotation-user`).
    s3m_protocol::vault::write(seed, new_words).map_err(|e| e.to_string())?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    raw["node"]["salt"] = json!(hex::encode(salt));
    raw["identity_index"] = json!(0);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&raw).expect("sérialisable"))
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::write(dir.join("attach.salt"), hex::encode(salt));
    }
    kc.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
    crate::old_keys::forget(&sh.config.data_dir);
    forget_pending(&sh.config.data_dir);
    Ok(())
}

/// Rotation programmée : annulée (plus en attente chez le Nœud) ou
/// exécutée (l'ancienne identité est révoquée) — appliquée ici.
pub async fn rotation_tick(sh: &Shared) {
    let p = sh.config.data_dir.join(PENDING_ROTATION_FILE);
    let Some(pending) = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<PendingRotation>(&b).ok()) else {
        return;
    };
    if pending.id == 0 && (sh.clock)() < pending.due {
        return;
    }
    match sh.session.list_pending().await {
        Ok(crate::exchange::Security { ops, .. }) => {
            if !ops.iter().any(|o| o.id == pending.id) {
                forget_pending(&sh.config.data_dir);
                eprintln!("{}", s3m_protocol::i18n::tr("changement d'identité programmé annulé"));
            }
        }
        Err(crate::exchange::ExchangeError::Refused(s3m_protocol::exchange::Refusal::Unauthorized)) => {
            // Ancienne identité révoquée : le Nœud a exécuté le changement.
            let Some(salt) = hex::decode(&pending.salt).ok().and_then(|b| <[u8; 16]>::try_from(b).ok()) else { return };
            // Nœud muet : nouvel essai au tour suivant.
            let Ok(succession) = sh.session.fetch_succession().await else { return };
            let words = tokio::task::block_in_place(|| match pending.words.is_empty() {
                false => Ok(pending.words.clone()),
                true => s3m_protocol::vault::read(&sh.config.data_dir.join(PENDING_PHRASE_FILE)).map_err(|e| e.to_string()),
            });
            if let Ok(w) = &words {
                if !crate::rotation::carry_root(sh, w, &salt).await {
                    return;
                }
            }
            let r = tokio::task::block_in_place(|| {
                let words = words?;
                apply_rotation(sh, &words, &salt, None, None, &succession)?;
                rotated_phrase_history(sh, &words, Kind::Created, (pending.shown_at > 0).then_some(pending.shown_at));
                Ok::<(), String>(())
            });
            match r {
                Ok(()) => {
                    eprintln!("{}", s3m_protocol::i18n::tr("changement d'identité exécuté par le Nœud : nouvelle identité appliquée"));
                    sh.restart_identity.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                Err(e) => eprintln!("{}", s3m_protocol::i18n::tr(&format!("changement d'identité : {e}"))),
            }
        }
        Err(_) => {}
    }
}

/// Texte affiché pendant le redémarrage d'une identité.
pub const RESTARTING_TEXT: &str = "Cette identité redémarre (nouvelle identité, nouveau Nœud ou nouvel accès aux fichiers). Cela prend quelques secondes, ou 1 à 2 minutes si une nouvelle preuve d'identité est calculée. Vos fichiers ne sont pas perdus : la page se met à jour seule.";

fn backup(sh: &Shared) -> Backup<'_> {
    Backup { owner: Owner::User, history: &sh.phrase_history, tries: &sh.phrase_proof, phrase: &sh.mnemonic }
}

/// Affichage, vérification et rappel de la phrase.
pub fn phrase_action(sh: &Shared, name: &str, v: &Value) -> Result<Value, String> {
    let r = backup(sh).act(name, v, &|| (sh.clock)(), &s3m_protocol::presence::ask);
    save_proof(&sh.config.data_dir, &sh.phrase_proof.lock().unwrap());
    r
}

/// Phrase de récupération : vérification, historique et bandeau
/// (`deploiement.packaging#sauvegarde-phrase`).
fn phrase_status(sh: &Shared, v: &mut Value) {
    let now = (sh.clock)();
    let names = sh.names.lock().unwrap().clone();
    let devices = sh.devices.lock().unwrap().clone();
    let device = |id: &[u8; 16]| match devices.iter().find(|d| d.device_id == *id) {
        _ if *id == sh.device_id => "cet appareil".to_string(),
        Some(d) if !d.name.is_empty() => d.name.clone(),
        _ => "autre appareil".to_string(),
    };
    let sheet = [
        ("identité", s3m_protocol::pseudo::display(&[Some(names.pseudo.as_str())], &sh.pub_user)),
        ("nœud", s3m_protocol::pseudo::display(&[Some(names.node_label.as_str())], &sh.pub_node)),
    ];
    backup(sh).show_in(v, now, &device, &sheet);
    if let Some(b) = phrase_backup::banner(Owner::User, &sh.phrase_history.lock().unwrap(), now) {
        let mut all = banners(v);
        all.push(b);
        v["bandeau"] = Value::Array(all);
    }
}

/// Commence l'historique de la phrase `words`, rangée dans `seed` : créée ici
/// ou reçue ([`Kind::Created`]), ou saisie ([`Kind::Typed`]).
pub fn start_phrase_history(seed: &Path, data_dir: &Path, (words, index): (&str, u32), first: Kind, now: u64) -> Result<History, String> {
    s3m_protocol::vault::private_dir(data_dir).map_err(|e| e.to_string())?;
    let (private, _) = user_keys(words, index).map_err(|e| e.to_string())?;
    let device = device_id(&device_key(data_dir).map_err(|e| e.to_string())?);
    History::start(&path_of(seed), &private, device, first, now).map_err(|e| format!("historique de la phrase : {e}"))
}

/// Nouvelle phrase en place après une rotation ; `shown` : date de son
/// affichage sur cet appareil. Un échec n'annule pas la rotation : sans
/// historique, la phrase sera à vérifier.
pub(crate) fn rotated_phrase_history(sh: &Shared, words: &str, first: Kind, shown: Option<u64>) {
    let now = (sh.clock)();
    let r = start_phrase_history(&sh.config.seed_file, &sh.config.data_dir, (words, 0), first, shown.unwrap_or(now))
        .and_then(|mut h| shown.map_or(Ok(()), |t| h.add(Kind::Shown, t)).map_err(|e| e.to_string()));
    if let Err(e) = r {
        eprintln!("{}", s3m_protocol::i18n::tr(&e));
    }
}

/// Version passée de la racine (`protocols.historique-versions`).
#[derive(Debug, Clone)]
pub struct Version {
    /// Racine ouvrable ; `None` : descripteur absent ou illisible.
    pub root: Option<Root>,
    pub hash: BlockHash,
    pub valid_from: u64,
    pub replaced_at: u64,
}

/// Historique lu chez le Nœud.
#[derive(Debug, Clone)]
pub struct HistoryView {
    pub at: u64,
    pub versions: Vec<Version>,
    pub retention_s: u64,
}

/// Dernières versions lues chez le Nœud, gardées entre deux démarrages
/// (`protocols.historique-versions#cote-connecteur`). Descripteurs scellés,
/// tels que le Nœud les rend : aucune clé ni aucun sel en clair.
pub const KNOWN_HISTORY_FILE: &str = "historique.json";

#[derive(Serialize, Deserialize)]
struct KnownHistory {
    at: u64,
    retention_s: u64,
    /// `(racine, descripteur scellé, valide depuis, remplacée le)`.
    versions: Vec<(String, String, u64, u64)>,
}

impl KnownHistory {
    fn open(self, sh: &Shared) -> HistoryView {
        let versions = self
            .versions
            .into_iter()
            .filter_map(|(root, seal, valid_from, replaced_at)| {
                let hash: BlockHash = hex::decode(root).ok()?.try_into().ok()?;
                let root = sh.session.open_seal(&hash, &hex::decode(seal).ok()?).map(|(salt, ver)| Root {
                    fs_root_hash: hash,
                    encryption_salt: salt,
                    key_version: ver,
                });
                Some(Version { root, hash, valid_from, replaced_at })
            })
            .collect();
        HistoryView { at: self.at, versions, retention_s: self.retention_s }
    }
}

/// Versions passées, relues chez le Nœud (et mises en cache).
pub fn read_versions(sh: &Shared) -> Result<HistoryView, String> {
    let h = fetch_versions(sh)?;
    *sh.history.lock().unwrap() = Some(h.clone());
    Ok(h)
}

/// Versions passées relues chez le Nœud et gardées sur le disque, sans
/// retarder le contrôle horaire ([`history_tick`]).
fn fetch_versions(sh: &Shared) -> Result<HistoryView, String> {
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let (list, retention_s) = rt
        .block_on(sh.session.list_roots())
        .map_err(|e| format!("Nœud : {e}"))?;
    let k = KnownHistory {
        at: (sh.clock)(),
        retention_s,
        versions: list
            .into_iter()
            .map(|v| (hex::encode(v.root), hex::encode(v.root_seal), v.valid_from, v.replaced_at))
            .collect(),
    };
    let json = serde_json::to_vec(&k).expect("sérialisable");
    let h = k.open(sh);
    let mut known = sh.history_known.lock().unwrap();
    let p = sh.config.data_dir.join(KNOWN_HISTORY_FILE);
    let tmp = p.with_extension("json.tmp");
    if std::fs::write(&tmp, json).is_ok() {
        let _ = std::fs::rename(tmp, p);
    }
    *known = Some(h.clone());
    Ok(h)
}

/// Dernières versions connues, sans demander au Nœud : expirées retirées.
pub fn known_versions(sh: &Shared) -> Option<HistoryView> {
    let mut known = sh.history_known.lock().unwrap();
    if known.is_none() {
        let b = std::fs::read(sh.config.data_dir.join(KNOWN_HISTORY_FILE)).ok()?;
        *known = Some(serde_json::from_slice::<KnownHistory>(&b).ok()?.open(sh));
    }
    let mut h = known.clone()?;
    let now = (sh.clock)();
    h.versions.retain(|v| v.replaced_at.saturating_add(h.retention_s) > now);
    Some(h)
}

/// Nœud injoignable, d'après la dernière requête ou la dernière sonde.
pub fn node_down(sh: &Shared) -> bool {
    sh.session.is_down() || sh.health.lock().unwrap().reachable == Some(false)
}

/// Historique demandé alors que le Nœud est injoignable et qu'aucune version
/// n'a encore été relevée.
pub const HISTORY_OFFLINE: &str = "Votre Nœud est hors ligne et aucune version n'a encore été relevée sur cet appareil : l'historique s'affichera à son retour.";

/// Blocs à ne jamais libérer : racine courante et versions gardées.
fn history_keep(
    drive: &mut crate::drive::Drive,
    h: &HistoryView,
) -> Option<std::collections::HashSet<BlockHash>> {
    let mut keep = drive.reachable()?;
    for r in h.versions.iter().filter_map(|v| v.root.as_ref()) {
        keep.extend(drive.reachable_of(r)?);
    }
    Some(keep)
}

/// Une fois par heure : conservation alignée sur le Nœud, blocs gardés
/// arrivés à échéance libérés.
fn history_tick(sh: &Shared, drive: &mut crate::drive::Drive, force: bool) {
    let now = (sh.clock)();
    let fresh = sh
        .history
        .lock()
        .unwrap()
        .as_ref()
        .is_some_and(|h| now < h.at + 3_600);
    if fresh && !force {
        return;
    }
    let Ok(h) = read_versions(sh) else { return };
    drive.set_retention(h.retention_s);
    if drive.pending() > 0 || drive.conflict.is_some() {
        return;
    }
    if let Some(keep) = history_keep(drive, &h) {
        let _ = drive.mature_held(now, None, &keep);
    }
}

/// Date limite d'une purge (0 : tout).
pub(crate) fn purge_before(v: &Value) -> u64 {
    v.get("avant")
        .and_then(|x| x.as_str().map(str::trim).and_then(|s| s.parse().ok()).or(x.as_u64()))
        .unwrap_or(0)
}

/// Purge de l'historique : versions remplacées avant `before` (0 : toutes)
/// oubliées chez le Nœud, leurs blocs libérés.
pub fn purge_versions(sh: &Shared, v: &Value) -> Result<Value, String> {
    let before = purge_before(v);
    sh.drive.as_ref().ok_or("accès aux fichiers non configuré")?;
    let rt = tokio::runtime::Handle::try_current().map_err(|e| e.to_string())?;
    let factor = Factor::of(v)?;
    // Purge déjà programmée : pas de seconde sans code.
    if factor.is_empty() {
        if let Some(due) = scheduled_purge(sh) {
            return Err(format!(
                "Une purge est déjà programmée le {} : annulez-la, ou présentez un code 2FA ou une clé de sécurité pour purger tout de suite",
                local_date(due)
            ));
        }
    }
    match rt.block_on(sh.session.purge_roots(before, &factor)) {
        Err(e) => return Err(factor.refused(e)),
        Ok(Some((id, due))) => {
            let _ = std::fs::write(sh.config.data_dir.join(PENDING_PURGE_FILE), json!({ "id": id, "avant": before }).to_string());
            security_refresh(sh, &rt);
            return Ok(json!({ "ok": true, "message": format!("Purge programmée le {} (dans 72 h) : sans 2FA, tous vos appareils sont prévenus et peuvent l'annuler (Mon compte)", local_date(due)) }))
        }
        Ok(None) => {
            // Purge faite : la purge programmée a été retirée par le Nœud.
            let _ = std::fs::remove_file(sh.config.data_dir.join(PENDING_PURGE_FILE));
            security_refresh(sh, &rt);
        }
    }
    let n = release_purged(sh, before)?;
    Ok(json!({ "ok": true, "message": format!(
        "{} : {n} bloc(s) libéré(s) (environ {} Mo)",
        if before == 0 { "Historique purgé".to_string() } else { "Versions antérieures purgées".to_string() },
        n as u64 * 64 / 1024) }))
}

/// Purge différée en attente d'exécution par le Nœud.
pub const PENDING_PURGE_FILE: &str = "purge-en-attente.json";

/// Purge différée sortie de la liste du Nœud (exécutée ou annulée) :
/// libère les blocs gardés que plus aucune version ne référence.
pub fn purge_tick(sh: &Shared, ops: &[s3m_protocol::exchange::PendingOp]) {
    let p = sh.config.data_dir.join(PENDING_PURGE_FILE);
    let Some(v) = std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok()) else { return };
    let id = v["id"].as_u64().unwrap_or(0);
    if ops.iter().any(|o| o.id == id) {
        return;
    }
    let _ = std::fs::remove_file(&p);
    let _ = tokio::task::block_in_place(|| release_purged(sh, v["avant"].as_u64().unwrap_or(0)));
}

/// Libère les blocs gardés hors des versions encore conservées.
fn release_purged(sh: &Shared, before: u64) -> Result<usize, String> {
    let d = sh.drive.as_ref().ok_or("accès aux fichiers non configuré")?;
    let h = read_versions(sh)?;
    let mut drive = d.lock().unwrap();
    let keep = history_keep(&mut drive, &h).ok_or("version courante illisible : rien n'est libéré")?;
    let n = drive
        .mature_held((sh.clock)(), Some(before), &keep)
        .map_err(|e| e.to_string())?;
    send_releases(sh, &mut drive);
    Ok(n)
}

/// Section « historique des versions » (page Fichiers).
fn history_status(sh: &Shared) -> Value {
    let held = sh
        .drive
        .as_ref()
        .map_or(0, |d| d.lock().unwrap().held_hashes().len());
    let h = known_versions(sh);
    let blocked = shown_health(sh).1;
    let offline = blocked.is_some() || node_down(sh);
    let rows: Vec<Value> = h
        .as_ref()
        .map(|h| {
            h.versions
                .iter()
                .map(|v| {
                    let mut row = json!({
                        "version du": format!("le {}", v.valid_from),
                        "remplacée le": format!("le {}", v.replaced_at),
                        "lisible": v.root.is_some(),
                    });
                    // La purge a lieu chez le Nœud.
                    if !offline {
                        row["_actions"] = json!([{ "nom": "purge_versions", "libellé": "Purger celle-ci et les plus anciennes",
                            "valeurs": { "avant": (v.replaced_at + 1).to_string() }, "champs": ["code 2FA"], "style": "danger",
                            "formats": { "code 2FA": s3m_protocol::code_2fa::format(true, true) },
                            "confirmer": "Purger définitivement cette version et toutes les plus anciennes ? Elles ne pourront plus être restaurées." }]);
                    }
                    row
                })
                .collect()
        })
        .unwrap_or_default();
    let purge_pending: Vec<Value> = cancel_forms(sh, "")
        .into_iter()
        .filter(|f| f["libellé"].as_str().is_some_and(|l| l.contains("purge")))
        .collect();
    let purge_due = scheduled_purge(sh);
    let mut forms = vec![json!({ "nom": "purge_versions", "libellé": if purge_due.is_some() { "Purger tout l'historique maintenant" } else { "Purger tout l'historique" }, "style": "danger",
        "formats": { "code 2FA": s3m_protocol::code_2fa::format(true, true) },
        "champs": ["code 2FA"], "fixes": { "avant": "0" }, "aide": { "code 2FA": "Si le 2FA est activé ; sans 2FA, la purge prend effet dans 72 h" },
        "confirmer": "Purger définitivement toutes les versions passées ? Seule la version actuelle de vos fichiers restera." })];
    if offline {
        forms[0] = json!({ "nom": "purge_versions", "libellé": "Purger tout l'historique", "style": "danger", "champs": [],
            "désactivé": blocked.unwrap_or("Votre Nœud est hors ligne : la purge a besoin de lui.") });
    }
    for f in purge_pending.into_iter().rev() {
        forms.insert(0, f);
    }
    let note = match (&h, offline) {
        _ if blocked.is_some() => blocked.unwrap_or_default(),
        (None, true) => HISTORY_OFFLINE,
        (Some(_), true) => "Votre Nœud est hors ligne : voici les dernières versions connues de cet appareil. Parcourez-les depuis l'Explorateur (bouton « Versions ») ; les fichiers présents sur cet appareil ou chez les partenaires de votre Nœud restent restaurables, les autres le seront à son retour.",
        _ => "Les versions passées de vos fichiers sont comptées dans votre quota. Parcourez-les et restaurez-les depuis l'Explorateur (bouton « Versions », ou « Versions… » sur un fichier ou un dossier).",
    };
    json!({
        "_contenu": {
            "liste relevée": h.as_ref().filter(|_| offline).map(|h| format!("le {}", h.at)),
            "purge programmée": purge_due.map(|d| format!("le {} (annulable)", local_date(d))),
            "conservation (jours)": h.as_ref().map(|h| h.retention_s / 86_400),
            "seuil de modification massive": mass_threshold(sh),
            "versions conservées": h.as_ref().map(|h| h.versions.len()),
            "espace occupé par l'historique (octets)": held as u64 * 65_536,
            "_note": note,
            "versions": rows,
        },
        "_formulaires": forms,
    })
}

fn send_releases(sh: &Shared, drive: &mut crate::drive::Drive) {
    let Ok(rt) = tokio::runtime::Handle::try_current() else {
        return;
    };
    loop {
        let batch = drive.pending_release(s3m_protocol::exchange::MAX_RELEASE_BLOCKS);
        if batch.is_empty() {
            return;
        }
        match rt.block_on(sh.session.release_blocks(&batch)) {
            Ok(_) => {
                if let Some(u) = &sh.unsent {
                    for h in &batch {
                        u.remove(h);
                    }
                }
                if drive.confirm_release(&batch).is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// Garde-fou avant l'envoi (`protocols.historique-versions#detection`) :
/// éléments existants touchés, à retenir dans la fenêtre une fois envoyés ;
/// `None` : modification massive, rien ne part avant la décision de
/// l'Utilisateur. L'espace est alors bloqué pour tous les appareils, celui-ci
/// désigné comme origine.
fn mass_gate(sh: &Shared, drive: &mut Drive) -> Option<Vec<String>> {
    use std::sync::atomic::Ordering::Relaxed;
    let approved = sh.mass_approved.swap(false, Relaxed);
    if sh.mass_change.load(Relaxed) && !approved {
        return None;
    }
    let mut touched = drive.touched_existing();
    {
        let mut ok = sh.mass_ok.lock().unwrap();
        if approved {
            ok.extend(touched.iter().cloned());
            sh.mass_change.store(false, Relaxed);
        }
        touched.retain(|p| !ok.contains(p));
    }
    let n = sh.mass_recent.lock().unwrap().count_with(&touched, (sh.clock)());
    if touched.is_empty() || n < mass_threshold(sh) {
        return Some(touched);
    }
    sh.mass_change.store(true, Relaxed);
    sh.paused.store(true, Relaxed);
    sh.mass_unreported.store(n, Relaxed);
    eprintln!("{}", s3m_protocol::i18n::tr("changement massif : synchronisation suspendue"));
    None
}

/// Signale au Nœud la modification retenue ici (blocage de l'espace) ; Nœud
/// injoignable : réessayé tant que l'Utilisateur n'a pas décidé.
pub async fn report_mass_change(sh: &Shared) {
    use std::sync::atomic::Ordering::Relaxed;
    let n = sh.mass_unreported.load(Relaxed);
    if n == 0 {
        return;
    }
    if let Ok(g) = sh.session.freeze_space(None, u32::try_from(n).unwrap_or(u32::MAX)).await {
        sh.mass_unreported.store(0, Relaxed);
        sh.held_freeze.store(g.alert.is_some(), Relaxed);
    }
}

/// Calme après la dernière modification avant le contrôle immédiat du seuil
/// (`protocols.historique-versions#detection`) : une suppression ou une copie
/// en cours n'est pas comptée à moitié.
pub const MASS_CHECK_QUIET: Duration = Duration::from_secs(3);

/// Contrôle immédiat du seuil, sans attendre l'échéance de l'envoi : retient
/// une modification massive ou ne fait rien ; n'envoie jamais de fichier.
/// `false` : synchronisation en cours (elle contrôle elle-même), à refaire.
pub fn check_mass_change(sh: &Shared) -> bool {
    let Some(d) = sh.drive.as_ref() else { return true };
    let Ok(_gate) = sh.sync_gate.try_lock() else { return false };
    if sh.paused.load(std::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    let mut g = d.lock().unwrap();
    if g.pending() > 0 {
        // Éléments ajoutés à la fenêtre seulement une fois envoyés.
        let _ = mass_gate(sh, &mut g);
    }
    true
}

/// Surveille les modifications de cet appareil et contrôle le seuil dès
/// [`MASS_CHECK_QUIET`] sans nouvelle modification.
async fn watch_mass_change(sh: Arc<Shared>) {
    let Some(d) = sh.drive.clone() else { return };
    let (mut seen, mut since, mut checked) = (0, tokio::time::Instant::now(), None);
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let rev = with_drive(&d, |g| g.revision()).await;
        if rev != seen {
            (seen, since) = (rev, tokio::time::Instant::now());
        }
        if checked == Some(rev) || since.elapsed() < MASS_CHECK_QUIET {
            continue;
        }
        let s2 = sh.clone();
        if tokio::task::spawn_blocking(move || check_mass_change(&s2)).await.unwrap_or(false) {
            checked = Some(rev);
            // Nœud injoignable : réessayé ensuite toutes les
            // [`REMOTE_ROOT_POLL_S`].
            report_mass_change(&sh).await;
        }
    }
}

pub fn sync_drive(sh: &Shared) -> Option<Result<usize, DriveError>> {
    let d = sh.drive.as_ref()?;
    let _gate = sh.sync_gate.lock().unwrap_or_else(|e| e.into_inner());
    use std::sync::atomic::Ordering::Relaxed;
    // Signalée au Nœud une fois l'espace local rendu : l'alerte s'affiche
    // sans attendre le réseau.
    let held = || {
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.block_on(report_mass_change(sh));
        }
        Some(Ok(0))
    };
    let open = mass_gate(sh, &mut d.lock().unwrap()).is_some();
    if !open {
        return held();
    }
    if !sh.sync_running.load(Relaxed) {
        *sh.sync_started_at.lock().unwrap() = (sh.clock)();
    }
    sh.syncing.store(true, Relaxed);
    // Contenu des fichiers envoyé d'avance, un fichier à la fois, l'espace
    // libre pendant chaque envoi : l'Explorateur et le lecteur restent
    // utilisables pendant un gros import. Échec : la synchronisation
    // ci-dessous réessaie et rapporte l'erreur.
    loop {
        let (job, io) = {
            let mut g = d.lock().unwrap();
            match g.preseal_next() {
                Ok(Some(j)) => (j, g.io()),
                _ => break,
            }
        };
        if job.upload(&*io).is_err() {
            break;
        }
        d.lock().unwrap().preseal_done(job);
    }
    let mut drive = d.lock().unwrap();
    // Modifications arrivées pendant l'envoi d'avance : comptées aussi.
    let Some(touched) = mass_gate(sh, &mut drive) else {
        sh.syncing.store(false, Relaxed);
        drop(drive);
        return held();
    };
    let _held = Held::new(&sh.drive_held);
    history_tick(sh, &mut drive, false);
    // Libérations en attente d'abord : elles rendent du quota.
    send_releases(sh, &mut drive);
    let before = drive.root_hash();
    let mut r = drive.sync();
    // Conflit : un autre appareil a écrit. Sa racine (et son sel) est relue
    // dans l'entrée User ; les modifications locales sont rejouées dessus.
    // Un appareil peut encore écrire entre-temps : trois essais, puis la
    // synchronisation suivante reprend.
    for _ in 0..3 {
        if !matches!(r, Err(DriveError::Conflict)) {
            break;
        }
        let Some(copies) = resolve_conflict(sh, &mut drive) else { break };
        if !copies.is_empty() {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("conflit résolu, copies gardées : {}", copies.join(", "))));
            sh.drive_status.lock().unwrap().conflict_copies = copies;
        }
        r = drive.sync();
    }
    if r.is_ok() {
        sh.mass_recent.lock().unwrap().add(touched, (sh.clock)());
        // Accord utilisé.
        sh.mass_ok.lock().unwrap().clear();
    }
    send_releases(sh, &mut drive);
    sh.syncing
        .store(false, std::sync::atomic::Ordering::Relaxed);
    let mut st = sh.drive_status.lock().unwrap();
    match &r {
        Ok(_) => {
            sh.scheduler.lock().unwrap().take_due(u64::MAX);
            st.last_sync = Some((sh.clock)());
            st.last_sync_error = None;
        }
        Err(e) => st.last_sync_error = Some(e.to_string()),
    }
    drop(st);
    let changed = r.is_ok() && drive.root_hash() != before;
    drop(_held);
    drop(drive);
    // Version remplacée à l'instant : relevée maintenant, pour rester
    // affichée si le Nœud s'arrête.
    if changed {
        let _ = fetch_versions(sh);
    }
    Some(r)
}

fn attach_status(sh: &Shared) -> Value {
    if !sh.config.auto_attach {
        return json!("désactivé");
    }
    let a = sh.attach.lock().unwrap().clone();
    json!({
        "en cours": a.in_progress,
        "quota attribué (octets)": a.attached_quota,
        "dernière tentative": if a.last_attempt == 0 { Value::Null } else { json!(a.last_attempt) },
        "erreur": a.last_error,
    })
}

/// Preuve d'identité, en cache ou calculée. Annuaire et rattachement la
/// demandent chacun de leur côté : le second attend le calcul du premier.
async fn user_proof(sh: &Shared) -> Result<s3m_core::vdf::VdfProof, String> {
    use std::sync::atomic::Ordering::SeqCst;
    struct Computing<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for Computing<'_> {
        fn drop(&mut self) {
            self.0.store(false, SeqCst);
        }
    }
    let _one = sh.proof_lock.lock().await;
    let cache = sh.config.data_dir.join("vdf_proof.bin");
    if let Some(p) = cached_user_proof(&cache, &sh.priv_user, &sh.pub_user) {
        return Ok(p);
    }
    sh.proof_computing.store(true, SeqCst);
    let _computing = Computing(&sh.proof_computing);
    ensure_user_proof(&cache, &sh.priv_user, &sh.pub_user).await
}

/// Déjà rattachée à son Nœud : prouvé une fois pour toutes par
/// l'autorisation de secours reçue (un Nœud hors ligne n'y change rien).
fn attached(sh: &Shared, h: &Health) -> bool {
    h.reachable == Some(true) || sh.config.data_dir.join("grant.bin").exists()
}

/// Identité nouvelle dont la preuve se calcule ou se vérifie : le Nœud ne
/// peut pas encore l'authentifier. Sa connexion est en attente ; il n'est pas
/// hors ligne (`deploiement.packaging#organisation`).
fn awaiting_proof(sh: &Shared, h: &Health) -> bool {
    !attached(sh, h) && (sh.proof_computing.load(std::sync::atomic::Ordering::SeqCst) || sh.attach.lock().unwrap().in_progress)
}

/// Observations à afficher et, si le Nœud n'est pas en cause, ce qui empêche
/// la connexion ([`AWAITING_PROOF`], [`ATTACH_REFUSED`]) : il n'est alors
/// annoncé ni en ligne, ni hors ligne.
pub(crate) fn shown_health(sh: &Shared) -> (Health, Option<&'static str>) {
    let mut h = sh.health.lock().unwrap().clone();
    let blocked = if awaiting_proof(sh, &h) {
        Some(AWAITING_PROOF)
    } else {
        h.refused.then_some(ATTACH_REFUSED)
    };
    if blocked.is_some() {
        h.reachable = None;
        h.inactivity_detected_at = None;
        h.last_error = None;
    }
    (h, blocked)
}

/// Rattachement automatique : preuve VDF (calculée une fois), signature
/// liant l'identité VDF à `pub_user` et au Nœud, requête `Attach`.
async fn auto_attach(sh: &Shared) -> Result<u64, String> {
    let proof = user_proof(sh).await?;
    let sig_priv = s3m_core::keys::derive_sig_priv_user(&sh.priv_user, &sh.pub_user)
        .map_err(|e| e.to_string())?;
    let sig_pub = s3m_protocol::dht::signer_id(&sig_priv);
    let signature = s3m_protocol::exchange::attach_signature(&sig_priv, &sh.pub_user, &sh.pub_node);
    let (quota, salt) = sh
        .session
        .attach(&sig_pub, &proof, signature)
        .await
        .map_err(|e| e.to_string())?;
    if salt.len() == 16 && salt != sh.salt {
        adopt_attach_salt(sh, &salt)?;
    }
    Ok(quota)
}

/// Sel d'un rattachement antérieur rendu par le Nœud
/// (`protocols.partenariat-automatique#sel-retrouve`) : écrit dans la
/// configuration, l'identité redémarre avec lui.
fn adopt_attach_salt(sh: &Shared, salt: &[u8]) -> Result<(), String> {
    let path = sh
        .config
        .source
        .clone()
        .ok_or("fichier de configuration inconnu")?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    raw["node"]["salt"] = json!(hex::encode(salt));
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&raw).expect("sérialisable"))
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::write(dir.join("attach.salt"), hex::encode(salt));
    }
    eprintln!("{}", s3m_protocol::i18n::tr("ancien sel de rattachement retrouvé : l'identité redémarre"));
    sh.restart_identity
        .store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// Multiaddrs du Nœud publiées dans son entrée DHT, directe d'abord ; celles
/// d'une famille d'adresses absente de cette machine en dernier.
pub fn node_candidates(pub_node: &[u8; 32], envelope: &[u8]) -> Vec<Multiaddr> {
    let Some((addrs, direct)) = s3m_protocol::entries::node_entry_addrs(envelope) else {
        return Vec::new();
    };
    let peer = libp2p::identity::ed25519::PublicKey::try_from_bytes(pub_node)
        .ok()
        .map(|k| libp2p::PeerId::from(libp2p::identity::PublicKey::from(k)));
    let mut out = Vec::new();
    if let (Some((ip, port)), Some(peer)) = (direct, peer) {
        let proto = if ip.contains(':') { "ip6" } else { "ip4" };
        if let Ok(a) = format!("/{proto}/{ip}/tcp/{port}/p2p/{peer}").parse() {
            out.push(a);
        }
    }
    out.extend(addrs.iter().filter_map(|a| a.parse().ok()));
    s3m_protocol::network::Families::of_this_machine().usable_first(&mut out);
    out
}

/// Période des recherches de Nœuds à configurer sur le réseau local.
pub const LAN_SEARCH_PERIOD_S: u64 = 120;

/// Recherche permanente, toutes les [`LAN_SEARCH_PERIOD_S`] : Nœuds du
/// réseau local du même réseau S3m (`network.bootstrap#reseau-local`), puis
/// Nœuds proposés (`network.decouverte-noeuds`) ; le tableau de bord propose
/// de configurer les Nœuds temporaires.
fn spawn_lan_search(sh: Arc<Shared>) {
    spawn_tracked(&sh.clone(), async move {
        loop {
            if let Ok(found) = crate::lan::scan(Duration::from_secs(4)).await {
                *sh.lan_to_configure.lock().unwrap() =
                    found.iter().filter(|n| n.to_configure).cloned().collect();
                *sh.lan_found.lock().unwrap() = found;
            }
            let lan = sh.lan_found.lock().unwrap().clone();
            let proposed = crate::discovery::discover(sh.dht.get(), &sh.pub_user, &lan).await;
            *sh.proposed.lock().unwrap() = proposed;
            tokio::time::sleep(Duration::from_secs(LAN_SEARCH_PERIOD_S)).await;
        }
    });
}

/// Nœuds proposés (section du tableau de bord), pour « Changer de Nœud ».
fn proposed_status(sh: &Shared) -> Value {
    let found = sh.proposed.lock().unwrap().clone();
    if found.is_empty() {
        return json!("aucun");
    }
    Value::Array(
        found
            .iter()
            .map(|n| {
                let state = if n.node_id == sh.pub_node {
                    json!("votre Nœud")
                } else if n.accepting_users {
                    json!("accepte de nouveaux utilisateurs")
                } else {
                    json!({ "_texte": "prêt", "_badge": "Fermé au rattachement automatique" })
                };
                json!({
                    "nœud": s3m_protocol::pseudo::display(&[n.name.as_deref()], &n.node_id),
                    "adresse": n.addr,
                    "trouvé par": n.origin.label(),
                    "état": state,
                })
            })
            .collect(),
    )
}

/// Nœuds à configurer trouvés sur le réseau local (section du tableau de
/// bord) : appairage par le code affiché sur le Nœud.
fn lan_to_configure_status(sh: &Shared) -> Value {
    let found = sh.lan_to_configure.lock().unwrap().clone();
    if found.is_empty() {
        return json!("aucun");
    }
    Value::Array(
        found
            .iter()
            .map(|n| {
                json!({
                    "nœud": format!("{}…", &hex::encode(n.node_id)[..16]),
                    "adresse": n.addr,
                    "état": "à configurer (code d'appairage)",
                    "_actions": [{ "nom": "configure_node", "libellé": "Ouvrir son assistant",
                                   "champs": ["code d'appairage"],
                                   "valeurs": { "adresse": n.addr } }],
                })
            })
            .collect(),
    )
}

/// Configure un Nœud temporaire du réseau local : appairage par son code,
/// puis ouverture de son assistant (`deploiement.appairage-admin`). Appelée
/// depuis un fil bloquant (API locale).
pub fn configure_node(sh: &Shared, v: &Value) -> Result<Value, String> {
    let addr = v.get("adresse").and_then(|x| x.as_str()).unwrap_or_default().trim().to_string();
    let code = v.get("code d'appairage").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let known = sh.lan_to_configure.lock().unwrap().iter().any(|n| n.addr == addr);
    if !known {
        return Err("numéro hors de la liste".into());
    }
    let addr: Multiaddr = addr.parse().map_err(|e| format!("adresse : {e}"))?;
    tokio::runtime::Handle::current().block_on(async move {
        let client = crate::admin_client::AdminClient::start()?;
        let session = client.pair(&addr, &code).await?;
        let url = crate::remote::serve_remote(session).await?;
        Ok(json!({ "ok": true, "message": "Nœud appairé : son assistant s'ouvre", "ouvrir": url }))
    })
}
const LEARNED_ADDR_FILE: &str = "node.addr";

/// Adresse du Nœud apprise sur le réseau local, si elle désigne le même
/// Nœud (`PeerId` identique) que `configured`.
pub fn learned_node_addr(data_dir: &Path, configured: &Multiaddr) -> Option<Multiaddr> {
    let a: Multiaddr = std::fs::read_to_string(data_dir.join(LEARNED_ADDR_FILE))
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let peer = |m: &Multiaddr| match m.iter().last() {
        Some(libp2p::multiaddr::Protocol::P2p(p)) => Some(p),
        _ => None,
    };
    (peer(&a).is_some() && peer(&a) == peer(configured)).then_some(a)
}

/// Retient l'adresse qui a répondu (préférée au prochain démarrage).
pub fn save_learned_node_addr(data_dir: &Path, addr: &Multiaddr) -> std::io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(data_dir.join(LEARNED_ADDR_FILE), addr.to_string())
}

/// Un tour de surveillance : joignabilité du Nœud, renouvellement de
/// l'autorisation de secours.
pub async fn watch_once(sh: &Shared) {
    let now = (sh.clock)();
    // Rotation programmée : annulée ou exécutée par le Nœud.
    rotation_tick(sh).await;
    migration_tick(sh, now).await;
    // Sonde : un hash nul n'existe jamais ; `NotFound` prouve que le Nœud
    // répond et accepte notre identifiant.
    let mut probe = sh.session.probe().await;
    // Rotation du sel d'attachement (`securite.rotation-attachement`).
    if salt_rotation_tick(sh, &probe, now).await {
        return;
    }
    // Identifiant refusé : pas encore rattaché — demande automatique (au
    // plus une tentative toutes les 10 minutes).
    let refused = matches!(probe, Err(ExchangeError::Refused(Refusal::Unauthorized)));
    let retry = {
        let a = sh.attach.lock().unwrap();
        !a.in_progress && now >= a.last_attempt + 600
    };
    // Identité remplacée depuis un autre appareil : nouvelle identité reçue,
    // ou phrase à saisir ; jamais une nouvelle demande de rattachement.
    if refused && crate::rotation::replaced_tick(sh).await {
        let mut h = sh.health.lock().unwrap();
        h.reachable = Some(false);
        h.refused = true;
        return;
    }
    // Ajouté par l'opérateur, ou connu sous un autre sel : aucune preuve à
    // calculer (`protocols.partenariat-automatique#manuel`).
    let mut refused = refused;
    if refused {
        if let Ok((quota, salt)) = sh.session.attach_known().await {
            if salt.len() == 16 && salt != sh.salt {
                if let Err(e) = adopt_attach_salt(sh, &salt) {
                    sh.attach.lock().unwrap().last_error = Some(e);
                }
                return;
            }
            let mut a = sh.attach.lock().unwrap();
            (a.attached_quota, a.last_error) = (Some(quota), None);
            refused = false;
        }
        if !refused {
            probe = sh.session.probe().await;
        }
    }
    if refused && sh.config.auto_attach && retry {
        {
            let mut a = sh.attach.lock().unwrap();
            a.in_progress = true;
            a.last_attempt = now;
        }
        let r = auto_attach(sh).await;
        {
            let mut a = sh.attach.lock().unwrap();
            a.in_progress = false;
            match r {
                Ok(q) => {
                    a.attached_quota = Some(q);
                    a.last_error = None;
                }
                Err(e) => a.last_error = Some(e),
            }
        }
        probe = sh.session.probe().await;
    }
    // Nœud injoignable à l'adresse courante : adresses publiées dans son
    // entrée DHT (directe, QUIC, relais — `network.traversee-nat`).
    if matches!(probe, Err(ExchangeError::Network(_))) {
        if let Some(client) = sh.dht.get() {
            if let Some(env) = client.get(sh.pub_node.to_vec()).await.ok().flatten() {
                let current = sh.session.node_addr();
                for a in node_candidates(&sh.pub_node, &env) {
                    if a == current {
                        continue;
                    }
                    sh.session.set_node_addr(a);
                    probe = sh.session.probe().await;
                    if !matches!(probe, Err(ExchangeError::Network(_))) {
                        break;
                    }
                }
                if matches!(probe, Err(ExchangeError::Network(_))) {
                    sh.session.set_node_addr(current);
                }
            }
        }
    }
    // Toujours injoignable : le Nœud a peut-être changé d'adresse sur le
    // réseau local (box, DHCP) — annonce mDNS de son identité, d'après la
    // recherche permanente (`network.bootstrap#reseau-local`) ; l'adresse
    // qui répond est retenue pour ce réseau S3m.
    if matches!(probe, Err(ExchangeError::Network(_))) {
        let current = sh.session.node_addr();
        let lan: Vec<Multiaddr> = sh
            .lan_found
            .lock()
            .unwrap()
            .iter()
            .filter(|n| n.node_id == sh.pub_node && !n.to_configure)
            .filter_map(|n| n.addr.parse().ok())
            .collect();
        for a in lan {
            if a == current {
                continue;
            }
            sh.session.set_node_addr(a.clone());
            probe = sh.session.probe().await;
            if !matches!(probe, Err(ExchangeError::Network(_))) {
                if let Err(e) = save_learned_node_addr(&sh.config.data_dir, &a) {
                    eprintln!("{}", s3m_protocol::i18n::tr(&format!("adresse du Nœud : {e}")));
                }
                break;
            }
            sh.session.set_node_addr(current.clone());
        }
    }
    let ok = matches!(probe, Err(ExchangeError::Refused(Refusal::NotFound)));
    {
        let mut h = sh.health.lock().unwrap();
        h.reachable = Some(ok);
        h.refused = matches!(probe, Err(ExchangeError::Refused(Refusal::Unauthorized)));
        if ok {
            h.last_contact = Some(now);
            h.inactivity_detected_at = None;
            h.last_error = None;
            h.partners_checked = false;
        } else {
            // Pas encore authentifiée : ce n'est pas une panne du Nœud.
            if awaiting_proof(sh, &h) {
                h.inactivity_detected_at = None;
            } else {
                h.inactivity_detected_at.get_or_insert(now);
            }
            h.last_error = probe.err().map(|e| e.to_string());
        }
    }
    // Points d'entrée de l'annuaire : gardés tant qu'il répond, rajoutés
    // quand le Nœud (souvent seul Nœud d'amorçage) est hors ligne.
    if let Some(dht) = sh.dht.get() {
        if ok {
            if let Ok(known) = dht.known_peers().await {
                let mut peers = sh.rescue.partner_addrs();
                peers.extend(known);
                save_dht_peers(&sh.config.data_dir, &peers);
            }
        } else {
            let _ = dht.add_peers(load_dht_peers(&sh.config.data_dir)).await;
        }
    }
    // Nœud hors ligne : la parité reste-t-elle lisible ?
    let (partners, dispersal) = if ok {
        (None, Some(sh.rescue.dispersal_partners(sh).await))
    } else {
        match sh.rescue.partners_online(sh).await {
            Ok(p) => (Some(p), Some(Ok(p.1))),
            Err(e) => (None, Some(Err(e))),
        }
    };
    {
        let mut h = sh.health.lock().unwrap();
        // Premier sondage de la panne : un échec de lecture survenu avant
        // lui ne suspend plus la lecture de secours.
        if !ok && !h.partners_checked && partners.is_some_and(|(up, _)| up > 0) {
            *sh.rescue.down.lock().unwrap() = None;
        }
        h.partners_checked = !ok;
        h.partners_online = partners;
        if dispersal.is_some() {
            h.dispersal_partners = dispersal;
        }
    }
    channel_tick(sh, now, ok).await;
    emergency_tracking_tick(sh, now, ok).await;
    rescue_plan_tick(sh, now, ok).await;
    crate::local_storage::tick(sh, ok, now).await;
    if ok {
        unsent_tick(sh).await;
        // Mode lecteur : éléments gardés hors connexion, nouveautés copiées.
        if access_mode(&sh.config) != "dossier" {
            if let Some(d) = sh.drive.clone() {
                let keep = sh.keep_offline.lock().unwrap().clone();
                if !keep.is_empty() {
                    let _ = tokio::task::spawn_blocking(move || {
                        for k in keep {
                            let files = d.lock().unwrap().files_under(&k);
                            for f in files {
                                let _ = d.lock().unwrap().fetch_local(&f);
                            }
                        }
                    })
                    .await;
                }
            }
        }
        always_free_tick(sh).await;
        if let Ok(list) = sh.session.list_devices().await {
            *sh.device_seen.lock().unwrap() = list.into_iter().map(|d| (d.peer_id.clone(), d)).collect();
        }
        if let Ok(st) = sh.session.list_pending().await {
            purge_tick(sh, &st.ops);
            if st.active {
                twofa_flag(sh, true);
            }
            // Un ancien Nœud refuse les défis : demandé une fois.
            if sh.session.keys_supported().is_none() {
                let _ = sh.session.mfa_challenge(s3m_protocol::mfa::MfaOperation::Purge, [0; 32]).await;
            }
            *sh.security.lock().unwrap() = Some(st);
        }
        // Lecture du quota et de l'occupation : validation sans changement
        // de racine (`base = new`).
        let root = match sh.drive.as_ref() {
            Some(d) => with_drive(d, |g| g.root_hash()).await,
            None => [0; 32],
        };
        // Racine dont le Nœud n'a pas le bloc : ne pas la lui transmettre.
        let missing = root != [0; 32]
            && matches!(
                sh.session.get_block(&root).await,
                Err(ExchangeError::Refused(Refusal::NotFound))
            );
        sh.health.lock().unwrap().files_missing = missing;
        if !missing {
            let r = sh.session.commit_root(&root, &root).await;
            let suspect = match &r {
                Ok((false, cur)) => <BlockHash>::try_from(cur.as_slice())
                    .ok()
                    .is_some_and(|c| {
                        tokio::task::block_in_place(|| rollback_suspected(sh, &root, &c))
                    }),
                _ => false,
            };
            sh.health.lock().unwrap().rollback = suspect;
        }
        let mut k = sh.keeper.lock().await;
        if k.refresh(&sh.session, now).await.is_ok() {
            if let Some(g) = &k.grant {
                let _ = save_grant(&sh.config.data_dir, g);
                *sh.grant_expiry.lock().unwrap() = open_grant(g, now).ok().map(|g| g.expires_at);
            }
        }
    }
}

fn state_dir(c: &Config) -> Result<(), DaemonError> {
    s3m_protocol::vault::private_dir(&c.data_dir)?;
    Ok(())
}

pub const ASSETS: &[Asset] = &[
    // Décodeur de QR code jsQR 1.4.0 (Apache-2.0, github.com/cozmo/jsQR).
    (
        "jsqr.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/jsqr.js"),
    ),
    (
        "logo.png",
        "image/png",
        include_bytes!("../dashboard/logo.png"),
    ),
    (
        "flux.html",
        "text/html; charset=utf-8",
        include_bytes!("../../node/dashboard/flux.html"),
    ),
    (
        "flux.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../../node/dashboard/flux.js"),
    ),
    (
        "explorer.html",
        "text/html; charset=utf-8",
        include_bytes!("../dashboard/explorer.html"),
    ),
    (
        "explorer.js",
        "text/javascript; charset=utf-8",
        include_bytes!("../dashboard/explorer.js"),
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
];

/// Démarre le Connecteur ; rend le contexte et l'URL du dashboard.
/// Retire `--net <réseau>` (ou `--net=<réseau>`) des arguments et fixe le
/// réseau du processus (`network.reseaux#executables`) ; mainnet sans option.
pub fn take_network(args: &mut Vec<String>) -> Result<s3m_protocol::network::Network, String> {
    let mut net = s3m_protocol::network::Network::Mainnet;
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = args[i].strip_prefix("--net=") {
            net = v.parse()?;
            args.remove(i);
        } else if args[i] == "--net" {
            let v = args.get(i + 1).ok_or("--net : réseau attendu (mainnet ou testnet)")?;
            net = v.parse()?;
            args.drain(i..i + 2);
        } else {
            i += 1;
        }
    }
    s3m_protocol::network::set_current(net);
    Ok(net)
}

/// Réseau des données (`network.reseaux#stockage`) : fichier `network` du
/// dossier de données, écrit au premier démarrage ; des données d'un autre
/// réseau font refuser le démarrage.
pub fn check_network(data_dir: &Path, n: s3m_protocol::network::Network) -> Result<(), DaemonError> {
    let marker = data_dir.join("network");
    match std::fs::read_to_string(&marker) {
        Ok(s) if s.trim() == n.name() => Ok(()),
        Ok(s) => Err(DaemonError::Config(format!(
            "données du réseau {net} : lancez le Connecteur avec --net {net}",
            net = s.trim()
        ))),
        Err(_) => {
            std::fs::create_dir_all(data_dir).map_err(|e| DaemonError::Config(e.to_string()))?;
            std::fs::write(&marker, n.name()).map_err(|e| DaemonError::Config(e.to_string()))?;
            Ok(())
        }
    }
}

pub async fn start(
    config: Config,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
) -> Result<(Arc<Shared>, String), DaemonError> {
    state_dir(&config)?;
    check_network(&config.data_dir, s3m_protocol::network::current())?;
    let mnemonic = s3m_protocol::vault::read(&config.seed_file).map_err(|e| DaemonError::Config(e.to_string()))?;
    let (priv_user, pub_user) = user_keys(&mnemonic, config.identity_index)?;
    if crate::setup::foreign_phrase(&config.data_dir, &priv_user, &pub_user) {
        return Err(DaemonError::Config("la phrase de récupération gardée sur cet ordinateur est celle d'une autre identité".into()));
    }
    // Après une rotation : version courante et anciennes clés du trousseau.
    let keychain = crate::keychain::Keychain::load(&config.data_dir);
    let version = keychain.as_ref().map_or(KEY_VERSION, |k| k.version);
    let master = master_key(&mnemonic, version)?;
    let all_keys = match &keychain {
        Some(k) => Some(k.keys(&master).map_err(DaemonError::Config)?),
        None => None,
    };
    let addr: Multiaddr = config
        .node
        .addr
        .parse()
        .map_err(|e| DaemonError::Config(format!("adresse du Nœud : {e}")))?;
    let addr = learned_node_addr(&config.data_dir, &addr).unwrap_or(addr);
    let pub_node: [u8; 32] = unhex(&config.node.node_id, 32)?.try_into().unwrap();
    let salt = unhex(&config.node.salt, 16)?;
    // Identité réseau stable de l'appareil, propre à ce Nœud : il reconnaît
    // ses appareils (alerte de nouvel appareil) sans pouvoir les relier à
    // ceux vus par un autre Nœud.
    let device = device_key(&config.data_dir)?;
    let keypair = libp2p::identity::Keypair::ed25519_from_bytes(network_seed(&device, &pub_node))
        .map_err(|e| DaemonError::Config(e.to_string()))?;
    let client = BlockClient::start_with(keypair)?;
    let session = NodeSession::new(client, addr, &priv_user, &pub_user, &pub_node, &salt)?.with_keys_dir(&config.data_dir);
    let device_id = device_id(&device);
    let devices = own_device(load_devices(&config.data_dir), device_id, &session.client().peer_id().to_bytes(), clock());
    let mut keeper = GrantKeeper::new(device);
    keeper.grant = load_grant(&config.data_dir);
    let expiry = keeper
        .grant
        .as_ref()
        .and_then(|g| open_grant(g, clock()).ok())
        .map(|g| g.expires_at);
    let fresh = fresh_start_prepare(&config);
    let rescue = Arc::new(crate::rescue::Rescue::default());
    let unsent = Arc::new(crate::unsent::Unsent::new(
        config.data_dir.join("unsent"),
        config.q_max_bytes,
    ));
    let drive = match mount_point_of(&config).is_some() || matches!(config.access.as_deref(), Some("dossier" | "web")) {
        false => None,
        true => Some(Arc::new(Mutex::new(
            crate::block_cache::BlockCache::open(&crate::local_storage::cache_dir(&config), config.cache_max_bytes)
                .map_err(crate::drive::DriveError::from)
                .and_then(|cache| {
                    Drive::open_with_cache(
                        Arc::new(NodeIo {
                            session: session.clone(),
                            runtime: tokio::runtime::Handle::current(),
                            rescue: Some(rescue.clone()),
                            unsent: Some(unsent.clone()),
                        }),
                        master,
                        config.data_dir.join("workspace"),
                        clock.clone(),
                        Arc::new(cache),
                    )
                })
            .map(|mut d| {
                // Historique gardé par défaut, aligné ensuite sur le Nœud
                // (`protocols.historique-versions`).
                d.set_retention(HISTORY_DEFAULT_S);
                if let Some(k) = all_keys.clone() {
                    d.set_keys(k, version);
                }
                // Bascule vide : fichiers repris de l'appareil recréés dans
                // l'espace vide (`protocols.migration-noeud#rien-de-recuperable`).
                if let Some(dir) = &fresh {
                    match d.import_salvage(dir) {
                        Ok(n) => {
                            let _ = std::fs::remove_dir_all(dir);
                            eprintln!("{}", s3m_protocol::i18n::tr(&format!("espace vide sur le nouveau Nœud : {n} fichier(s) repris de cet appareil")));
                        }
                        Err(e) => eprintln!("{}", s3m_protocol::i18n::tr(&format!("reprise des fichiers de l'appareil : {e}"))),
                    }
                }
                d
            })
            .map_err(|e| DaemonError::Config(format!("lecteur : {e}")))?,
        ))),
    };
    let shared = Arc::new(Shared {
        config: config.clone(),
        pub_user,
        drive,
        scheduler: Arc::new(Mutex::new(Scheduler::new(WriteBackConfig::default()))),
        drive_status: Mutex::new(DriveStatus::default()),
        paused: Default::default(),
        mass_change: Default::default(),
        mass_approved: Default::default(),
        mass_ok: Default::default(),
        mass_unreported: Default::default(),
        mass_recent: Default::default(),
        mass_recent_remote: Default::default(),
        held_freeze: Default::default(),
        mass_threshold: Mutex::new(load_mass_threshold(&config.data_dir)),
        history: Mutex::new(None),
        history_known: Mutex::new(None),
        unsent: Some(unsent),
        twofa_setup: Mutex::new(None),
        local_storage: Mutex::new(Default::default()),
        audit: Mutex::new(crate::audit::load(&config.data_dir, config.audit)),
        audit_wake: Default::default(),
        phrase_proof: Mutex::new(load_proof(&config.data_dir)),
        phrase_history: Mutex::new(History::open(&path_of(&config.seed_file), &priv_user, device_id, clock())),
        mfa: Default::default(),
        security: Mutex::new(None),
        device_seen: Mutex::new(std::collections::HashMap::new()),
        migration_offer: Mutex::new((crate::bootstrap::Migration::None, 0)),
        wake: tokio::sync::Notify::new(),
        devices: Mutex::new(devices),
        device_id,
        syncing: Default::default(),
        sync_requested: Default::default(),
        sync_running: Default::default(),
        sync_gate: Mutex::new(()),
        uploads: crate::uploads::Uploads::new(&config.data_dir.join("workspace")).map_err(|e| DaemonError::Config(format!("lecteur : {e}")))?,
        sync_started_at: Default::default(),
        cleanup: Default::default(),
        drive_held: Default::default(),
        last_status: Default::default(),
        rescue_planned: Default::default(),
        partner_watch: Default::default(),
        user_entry: Mutex::new(UserEntryState::default()),
        attach: Mutex::new(AttachState::default()),
        proof_lock: Default::default(),
        proof_computing: Default::default(),
        dht: std::sync::OnceLock::new(),
        emergency: Mutex::new(load_emergency(&config)),
        channel: Mutex::new(load_channel(&config)),
        names_known: load_names(&config).is_some().into(),
        names: Mutex::new(load_names(&config).unwrap_or_default()),
        shares: crate::share_ops::load(&config.data_dir),
        contacts: Mutex::new(crate::contacts::Contacts::load(&config.data_dir).for_identity(&pub_user)),
        contact_keys: Mutex::new(crate::contact_keys::ContactKeys::load(&config.data_dir)),
        s3: crate::s3_api::S3Api::load(&config.data_dir),
        share_turn: Default::default(),
        integrity: Default::default(),
        old_items: Default::default(),
        share_client: crate::exchange::BlockClient::start().ok().map(Arc::new),
        started_at: clock(),
        tasks: Mutex::new(Vec::new()),
        stoppers: Mutex::new(Vec::new()),
        node_entry_read_at: Mutex::new(0),
        lan_to_configure: Mutex::new(Vec::new()),
        lan_found: Mutex::new(Vec::new()),
        proposed: Mutex::new(Vec::new()),
        opener: Default::default(),
        change_node: Default::default(),
        restart_identity: Default::default(),
        move_session: Mutex::new(None),
        free_after_s: Arc::new(config.free_after_days.saturating_mul(86_400).into()),
        always_free: config.always_free.into(),
        free_dispersed_only: config.free_dispersed_only.into(),
        runtime: tokio::runtime::Handle::current(),
        last_free: Default::default(),
        keep_offline: Arc::new(Mutex::new(config.keep_offline.clone())),
        mount_point: Mutex::new(mount_point_of(&config)),
        odd_names: Arc::new(crate::windows_names::Watch::open(config.data_dir.join("noms-windows.json"))),
        remount: Mutex::new(None),
        priv_user,
        mnemonic: mnemonic.clone(),
        pub_node,
        salt: salt.clone(),
        session,
        keeper: tokio::sync::Mutex::new(keeper),
        rescue: rescue.clone(),
        grant_expiry: Mutex::new(expiry),
        health: Mutex::new(Health::default()),
        clock,
    });
    rescue.attach(Arc::downgrade(&shared));
    // Mesures de flux des 24 dernières heures (`protocols.mesures-flux#historique`).
    *shared.session.client().meter().lock().unwrap() = crate::usage::Meter::load(&shared.config.data_dir);
    crate::share_ops::install_tree(&shared);
    // Références faibles : le tableau de bord ne retient pas une identité
    // arrêtée.
    let st_fn: StatusFn = {
        let weak = Arc::downgrade(&shared);
        let idir = identity_dir(&shared);
        Arc::new(move || match weak.upgrade() {
            Some(sh) => page_status(&sh),
            // Démontée depuis S3m : explication et marche à suivre.
            None if !crate::identities::is_mounted(&idir) => json!({ "titre": "Identité démontée",
                "identité démontée": "Cette identité est démontée : ses fichiers ne sont pas accessibles sur cet ordinateur et elle n'est pas lancée au démarrage de S3m. Pour y accéder de nouveau, ouvrez le menu de l'icône S3m (barre des tâches), choisissez cette identité puis « Monter cette identité »." }),
            None => json!({ "titre": "Redémarrage de l'identité…", "redémarrage": true,
                "état": RESTARTING_TEXT }),
        })
    };
    let act_fn: ActionFn = {
        let weak = Arc::downgrade(&shared);
        Arc::new(move |name, v| {
            let sh = weak.upgrade().ok_or(RESTARTING_TEXT)?;
            if let Some(r) = crate::explorer::action(&sh, name, &v) {
                return r;
            }
            if let Some(r) = crate::share_ops::action(&sh, name, &v) {
                return r;
            }
            if let Some(r) = crate::local_storage::action(&sh, name, &v) {
                return r;
            }
            if let Some(r) = crate::audit::action(&sh, name, &v) {
                return r;
            }
            match name {
                "usage" => usage_view(&sh, &v),
                "set_mount_point" => set_mount_point(&sh, &v),
                "set_access" => set_access(&sh, &v),
                "add_contact" | "edit_contact" | "delete_contact" | "copy_my_id" | "save_my_qr"
                | "export_contacts" | "import_contacts" => contact_action(&sh, name, &v),
                n if crate::s3_api::ACTIONS.contains(&n) => crate::s3_api::action(&sh, name, &v),
                "free_space" => free_space_action(&sh, &v),
                "set_always_free" => set_always_free(&sh, &v),
                "set_free_dispersed_only" => set_free_dispersed_only(&sh, &v),
                "release_old_versions" => start_cleanup(&sh),
                "set_auto_free" => set_auto_free(&sh, &v),
                "keep_offline" => keep_action(&sh, &v, true),
                "unkeep_offline" => keep_action(&sh, &v, false),
                "sync_now" => {
                    sync_now(&sh);
                    Ok(json!({ "ok": true, "message": "Synchronisation lancée" }))
                }
                "purge_versions" => purge_versions(&sh, &v),
                "set_log_retention" => set_log_retention(&sh, &v),
                "rotate_identity" => rotate_identity(&sh, &v),
                crate::old_keys::DISMISS => crate::old_keys::dismiss(&sh),
                n if crate::rotation::ACTIONS.contains(&n) => crate::rotation::action(&sh, name, &v),
                "rename_device" | "forget_device" => device_action(&sh, name, &v),
                s3m_protocol::phrase_proof::OPEN_ACTION | "prepare_2fa" | "cancel_2fa_setup" | "confirm_2fa" | "remove_2fa" | "cancel_pending" | "forget_2fa" | "ignore_migration" => {
                    security_action(&sh, name, &v)
                }
                n if crate::mfa::ACTIONS.contains(&n) => crate::mfa::action(&sh, name, &v),
                "phrase_keyring" => {
                    s3m_protocol::vault::retry();
                    s3m_protocol::vault::protect_system(&sh.config.seed_file, sh.mnemonic.trim()).map_err(|e| e.to_string())?;
                    Ok(json!({ "ok": true, "message": "Phrase de récupération rangée dans le trousseau de votre bureau" }))
                }
                "phrase_plain" => {
                    s3m_protocol::vault::retry();
                    s3m_protocol::vault::to_plain(&sh.config.seed_file, &sh.mnemonic).map_err(|e| e.to_string())?;
                    Ok(json!({ "ok": true, "message": "Phrase de récupération remise dans un fichier de votre compte" }))
                }
                n if phrase_backup::ACTIONS.contains(&n) => phrase_action(&sh, n, &v),
                "resume_after_mass_change" | "approve_mass_change" | "lift_space_freeze" | "discard_mass_change" | "set_mass_change_threshold" => {
                    mass_change_action(&sh, name, &v)
                }
                "admin_node" => admin_node(&sh, &v),
                "configure_node" => configure_node(&sh, &v),
                "send_node_message"
                | "mark_message_read"
                | "mark_all_read"
                | "acknowledge_alert"
                | "accept_announce_replacement"
                | "refuse_announce_replacement" => channel_action(&sh, name, &v),
                "set_pseudo" | "set_node_label" => names_action(&sh, name, &v),
                "fs_browse" => s3m_protocol::local_fs::browse(&v),
                "fs_mkdir" => s3m_protocol::local_fs::mkdir(&v),
                "start_node_move" => start_node_move(&sh, &v),
                "cancel_node_move" => cancel_node_move(&sh),
                "renew_attachment_key" => renew_attachment_key(&sh),
                "dismiss_node_move" => dismiss_node_move(&sh),
                "wait_node_move" => Ok(json!({ "ok": true, "message": "Les tentatives continuent ; le choix reste proposé." })),
                "fresh_node_move" => fresh_node_move(&sh, &v),
                "change_node" => {
                    if v.get("je confirme").and_then(|x| x.as_bool()) != Some(true) {
                        return Err("cochez « je confirme » pour changer de Nœud".into());
                    }
                    sh.change_node
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(
                        json!({ "ok": true, "message": "Cette identité s'arrête puis l'assistant de choix du Nœud s'ouvre…" }),
                    )
                }
                _ => Err(format!("action inconnue : {name}")),
            }
        })
    };
    let (url, server) = local_http::serve_with_map(
        config.api_port,
        st_fn,
        act_fn,
        None,
        ASSETS,
        Some(&config.data_dir),
    )
    .await?;
    *shared.opener.lock().unwrap() = Some(server.opener());
    crate::s3_api::start(&shared);
    shared
        .stoppers
        .lock()
        .unwrap()
        .push(Box::new(move || server.stop()));
    if !config.dht_bootstrap.is_empty() {
        spawn_user_entry(shared.clone(), priv_user, pub_node, salt.clone());
    }
    spawn_lan_search(shared.clone());
    if shared.drive.is_some() {
        adopt_known_root(&shared).await;
        ensure_keys(&shared);
        mount_drive(&shared);
        spawn_tracked(&shared, watch_mass_change(shared.clone()));
        // Écriture différée : synchronisation quand un fichier modifié
        // atteint son échéance (`protocols.ecriture-differee`).
        let sh = shared.clone();
        spawn_tracked(&shared, async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if sh.paused.load(std::sync::atomic::Ordering::Relaxed) {
                    continue;
                }
                let due = !sh
                    .scheduler
                    .lock()
                    .unwrap()
                    .take_due((sh.clock)())
                    .is_empty();
                let pending = match sh.drive.as_ref() {
                    Some(d) => with_drive(d, |g| g.pending() > 0).await,
                    None => false,
                };
                // Rien de synchronisé depuis le démarrage : modifications restées
                // en attente avant l'arrêt, plus aucune échéance ne les porte.
                let retry = pending && {
                    let st = sh.drive_status.lock().unwrap();
                    st.last_sync_error.is_some() || st.last_sync.is_none()
                };
                if due || retry {
                    let s2 = sh.clone();
                    let _ = tokio::task::spawn_blocking(move || sync_drive(&s2)).await;
                }
            }
        });
    }
    let sh = shared.clone();
    spawn_tracked(&shared, async move {
        loop {
            watch_once(&sh).await;
            emergency_tick(&sh).await;
            crate::share_ops::tick(&sh).await;
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(sh.config.watch_interval_s.max(1))) => {}
                _ = sh.wake.notified() => {}
            }
        }
    });
    // Audit de la dispersion : contrôles arrivés à échéance, vus chaque
    // minute ; un audit demandé commence aussitôt.
    let sh = shared.clone();
    spawn_tracked(&shared, async move {
        let started = (sh.clock)();
        loop {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                _ = sh.audit_wake.notified() => {}
            }
            crate::audit::tick(&sh, started).await;
        }
    });
    // Sonde légère : le Nœud qui s'arrête ou revient est vu en quelques
    // secondes, et la surveillance complète repart aussitôt.
    let sh = shared.clone();
    spawn_tracked(&shared, async move {
        loop {
            tokio::time::sleep(Duration::from_secs(HEALTH_PROBE_S)).await;
            let ok = matches!(sh.session.probe().await, Err(ExchangeError::Refused(Refusal::NotFound)));
            let was = sh.health.lock().unwrap().reachable;
            if was.is_some() && was != Some(ok) || !ok && emergency_due(&sh).await {
                sh.wake.notify_one();
            }
        }
    });
    // Appareil au repos : modifications des autres appareils adoptées
    // (`protocols.write-queue#appareil-au-repos`).
    if shared.drive.is_some() {
        let sh = shared.clone();
        spawn_tracked(&shared, async move {
            loop {
                tokio::time::sleep(Duration::from_secs(REMOTE_ROOT_POLL_S)).await;
                let reachable = sh.health.lock().unwrap().reachable == Some(true);
                if reachable {
                    crate::repairs::tick(&sh).await;
                }
                if reachable {
                    report_mass_change(&sh).await;
                }
                if reachable && !sh.paused.load(std::sync::atomic::Ordering::Relaxed) {
                    follow_remote_root(&sh).await;
                    crate::old_keys::tick(&sh, false).await;
                    crate::contact_keys::tick(&sh).await;
                } else if reachable && sh.held_freeze.load(std::sync::atomic::Ordering::Relaxed) {
                    watch_held_freeze(&sh).await;
                }
            }
        });
    }
    // Migration conduite par cet appareil, avis `Migrated` des autres.
    {
        let sh = shared.clone();
        spawn_tracked(&shared, async move {
            loop {
                tokio::time::sleep(Duration::from_secs(NODE_MOVE_POLL_S)).await;
                node_move_tick(&sh).await;
            }
        });
    }
    // Partenaires du Nœud hôte absent : interrogés dès que son absence est
    // constatée, puis toutes les 30 s.
    let sh = shared.clone();
    spawn_tracked(&shared, async move {
        loop {
            let probed = !sh.partner_watch.lock().unwrap().is_empty();
            tokio::time::sleep(Duration::from_secs(if probed { MESSAGES_POLL_S } else { 3 })).await;
            let reachable = sh.health.lock().unwrap().reachable != Some(false);
            watch_partners(&sh, reachable).await;
        }
    });
    // Messages du Nœud : relevés toutes les 30 s quand il est joignable.
    let sh = shared.clone();
    spawn_tracked(&shared, async move {
        let mut tick: u64 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(MESSAGES_POLL_S)).await;
            tick += 1;
            let reachable = sh.health.lock().unwrap().reachable == Some(true);
            if reachable {
                poll_messages(&sh).await;
            }
            // Mesures du Nœud au même rythme (`protocols.mesures-flux#getusage`).
            poll_usage(&sh, reachable).await;
            if tick.is_multiple_of(10) {
                save_usage(&sh);
            }
        }
    });
    Ok((shared, url))
}

/// Lance une tâche de fond annulée par [`stop`].
fn spawn_tracked<F>(sh: &Shared, f: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let h = tokio::spawn(f);
    let mut t = sh.tasks.lock().unwrap();
    t.retain(|x| !x.is_finished());
    t.push(h.abort_handle());
}

/// Arrête l'identité sans quitter S3m (changement de Nœud) : tâches de
/// fond annulées, synchronisation en cours menée à son terme (60 s au
/// plus), lecteur démonté ou dossier synchronisé déconnecté, tableau de
/// bord fermé. Les fichiers de l'identité sont ensuite libres (mise de
/// côté de sa configuration) une fois la dernière référence relâchée.
/// Avant un démontage : contenu local déjà reçu par le Nœud libéré (rien de
/// lisible ne reste sur l'appareil, sauf les éléments gardés hors connexion
/// et les modifications pas encore envoyées). Rend `(modifications en
/// attente, message de libération)`.
/// `(modifications pas encore envoyées et lisibles ici, fichiers gardés en
/// attente d'une deuxième copie, bilan)`.
pub fn prepare_unmount(sh: &Shared) -> (usize, usize, String) {
    let r = free_space_action(sh, &json!({ "élément": "/" })).unwrap_or_default();
    // Après la libération : les fichiers déposés chez les Nœuds de secours
    // n'ont plus que des blocs chiffrés ici.
    let pending = sh.drive.as_ref().map_or(0, |d| d.lock().unwrap().pending_readable());
    let waiting = r["en attente d'une deuxième copie"].as_u64().unwrap_or(0) as usize;
    (pending, waiting, r["message"].as_str().unwrap_or_default().to_string())
}

/// Arrêt propre du programme (`protocols.ecriture-differee`) : lecteur
/// démonté d'abord, puis modifications en attente envoyées, sans dépasser
/// quelques secondes ; celles qui restent partiront au prochain démarrage.
pub async fn shutdown(sh: Arc<Shared>) {
    use std::sync::atomic::Ordering::SeqCst;
    let paused = sh.paused.swap(true, SeqCst);
    crate::s3_api::stop(&sh);
    let stoppers: Vec<_> = sh.stoppers.lock().unwrap().drain(..).collect();
    let _ = tokio::task::spawn_blocking(move || {
        for s in stoppers {
            s();
        }
    })
    .await;
    if !paused {
        let last = tokio::task::spawn_blocking(move || {
            if sh.drive.as_ref().is_some_and(|d| d.lock().unwrap().pending() > 0) {
                let _ = sync_drive(&sh);
            }
        });
        let _ = tokio::time::timeout(Duration::from_secs(6), last).await;
    }
}

pub async fn stop(sh: Arc<Shared>) {
    use std::sync::atomic::Ordering::SeqCst;
    crate::s3_api::stop(&sh);
    sh.paused.store(true, SeqCst);
    for t in sh.tasks.lock().unwrap().drain(..) {
        t.abort();
    }
    for _ in 0..600 {
        if !sh.syncing.load(SeqCst) && !sh.drive_held.load(SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let stoppers: Vec<_> = sh.stoppers.lock().unwrap().drain(..).collect();
    *sh.remount.lock().unwrap() = None;
    let _ = tokio::task::spawn_blocking(move || {
        for s in stoppers {
            s();
        }
    })
    .await;
    // Laisse les tâches annulées relâcher leurs références.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// WinFsp installé (dossier standard ou `WINFSP_DIR`) ?
pub fn winfsp_installed() -> bool {
    std::env::var_os("WINFSP_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("ProgramFiles(x86)").map(|p| PathBuf::from(p).join("WinFsp")))
        .is_some_and(|d| d.join("bin").join("winfsp-x64.dll").exists())
}

/// Accès aux fichiers retenu : `lecteur`, `dossier` ou `web`
/// (`protocols.acces-applicatif#mode-dossier`, `#mode-web`).
pub fn access_mode(c: &Config) -> &'static str {
    match c.access.as_deref() {
        Some("dossier") if cfg!(windows) => "dossier",
        Some("lecteur") => "lecteur",
        Some("web") => "web",
        // Sans réglage : lecteur s'il est possible, sinon dossier synchronisé
        // sous Windows, tableau de bord ailleurs.
        _ if crate::setup::drive_possible() => "lecteur",
        _ if cfg!(windows) => "dossier",
        // Aucun accès configuré : rien à monter ni à annoncer.
        None if c.mount_point.is_none() => "lecteur",
        _ => "web",
    }
}

/// Libellé affiché d'un mode d'accès (comme « accès choisi »).
pub fn access_label(mode: &str) -> &'static str {
    if mode == "dossier" {
        "dossier synchronisé"
    } else if mode == "web" {
        "web (tableau de bord seul)"
    } else if cfg!(windows) {
        "périphérique (lettre de lecteur)"
    } else {
        "périphérique (point de montage)"
    }
}

/// Emplacement du dossier synchronisé.
/// Par défaut `%USERPROFILE%\S3m` pour l'identité n° 1, ou
/// `%USERPROFILE%\S3m <n>` pour les autres (`…\identites\<n>\connector.json`) : Windows refuse
/// un dossier synchronisé dans un autre (`deploiement.packaging#plusieurs-identites`).
pub fn folder_path(c: &Config) -> PathBuf {
    c.folder.clone().unwrap_or_else(|| {
        let name = c
            .source
            .as_deref()
            .and_then(identity_number)
            .filter(|n| *n > 1)
            .map(|n| format!("S3m {n}"))
            .unwrap_or_else(|| "S3m".into());
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| c.data_dir.clone())
            .join(name)
    })
}

/// Numéro d'une identité d'après le chemin de sa configuration
/// (`…\identites\<n>\connector.json`) ; `None` pour une identité d'origine
/// encore à la racine (pas encore rangée).
pub fn identity_number(config_file: &Path) -> Option<u32> {
    let dir = config_file.parent()?;
    (dir.parent()?.file_name()? == "identites")
        .then(|| dir.file_name()?.to_str()?.parse().ok())
        .flatten()
}

/// Suffixe affiché après le nom d'une identité en accès web
/// (`deploiement.packaging#acces-web`) ; jamais ajouté au pseudo publié.
pub const WEB_ONLY_SUFFIX: &str = "(accès web uniquement)";

/// Nom affiché d'une identité : `pseudo · empreinte`, suivi de
/// « (accès web uniquement) » en accès web.
pub fn identity_label(sh: &Shared) -> String {
    let pseudo = sh.names.lock().unwrap().pseudo.clone();
    let name = s3m_protocol::pseudo::display(&[Some(pseudo.as_str())], &sh.pub_user);
    if access_mode(&sh.config) == "web" {
        format!("{name} {WEB_ONLY_SUFFIX}")
    } else {
        name
    }
}

/// Où ouvrir les fichiers : dossier synchronisé ou lettre du lecteur ;
/// `None` en accès web (l'Explorateur du tableau de bord).
pub fn files_location(sh: &Shared) -> Option<String> {
    if access_mode(&sh.config) == "web" {
        return None;
    }
    let folder = sh.drive_status.lock().unwrap().folder.clone();
    folder.or_else(|| sh.mount_point().map(|m| if cfg!(windows) { format!("{m}\\") } else { m }))
}

/// Lettre ou point de montage du lecteur, seulement en accès « lecteur »
/// (en accès « dossier », rien n'est monté).
fn drive_letter(sh: &Shared) -> Option<String> {
    let folder = sh.drive_status.lock().unwrap().folder.is_some();
    if folder || access_mode(&sh.config) != "lecteur" {
        None
    } else {
        sh.mount_point()
    }
}

/// Dossier de l'identité (celui de sa configuration).
fn identity_dir(sh: &Shared) -> PathBuf {
    sh.config
        .source
        .as_ref()
        .and_then(|p| p.parent())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| sh.config.data_dir.clone())
}

/// Accès aux fichiers en vigueur, au format de l'assistant.
fn current_access(sh: &Shared) -> crate::setup::AccessChoice {
    let access = access_mode(&sh.config);
    crate::setup::AccessChoice {
        access: Some(access.to_string()),
        folder: (access != "web").then(|| folder_path(&sh.config)),
        mount: if access == "lecteur" {
            sh.mount_point()
        } else {
            None
        },
    }
}

/// Change l'accès aux fichiers, avec le formulaire de l'assistant : seule
/// la lettre d'un lecteur déjà monté change sans relancer S3m.
fn set_access(sh: &Shared, v: &Value) -> Result<Value, String> {
    let c = crate::setup::parse_access(v)?;
    if let (Some(f), Some(src)) = (&c.folder, sh.config.source.as_deref()) {
        check_folder_free(src, f)?;
    }
    let now = current_access(sh);
    if c == now {
        return Ok(json!({ "ok": true, "message": "Rien à changer" }));
    }
    if c.access == now.access && c.access.as_deref() == Some("lecteur") && cfg!(windows) {
        let letter = c.mount.clone().unwrap_or_default();
        return set_mount_point(sh, &json!({ "lettre du lecteur": letter }));
    }
    let path = sh
        .config
        .source
        .clone()
        .ok_or("fichier de configuration inconnu")?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    raw["access"] = json!(c.access);
    // « Toujours libérer l'espace » : décoché à l'arrivée en dossier
    // synchronisé (sans effet ailleurs).
    if c.access.as_deref() == Some("dossier") && now.access.as_deref() != Some("dossier") {
        raw["always_free"] = json!(false);
    }
    if let Some(f) = &c.folder {
        raw["folder"] = json!(f);
    }
    if let Some(m) = &c.mount {
        raw["mount_point"] = json!(m);
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_string_pretty(&raw).expect("sérialisable"),
    )
    .and_then(|_| std::fs::rename(&tmp, &path))
    .map_err(|e| e.to_string())?;
    // S3m redémarre cette identité seule ; `s3m-connector` lancé à la main
    // l'appliquera à son prochain démarrage.
    sh.restart_identity
        .store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(
        json!({ "ok": true, "message": "Enregistré : l'accès aux fichiers de cette identité redémarre (quelques secondes)" }),
    )
}

/// Fichier, à côté de la configuration, du dernier dossier synchronisé
/// connecté.
pub const LAST_FOLDER_FILE: &str = "dossier-precedent.txt";

/// Anciens dossiers synchronisés de cette identité à retirer : dernier
/// dossier connecté et dossiers des configurations mises de côté, hors
/// dossiers en usage (`current`, toutes identités) et hors dossiers qui
/// contiennent ou sont contenus dans un dossier en usage.
pub fn stale_folders(config_dir: &Path, current: &[PathBuf]) -> Vec<PathBuf> {
    let norm = |p: &Path| {
        p.to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_lowercase()
    };
    let mut found: Vec<PathBuf> = Vec::new();
    if let Ok(t) = std::fs::read_to_string(config_dir.join(LAST_FOLDER_FILE)) {
        if !t.trim().is_empty() {
            found.push(PathBuf::from(t.trim()));
        }
    }
    if let Ok(rd) = std::fs::read_dir(config_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with("connector.") && n.ends_with(".json") && n != "connector.json" {
                let f = std::fs::read(e.path())
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .and_then(|v| v.get("folder")?.as_str().map(PathBuf::from));
                found.extend(f);
            }
        }
    }
    let cur: Vec<String> = current.iter().map(|p| norm(p)).collect();
    let mut out: Vec<PathBuf> = Vec::new();
    for f in found {
        let n = norm(&f);
        let related = cur.iter().any(|c| {
            *c == n || c.starts_with(&format!("{n}\\")) || n.starts_with(&format!("{c}\\"))
        });
        if !n.is_empty() && !related && !out.iter().any(|o| norm(o) == n) {
            out.push(f);
        }
    }
    out
}

/// Fichiers de configuration des autres identités de ce poste que celle de
/// `config_file` (dont celle d'origine, encore à la racine ou non).
fn other_configs(config_file: &Path) -> Vec<PathBuf> {
    let Some(dir) = config_file.parent() else {
        return vec![];
    };
    let base = match identity_number(config_file) {
        Some(_) => dir.parent().and_then(Path::parent).unwrap_or(dir),
        None => dir,
    };
    let mut cfgs = vec![base.join("connector.json")];
    if let Ok(rd) = std::fs::read_dir(base.join("identites")) {
        // `<n>.retiree-…` : identité archivée, son dossier est libre.
        cfgs.extend(rd.flatten().map(|e| e.path().join("connector.json")).filter(|p| identity_number(p).is_some()));
    }
    cfgs.retain(|p| p != config_file);
    cfgs
}

/// Refuse un dossier synchronisé déjà pris par une autre identité de ce
/// poste, ou imbriqué avec le sien : Windows n'accepte qu'un Connecteur par
/// dossier (`deploiement.packaging#plusieurs-identites`).
pub fn check_folder_free(config_file: &Path, folder: &Path) -> Result<(), String> {
    // Casse et séparateurs indifférents ; « \ » final contre `ID1` / `ID10`.
    let norm = |p: &Path| {
        let s = p.to_string_lossy().replace('/', "\\").to_lowercase();
        format!("{}\\", s.trim_end_matches('\\'))
    };
    let want = norm(folder);
    for c in other_configs(config_file).iter().filter_map(|p| Config::load(p).ok()) {
        if access_mode(&c) != "dossier" {
            continue;
        }
        let used = folder_path(&c);
        let u = norm(&used);
        if u == want {
            return Err(format!("Dossier déjà utilisé par une autre identité de S3m ({}) : choisissez-en un autre", used.display()));
        }
        if u.starts_with(&want) || want.starts_with(&u) {
            return Err(format!("Dossier imbriqué avec celui d'une autre identité de S3m ({}) : choisissez-en un autre", used.display()));
        }
    }
    Ok(())
}

/// Dossiers synchronisés en usage par toutes les identités de ce poste.
#[cfg_attr(not(all(windows, feature = "folder")), allow(dead_code))]
fn folders_in_use(c: &Config) -> Vec<PathBuf> {
    // Le dossier de cette identité n'est en usage qu'en mode dossier : passée
    // en lecteur, son ancien dossier est retiré.
    let own = access_mode(c) == "dossier";
    let mut out: Vec<PathBuf> = own.then(|| folder_path(c)).into_iter().collect();
    let Some(src) = c.source.as_deref() else {
        return out;
    };
    for p in other_configs(src) {
        if let Some(f) = std::fs::read(&p)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.get("folder")?.as_str().map(PathBuf::from))
        {
            out.push(f);
        }
    }
    out
}

/// Ancien dossier (choix changé, ou passage en lecteur) : retiré de
/// Windows, sinon il resterait un dossier synchronisé sans Connecteur, en
/// erreur à l'ouverture.
#[cfg(all(windows, feature = "folder"))]
fn retire_stale_folders(sh: &Shared) {
    if let Some(dir) = sh.config.source.as_deref().and_then(Path::parent) {
        for old in stale_folders(dir, &folders_in_use(&sh.config)) {
            match crate::cloud_folder::retire(&old) {
                Ok(true) => eprintln!("{}", s3m_protocol::i18n::tr(&format!("ancien dossier synchronisé retiré : {}", old.display()))),
                Ok(false) => {}
                Err(e) => eprintln!("{}", s3m_protocol::i18n::tr(&format!("ancien dossier {} : {e}", old.display()))),
            }
        }
    }
}

#[cfg(not(all(windows, feature = "folder")))]
#[allow(dead_code)]
fn retire_stale_folders(_: &Shared) {}

/// Instants de téléchargement du dossier synchronisé (données de l'identité).
pub const HYDRATED_FILE: &str = "telechargements.json";

/// Section « libération d'espace » (mode dossier).
fn free_status(sh: &Shared) -> Value {
    let days = sh.free_after_s.load(std::sync::atomic::Ordering::Relaxed) / 86_400;
    let last = *sh.last_free.lock().unwrap();
    json!({
        "libération automatique": if days == 0 { "désactivée".to_string() } else {
            format!("fichiers ni ouverts ni téléchargés depuis {days} jour(s)") },
        "dernière libération automatique": last.map(|(t, _)| t),
        "fichiers libérés": last.map(|(_, f)| f.files),
        "place libérée (octets)": last.map(|(_, f)| f.bytes),
    })
}

/// Section « toujours sur cet appareil » (mode dossier).
fn keep_status(sh: &Shared) -> Value {
    json!(sh
        .keep_offline
        .lock()
        .unwrap()
        .iter()
        .map(|p| json!({ "élément": p,
            "_actions": [{ "nom": "unkeep_offline", "libellé": "Ne plus garder", "valeurs": { "élément": p },
                "confirmer": "Ne plus garder cet élément sur cet appareil ? Il redevient libérable ; rien n'est supprimé." }] }))
        .collect::<Vec<_>>())
}

/// Dossier gardé hors connexion qui contient `path` (lui-même exclu).
fn kept_ancestor(sh: &Shared, path: &str) -> Option<String> {
    let p = path.to_lowercase();
    sh.keep_offline
        .lock()
        .unwrap()
        .iter()
        .find(|k| {
            let k = k.trim_end_matches('/').to_lowercase();
            !k.is_empty() && p != k && p.starts_with(&format!("{k}/"))
        })
        .cloned()
}

/// Ne plus garder un élément d'un dossier gardé : impossible tant que le
/// dossier l'est (tout son sous-arbre est gardé) — l'utilisateur est averti.
fn check_unkeep(sh: &Shared, v: &Value, keep: bool) -> Result<(), String> {
    if keep {
        return Ok(());
    }
    let path = item_path(v)?;
    match kept_ancestor(sh, &path) {
        Some(a) => Err(format!(
            "« {} » est gardé hors connexion parce que le dossier « {a} » l'est, avec tout son contenu. Choisissez « Ne plus garder hors connexion » sur « {a} » (vous pourrez ensuite garder seulement certains de ses éléments).",
            path.rsplit('/').next().unwrap_or(&path)
        )),
        None => Ok(()),
    }
}

/// Garde un élément sur cet appareil, ou cesse de le garder.
#[cfg(all(windows, feature = "folder"))]
fn keep_action(sh: &Shared, v: &Value, keep: bool) -> Result<Value, String> {
    check_unkeep(sh, v, keep)?;
    if access_mode(&sh.config) != "dossier" {
        return drive_keep(sh, v, keep);
    }
    let raw = v
        .get("élément")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    let path = format!("/{}", raw.trim_matches('/'));
    if path == "/" {
        return Err("choisissez un fichier ou un dossier (« Parcourir… »)".into());
    }
    if path.starts_with(crate::drive::SHARED_DIR) {
        return Err("les partages reçus ne peuvent pas être gardés hors ligne".into());
    }
    let root = folder_path(&sh.config);
    let mut target = root.clone();
    for part in path.split('/').filter(|p| !p.is_empty()) {
        target.push(part);
    }
    if !target.exists() {
        return Err(format!("introuvable : {}", target.display()));
    }
    let list = {
        let mut k = sh.keep_offline.lock().unwrap();
        k.retain(|x| !x.eq_ignore_ascii_case(&path));
        if keep {
            k.push(path.clone());
        }
        k.clone()
    };
    write_config_key(sh, "keep_offline", json!(list))?;
    // Épinglage et téléchargement : peut être long, en arrière-plan.
    std::thread::spawn(move || {
        let _ = crate::cloud_folder::set_keep(&target, keep);
    });
    Ok(json!({ "ok": true, "message": if keep {
        format!("{path} est gardé sur cet appareil : téléchargement en cours, jamais libéré")
    } else {
        format!("{path} n'est plus gardé : il redevient libérable")
    } }))
}

#[cfg(not(all(windows, feature = "folder")))]
fn keep_action(sh: &Shared, v: &Value, keep: bool) -> Result<Value, String> {
    check_unkeep(sh, v, keep)?;
    drive_keep(sh, v, keep)
}

fn item_path(v: &Value) -> Result<String, String> {
    let raw = v.get("dossier").or_else(|| v.get("élément")).and_then(|x| x.as_str()).unwrap_or("").trim();
    let path = format!("/{}", raw.trim_matches('/'));
    if path.starts_with(crate::drive::SHARED_DIR) {
        return Err("les partages reçus ne peuvent pas être gardés hors connexion".into());
    }
    Ok(path)
}

/// Mode lecteur : « Rendre disponible hors connexion » (copie locale de
/// tout le contenu, jamais libérée) ou retrait de cette marque.
fn drive_keep(sh: &Shared, v: &Value, keep: bool) -> Result<Value, String> {
    let path = item_path(v)?;
    if path == "/" {
        return Err("choisissez un fichier ou un dossier".into());
    }
    let d = sh.drive.clone().ok_or("accès aux fichiers non configuré")?;
    let list = {
        let mut k = sh.keep_offline.lock().unwrap();
        k.retain(|x| !x.eq_ignore_ascii_case(&path));
        if keep {
            k.push(path.clone());
        }
        k.clone()
    };
    write_config_key(sh, "keep_offline", json!(list))?;
    if keep {
        // Copie en arrière-plan, fichier par fichier (verrou rendu entre deux).
        let p = path.clone();
        std::thread::spawn(move || {
            let files = d.lock().unwrap().files_under(&p);
            for f in files {
                let _ = d.lock().unwrap().fetch_local(&f);
            }
        });
    }
    Ok(json!({ "ok": true, "message": if keep {
        format!("{path} est disponible hors connexion : copie sur cet appareil en cours, jamais libérée")
    } else {
        format!("{path} n'est plus gardé hors connexion : son espace peut être libéré")
    } }))
}

/// Mode lecteur : libère les copies locales sous l'élément (hors éléments
/// gardés et modifications pas encore envoyées).
pub fn drive_free(sh: &Shared, v: &Value) -> Result<Value, String> {
    let path = item_path(v)?;
    let d = sh.drive.clone().ok_or("accès aux fichiers non configuré")?;
    let keep = sh.keep_offline.lock().unwrap().clone();
    let kept = |f: &str| {
        keep.iter().any(|k| {
            let k = k.trim_end_matches('/').to_lowercase();
            let f = f.to_lowercase();
            f == k || f.starts_with(&format!("{k}/"))
        })
    };
    let files = d.lock().unwrap().files_under(&path);
    let (mut n, mut bytes, mut waiting) = (0u64, 0u64, 0u64);
    for f in files.iter().filter(|f| !kept(f)) {
        // Rien de local : rien à garder ni à demander au Nœud.
        if !d.lock().unwrap().is_local(f) {
            continue;
        }
        let Some(sealed) = prepare_free(sh, f, false) else {
            waiting += 1;
            continue;
        };
        let b = sealed + d.lock().unwrap().free_local(f);
        if b > 0 {
            n += 1;
            bytes += b;
        }
    }
    Ok(freed_reply(n, bytes, waiting))
}

/// Bilan d'une libération d'espace.
fn freed_reply(files: u64, bytes: u64, waiting: u64) -> Value {
    let mut m = format!(
        "{files} fichier(s) libéré(s), {:.1} Mo : ils restent visibles et reviennent à l'ouverture",
        bytes as f64 / 1_048_576.0
    );
    if waiting > 0 {
        m.push_str(&format!(" ; {waiting} fichier(s) gardé(s) en attente d'une deuxième copie"));
    }
    json!({ "ok": true, "message": m, "en attente d'une deuxième copie": waiting })
}

/// Chaque bloc existe en deux copies au moins, sans compter le fichier
/// lisible : dispersé chez les partenaires du Nœud, ou reçu par le Nœud et
/// gardé chiffré ici (`here`). `status` : réponse `BlockStatus`, `(détenu,
/// pas encore dispersé)` par bloc ; `None` : Nœud injoignable, seuls
/// comptent les blocs gardés ici (il les a reçus, et ils ne sont retirés
/// d'ici qu'une fois dispersés).
pub fn two_copies(
    blocks: &[BlockHash],
    status: impl Fn(&[BlockHash]) -> Option<Vec<(bool, bool)>>,
    here: impl Fn(&BlockHash) -> bool,
) -> bool {
    blocks.chunks(s3m_protocol::exchange::MAX_RELEASE_BLOCKS).all(|c| match status(c) {
        Some(s) => s.len() == c.len() && s.iter().zip(c).all(|(&(held, pending), h)| held && (!pending || here(h))),
        None => c.iter().all(&here),
    })
}

/// Le fichier `path` (chemin du lecteur) peut quitter cet appareil
/// ([`prepare_free`]).
pub fn may_free(sh: &Shared, path: &str) -> bool {
    prepare_free(sh, path, false).is_some()
}

/// Prépare la libération de `path` (chemin du lecteur) ; `None` : il doit
/// rester. En attente d'envoi mais déposé chez les Nœuds de secours : sa
/// copie de travail en clair est remplacée par ses blocs chiffrés de la
/// zone d'urgence (`protocols.espace-secours#liberation`) ; rend les octets
/// ainsi libérés. Sinon, option « Libérer l'espace seulement si le fichier
/// existe en deux copies » (ou `strict`) : [`two_copies`].
fn prepare_free(sh: &Shared, path: &str, strict: bool) -> Option<u64> {
    let Some(d) = sh.drive.as_ref() else { return Some(0) };
    let sealed = d.lock().unwrap().seal_deposited(path);
    if sealed.is_some() {
        return sealed;
    }
    if !strict && !sh.free_dispersed_only.load(std::sync::atomic::Ordering::Relaxed) {
        return Some(0);
    }
    let blocks = d.lock().unwrap().file_blocks(path)?;
    let here = |h: &BlockHash| sh.unsent.as_ref().is_some_and(|u| u.has(h));
    two_copies(&blocks, |c| if node_down(sh) { None } else { sh.wait(sh.session.block_status(c)).ok() }, here)
        .then_some(0)
}

/// Écrit une clé de `connector.json`.
#[cfg_attr(not(all(windows, feature = "folder")), allow(dead_code))]
pub(crate) fn write_config_key(sh: &Shared, key: &str, value: Value) -> Result<(), String> {
    let path = sh
        .config
        .source
        .clone()
        .ok_or("fichier de configuration inconnu")?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    raw[key] = value;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_string_pretty(&raw).expect("sérialisable"),
    )
    .and_then(|_| std::fs::rename(&tmp, &path))
    .map_err(|e| e.to_string())
}

/// Libère la place des fichiers à jour du dossier synchronisé (tout, ou un
/// dossier), sans les supprimer.
fn free_space_action(sh: &Shared, v: &Value) -> Result<Value, String> {
    free_space_rule(sh, v, false)
}

/// `strict` : seulement les fichiers en deux copies, option cochée ou non.
#[cfg(all(windows, feature = "folder"))]
fn free_space_rule(sh: &Shared, v: &Value, strict: bool) -> Result<Value, String> {
    if access_mode(&sh.config) != "dossier" {
        return drive_free(sh, v);
    }
    let root = folder_path(&sh.config);
    // `dossier` (page Accès aux fichiers) ou `élément` (Explorateur) :
    // dossier ou fichier de l'espace.
    let rel = v
        .get("dossier")
        .or_else(|| v.get("élément"))
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim();
    let mut dir = root.clone();
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        dir.push(part);
    }
    if !dir.exists() {
        return Err(format!("élément introuvable : {}", dir.display()));
    }
    let keep = sh.keep_offline.lock().unwrap().clone();
    let f = crate::cloud_folder::free_space_if(
        &root,
        &dir,
        None,
        (sh.clock)(),
        &Default::default(),
        &keep,
        &|p| prepare_free(sh, p, strict).is_some(),
    );
    Ok(freed_reply(f.files, f.bytes, f.kept))
}

#[cfg(not(all(windows, feature = "folder")))]
fn free_space_rule(sh: &Shared, v: &Value, _strict: bool) -> Result<Value, String> {
    drive_free(sh, v)
}

/// Infobulle de « Toujours libérer l'espace » hors dossier synchronisé.
pub const ALWAYS_FREE_FOLDER_ONLY: &str = "Seul un dossier synchronisé garde des données écrites physiquement sur le disque local (accès et dépôts plus rapides). En accès Périphérique ou Web, le cache ne garde que des blocs chiffrés : seules les modifications pas encore envoyées restent lisibles sur cet appareil.";

/// « Toujours libérer l'espace » : chaque fichier est libéré dès qu'il
/// existe en deux copies ([`two_copies`], ou dépôt de secours) — rien à voler
/// sur cet appareil quand S3m ne tourne pas, seulement des blocs chiffrés.
async fn always_free_tick(sh: &Shared) {
    // Sans effet hors dossier synchronisé (`deploiement.packaging#affichage`).
    if !sh.always_free.load(std::sync::atomic::Ordering::Relaxed) || access_mode(&sh.config) != "dossier" {
        return;
    }
    let pending = match sh.drive.as_ref() {
        Some(d) => with_drive(d, |g| g.pending_readable() > 0 && !g.emergency_current()).await,
        None => false,
    };
    // Envoi ou dépôt à venir : au tour suivant.
    if pending {
        return;
    }
    let _ = tokio::task::block_in_place(|| free_space_rule(sh, &json!({ "élément": "/" }), true));
}

/// Contenu local à libérer à la fermeture de S3m et au démarrage suivant une
/// fermeture brutale (`deploiement.packaging`, « Toujours libérer l'espace »).
pub fn frees_on_quit(sh: &Shared) -> bool {
    sh.always_free.load(std::sync::atomic::Ordering::Relaxed) && access_mode(&sh.config) == "dossier"
}

/// Option « Libérer l'espace seulement si le fichier existe en deux copies ».
pub const FREE_DISPERSED_ONLY: &str = "libérer l'espace seulement si le fichier existe en deux copies";
/// Son infobulle.
pub const FREE_DISPERSED_ONLY_HELP: &str = "Un fichier ne quitte cet appareil (« Libérer l'espace », libération automatique, « Toujours libérer l'espace », fermeture de S3m) que s'il en reste deux copies : chez les partenaires de votre Nœud, ou bien une copie ailleurs (votre Nœud, ou un Nœud de secours s'il est hors ligne) et une copie chiffrée ici, gardée jusqu'à la dispersion. Plus sûr, mais un fichier qui vient d'être modifié reste lisible sur cet appareil jusqu'à son envoi ou son dépôt de secours.";

fn set_free_dispersed_only(sh: &Shared, v: &Value) -> Result<Value, String> {
    let on = v.get(FREE_DISPERSED_ONLY).and_then(Value::as_bool).unwrap_or(false);
    write_config_key(sh, "free_dispersed_only", json!(on))?;
    sh.free_dispersed_only.store(on, std::sync::atomic::Ordering::Relaxed);
    Ok(json!({ "ok": true, "message": if on {
        "Un fichier ne sera retiré de cet appareil que s'il en reste deux copies"
    } else { "Un fichier reçu par votre Nœud peut être retiré de cet appareil même sans deuxième copie" } }))
}

fn set_always_free(sh: &Shared, v: &Value) -> Result<Value, String> {
    if access_mode(&sh.config) != "dossier" {
        return Err(ALWAYS_FREE_FOLDER_ONLY.into());
    }
    let on = v.get("toujours libérer l'espace").and_then(Value::as_bool).unwrap_or(false);
    write_config_key(sh, "always_free", json!(on))?;
    sh.always_free.store(on, std::sync::atomic::Ordering::Relaxed);
    Ok(json!({ "ok": true, "message": if on {
        "Plus aucun fichier lisible ne restera sur cet appareil une fois envoyé (sauf ce que vous gardez hors connexion)"
    } else { "Les fichiers ouverts restent sur cet appareil" } }))
}

/// Règle la libération automatique (jours, 0 : jamais), à chaud.
fn set_auto_free(sh: &Shared, v: &Value) -> Result<Value, String> {
    let days = v
        .get("après (jours)")
        .and_then(crate::share_ops::parse_days)
        .unwrap_or(0);
    let path = sh
        .config
        .source
        .clone()
        .ok_or("fichier de configuration inconnu")?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    raw["free_after_days"] = json!(days);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_string_pretty(&raw).expect("sérialisable"),
    )
    .and_then(|_| std::fs::rename(&tmp, &path))
    .map_err(|e| e.to_string())?;
    sh.free_after_s.store(
        days.saturating_mul(86_400),
        std::sync::atomic::Ordering::Relaxed,
    );
    Ok(json!({ "ok": true, "message": if days == 0 {
        "Libération automatique désactivée".to_string()
    } else {
        format!("Place libérée automatiquement pour les fichiers ni ouverts ni téléchargés depuis {days} jour(s)")
    } }))
}

/// Connecte le dossier synchronisé (mode dossier, Windows).
#[cfg(all(windows, feature = "folder"))]
fn mount_folder(sh: &Arc<Shared>) -> bool {
    let Some(drive) = sh.drive.clone() else {
        return false;
    };
    let sched = sh.scheduler.clone();
    let clock = sh.clock.clone();
    let on_write: crate::cloud_folder::WriteHook = Arc::new(move |path, size| {
        sched.lock().unwrap().on_write(path, size, clock());
    });
    let root = folder_path(&sh.config);
    retire_stale_folders(sh);
    let options = crate::cloud_folder::FolderOptions {
        state_file: Some(sh.config.data_dir.join(HYDRATED_FILE)),
        free_after_s: sh.free_after_s.clone(),
        last_free: sh.last_free.clone(),
        keep: sh.keep_offline.clone(),
        offline: {
            let sh = sh.clone();
            Some(Arc::new(move || crate::explorer::remote_unreadable(&sh)))
        },
        may_free: {
            let sh = sh.clone();
            Some(Arc::new(move |p: &str| may_free(&sh, p)))
        },
    };
    let r = crate::cloud_folder::start_with(&root, drive, on_write, options).map(|stop| {
        sh.stoppers.lock().unwrap().push(stop);
    });
    if r.is_ok() {
        if let Some(dir) = sh.config.source.as_deref().and_then(Path::parent) {
            let _ = std::fs::write(dir.join(LAST_FOLDER_FILE), root.display().to_string());
        }
    }
    let mut st = sh.drive_status.lock().unwrap();
    st.mounted = r.is_ok();
    st.folder = r.is_ok().then(|| root.display().to_string());
    st.mount_error = r.err();
    true
}

#[cfg(not(any(all(windows, feature = "folder"), all(target_os = "linux", feature = "mount"))))]
fn mount_folder(_: &Arc<Shared>) -> bool {
    false
}

/// Monte le lecteur (Windows, feature `mount`) dans un fil dédié qui garde
/// l'hôte WinFsp vivant ; en mode dossier, connecte le dossier synchronisé.
#[cfg(all(windows, feature = "mount"))]
fn mount_drive(sh: &Arc<Shared>) {
    if access_mode(&sh.config) == "dossier" && mount_folder(sh) {
        return;
    }
    retire_stale_folders(sh);
    // Accès web : ni lecteur ni dossier, l'Explorateur du tableau de bord.
    if access_mode(&sh.config) == "web" {
        sh.drive_status.lock().unwrap().mounted = true;
        return;
    }
    let (Some(drive), Some(point)) = (sh.drive.clone(), sh.mount_point()) else {
        return;
    };
    let sched = sh.scheduler.clone();
    let clock = sh.clock.clone();
    let sh2 = sh.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    *sh.remount.lock().unwrap() = Some(tx.clone());
    sh.stoppers.lock().unwrap().push(Box::new(move || {
        let (rtx, rrx) = std::sync::mpsc::channel();
        if tx.send((String::new(), rtx)).is_ok() {
            let _ = rrx.recv_timeout(Duration::from_secs(30));
        }
    }));
    std::thread::spawn(move || {
        let session = sh2.session.clone();
        let on_write: crate::winfsp_backend::WriteHook = Arc::new(move |path, size| {
            sched.lock().unwrap().on_write(path, size, clock());
        });
        let mount = |letter: &str| {
            let session = session.clone();
            let fs = crate::winfsp_backend::DriveFs {
                drive: drive.clone(),
                on_write: on_write.clone(),
                space: Arc::new(move || session.space()),
                offline: {
                    let sh = sh2.clone();
                    Arc::new(move || crate::explorer::remote_unreadable(&sh))
                },
            };
            let r = crate::winfsp_backend::mount(fs, letter);
            let mut st = sh2.drive_status.lock().unwrap();
            st.mounted = r.is_ok();
            st.mount_error = r.as_ref().err().cloned();
            r.ok()
        };
        let mut point = point;
        let mut host = mount(&point);
        // Le fil garde l'hôte WinFsp vivant et traite les changements de lettre.
        while let Ok((letter, reply)) = rx.recv() {
            if let Some(mut h) = host.take() {
                h.stop();
                h.unmount();
            }
            // Arrêt de l'identité : lecteur démonté, fil terminé.
            if letter.is_empty() {
                sh2.drive_status.lock().unwrap().mounted = false;
                let _ = reply.send(Ok(()));
                return;
            }
            match mount(&letter) {
                Some(h) => {
                    host = Some(h);
                    point = letter;
                    let _ = reply.send(Ok(()));
                }
                None => {
                    let e = sh2.drive_status.lock().unwrap().mount_error.clone();
                    host = mount(&point);
                    let _ = reply.send(Err(format!(
                        "montage sur {letter} impossible : {}",
                        e.unwrap_or_default()
                    )));
                }
            }
        }
    });
}

/// Monte le lecteur (Linux, feature `mount`) dans son dossier
/// (`protocols.acces-applicatif#lecteur-fuse`).
#[cfg(all(target_os = "linux", feature = "mount"))]
fn mount_drive(sh: &Arc<Shared>) {
    if access_mode(&sh.config) == "web" {
        sh.drive_status.lock().unwrap().mounted = true;
        return;
    }
    let (Some(drive), Some(point)) = (sh.drive.clone(), sh.mount_point()) else {
        return;
    };
    let (sched, clock, session) = (sh.scheduler.clone(), sh.clock.clone(), sh.session.clone());
    let odd = sh.odd_names.clone();
    // Référence faible : le montage ne retient pas une identité arrêtée.
    let weak = Arc::downgrade(sh);
    let fs = crate::fuse_backend::DriveFs {
        drive,
        on_write: Arc::new(move |path, size| sched.lock().unwrap().on_write(path, size, clock())),
        on_name: Arc::new(move |from, path| odd.note(from, path)),
        space: Arc::new(move || session.space()),
        offline: Arc::new(move || weak.upgrade().is_none_or(|sh| crate::explorer::remote_unreadable(&sh))),
    };
    let r = crate::fuse_backend::mount(fs, Path::new(&point));
    {
        let mut st = sh.drive_status.lock().unwrap();
        st.mounted = r.is_ok();
        st.mount_error = r.as_ref().err().cloned();
    }
    if let Ok(m) = r {
        let weak = Arc::downgrade(sh);
        sh.stoppers.lock().unwrap().push(Box::new(move || {
            m.unmount();
            if let Some(sh) = weak.upgrade() {
                sh.drive_status.lock().unwrap().mounted = false;
            }
        }));
    }
}

#[cfg(not(any(all(windows, feature = "mount"), all(target_os = "linux", feature = "mount"))))]
fn mount_drive(sh: &Arc<Shared>) {
    if access_mode(&sh.config) == "dossier" && mount_folder(sh) {
        return;
    }
    if access_mode(&sh.config) == "web" {
        sh.drive_status.lock().unwrap().mounted = true;
        return;
    }
    sh.drive_status.lock().unwrap().mount_error =
        Some("exécutable compilé sans la prise en charge du lecteur".into());
}

/// Ouvre le dashboard du Nœud à distance (code 2FA) —
/// `deploiement.appairage-admin` § Administration à distance. Appelée
/// depuis un fil bloquant (API locale).
pub fn admin_node(sh: &Shared, v: &Value) -> Result<Value, String> {
    let assertion = s3m_protocol::mfa::assertion_of(v)?;
    let totp = v
        .get("code 2FA")
        .and_then(|x| x.as_str())
        .unwrap_or_default();
    let pass = v.get("phrase de passe").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    // `PeerId` de déverrouillage du Nœud, retenu à chaque connexion.
    let unlock_file = sh.config.data_dir.join("deverrouillage-noeud.txt");
    if pass.is_empty() && assertion.is_none() && s3m_protocol::code_2fa::totp(totp).is_none() {
        return Err(s3m_protocol::code_2fa::TOTP_EXPECTED.into());
    }
    let addr = admin_addr(&sh.config.node.addr, v)?;
    tokio::runtime::Handle::current().block_on(async move {
        if let Some(a) = assertion {
            let client = sh.mfa.login(&a.nonce).ok_or("défi expiré : recommencez")?;
            let session = client.login_with_key(&addr, a).await?;
            return open_remote(sh, &client, &addr, session, &unlock_file).await;
        }
        let client = crate::admin_client::AdminClient::start()?;
        if !pass.is_empty() {
            let peer = std::fs::read_to_string(&unlock_file).map_err(|_| {
                "identifiant de déverrouillage inconnu : connectez-vous une fois au Nœud déverrouillé (code 2FA) pour que S3m le retienne"
                    .to_string()
            })?;
            let target = crate::admin_client::with_peer(&addr, peer.trim())?;
            client.unlock(&target, &pass).await?;
            return Ok(json!({ "ok": true, "message": "Nœud déverrouillé : il démarre (une minute environ), puis reconnectez-vous avec un code 2FA" }));
        }
        let session = client.login(&addr, totp).await?;
        open_remote(sh, &client, &addr, session, &unlock_file).await
    })
}

/// Dernière adresse d'administration qui a fonctionné.
const ADMIN_ADDR_FILE: &str = "adresse-administration.json";

/// Adresse d'administration saisie, ou déduite de celle du Nœud.
pub(crate) fn admin_addr(node_addr: &str, v: &Value) -> Result<libp2p::Multiaddr, String> {
    let typed = v.get("adresse d'administration").and_then(|x| x.as_str()).unwrap_or_default();
    crate::admin_client::typed_admin_addr(node_addr, typed)
}

/// Sert le tableau de bord de la session ouverte ; retient l'adresse et le
/// `PeerId` de déverrouillage du Nœud.
async fn open_remote(
    sh: &Shared,
    client: &crate::admin_client::AdminClient,
    addr: &libp2p::Multiaddr,
    session: crate::admin_client::RemoteSession,
    unlock_file: &std::path::Path,
) -> Result<Value, String> {
    crate::admin_client::remember_admin_addr(&sh.config.data_dir.join(ADMIN_ADDR_FILE), &sh.config.node.addr, addr);
    match client.unlock_peer(addr).await {
        Ok(Some(p)) => {
            let _ = std::fs::write(unlock_file, p);
        }
        Ok(None) => {
            let _ = std::fs::remove_file(unlock_file);
        }
        Err(_) => {}
    }
    let url = crate::remote::serve_remote(session).await?;
    Ok(json!({ "ok": true, "message": "Connecté au Nœud : son tableau de bord s'ouvre", "ouvrir": url }))
}

// ------------------------------------------------- écriture d'urgence

impl Shared {
    /// Attend `f` depuis n'importe quel fil (runtime ou non).
    pub fn wait<F: std::future::Future>(&self, f: F) -> F::Output {
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::task::block_in_place(|| self.runtime.block_on(f))
        } else {
            self.runtime.block_on(f)
        }
    }

    /// Lettre courante du lecteur monté.
    pub fn mount_point(&self) -> Option<String> {
        self.mount_point.lock().unwrap().clone()
    }
}

/// Un dépôt d'urgence est-il à faire maintenant ? Contrôlé à chaque sonde :
/// le dépôt part dès le délai passé, sans attendre le tour de surveillance.
async fn emergency_due(sh: &Arc<Shared>) -> bool {
    let now = (sh.clock)();
    let h = sh.health.lock().unwrap().clone();
    let late = |t: Option<u64>| t.is_none_or(|t| now.saturating_sub(t) >= EMERGENCY_DELAY_S);
    if !sh.config.emergency_write
        || h.reachable != Some(false)
        || h.inactivity_detected_at.is_none()
        || !late(h.inactivity_detected_at)
        || !late(sh.emergency.lock().unwrap().last_attempt)
        || sh.mass_change.load(std::sync::atomic::Ordering::Relaxed)
    {
        return false;
    }
    match sh.drive.as_ref() {
        Some(d) => with_drive(d, |g| g.pending() > 0 && !g.emergency_current()).await,
        None => false,
    }
}

/// Un tour d'écriture d'urgence (`protocols.espace-secours`) : dépôt chez
/// les partenaires de secours quand le Nœud est injoignable depuis
/// `EMERGENCY_DELAY_S`, réconciliation et libération à son retour.
pub async fn emergency_tick(sh: &Arc<Shared>) {
    if !sh.config.emergency_write {
        return;
    }
    let Some(drive) = sh.drive.clone() else {
        return;
    };
    let now = (sh.clock)();
    let h = sh.health.lock().unwrap().clone();
    if h.reachable == Some(true) {
        reconcile_emergency(sh, &drive, now).await;
        return;
    }
    let Some(since) = h.inactivity_detected_at else {
        return;
    };
    if now.saturating_sub(since) < EMERGENCY_DELAY_S {
        return;
    }
    // Modification massive : pas de dépôt non plus avant la décision de
    // l'Utilisateur (`protocols.historique-versions#detection`).
    let s2 = sh.clone();
    let d2 = drive.clone();
    let open = tokio::task::spawn_blocking(move || mass_gate(&s2, &mut d2.lock().unwrap()).is_some()).await;
    if !matches!(open, Ok(true)) {
        return;
    }
    let d2 = drive.clone();
    let build =
        match tokio::task::spawn_blocking(move || d2.lock().unwrap().emergency_build()).await {
            Ok(Ok(Some(b))) => b,
            Ok(Ok(None)) | Err(_) => return,
            Ok(Err(e)) => {
                let mut e2 = sh.emergency.lock().unwrap();
                e2.last_attempt = Some(now);
                e2.last_error = Some(format!("arborescence : {e}"));
                drop(e2);
                save_emergency(sh);
                return;
            }
        };
    sh.emergency.lock().unwrap().last_attempt = Some(now);
    match deposit(sh, &build, now).await {
        Ok(seq) => {
            if let Err(e) = with_drive(&drive, move |g| g.emergency_confirm(&build)).await {
                sh.emergency.lock().unwrap().last_error = Some(e.to_string());
            } else {
                let mut e = sh.emergency.lock().unwrap();
                e.published_seq = Some(seq);
                e.last_deposit_at = Some(now);
                e.last_error = None;
            }
        }
        Err(e) => sh.emergency.lock().unwrap().last_error = Some(e),
    }
    save_emergency(sh);
}

fn deposit_identity(
    sh: &Shared,
    proof: s3m_core::vdf::VdfProof,
) -> Result<crate::emergency::DepositIdentity, String> {
    let sig_priv_user = s3m_core::keys::derive_sig_priv_user(&sh.priv_user, &sh.pub_user)
        .map_err(|e| e.to_string())?;
    Ok(crate::emergency::DepositIdentity {
        sig_pub_user: s3m_protocol::dht::signer_id(&sig_priv_user),
        sig_priv_user,
        proof,
        keys: s3m_protocol::emergency::emergency_keys(&sh.session.k_attach().map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?,
    })
}

/// Dépose les blocs de `build` et publie l'`EmergencyManifest` fusionné ;
/// rend la séquence publiée.
async fn deposit(
    sh: &Arc<Shared>,
    build: &crate::drive::EmergencyBuild,
    now: u64,
) -> Result<u64, String> {
    use crate::emergency::{assign_blocks, deposit_block, discover};
    use s3m_protocol::emergency::{Manifest, RootChange};
    let dht = sh.dht.get().cloned().ok_or("annuaire DHT indisponible")?;
    let cache = sh.config.data_dir.join("vdf_proof.bin");
    let proof = user_proof(sh).await?;
    let id = deposit_identity(sh, proof)?;
    let n = sh.config.n_secours.max(1);
    let mut cands = discover(&dht, &sh.pub_user, &sh.pub_node, n + 4).await;
    if cands.len() < n {
        return Err(format!(
            "partenaires de secours : {} trouvé(s), {n} nécessaire(s)",
            cands.len()
        ));
    }
    let spares = cands.split_off(n);
    let mut spares = spares.into_iter();
    let assign =
        assign_blocks(build.blocks.len(), n, sh.config.q_max_bytes).map_err(|e| e.to_string())?;
    let client = sh.session.client().clone();
    let mut placed: Vec<([u8; 32], [u8; 32])> = Vec::new();
    // Taille de chaque bloc déposé, pour le suivi des dépôts
    // (`protocols.espace-secours#suivi-connecteur`).
    let mut sizes = std::collections::BTreeMap::new();
    for ((hash, frame), slot) in build.blocks.iter().zip(assign) {
        loop {
            let c = cands[slot].clone();
            match deposit_block(&client, &c, &id, frame.clone()).await {
                Ok(()) => {
                    placed.push((*hash, c.partner.node_id));
                    sizes.insert(*hash, frame.len() as u32);
                    record_deposit(sh, &c, hash);
                    break;
                }
                Err(e) => match spares.next() {
                    Some(s) => cands[slot] = s,
                    None => {
                        // Refus d'autorisation chez tous : preuve d'identité
                        // (VDF) en cache périmée ? Recalculée au prochain essai.
                        if matches!(e, crate::exchange::ExchangeError::Refused(s3m_protocol::exchange::Refusal::Unauthorized)) {
                            let _ = std::fs::remove_file(&cache);
                            let _ = std::fs::remove_file(cache.with_extension("id"));
                            return Err("dépôt refusé par les partenaires : la preuve d'identité est recalculée (quelques minutes), nouvel essai automatique ensuite".into());
                        }
                        return Err(format!("dépôt refusé : {e}"));
                    }
                },
            }
        }
    }
    let used: Vec<_> = cands
        .iter()
        .filter(|c| placed.iter().any(|(_, n)| *n == c.partner.node_id))
        .map(|c| c.partner.clone())
        .collect();
    let mine = Manifest {
        user_id: sh.pub_user,
        partners: used,
        blocks: placed,
        sizes,
        roots: vec![RootChange {
            timestamp: now,
            new_root: build.root.fs_root_hash,
            encryption_salt: build.root.encryption_salt,
            key_version: build.root.key_version,
        }],
        base_fs_root_hash: build.base,
        timestamp: now,
    };
    publish_manifest(sh, &dht, &mine, now).await
}

/// Lecture, fusion, publication avec `seq + 1` (un nouvel essai si un
/// autre Connecteur a publié entre-temps).
async fn publish_manifest(
    sh: &Shared,
    dht: &DhtClient,
    mine: &s3m_protocol::emergency::Manifest,
    now: u64,
) -> Result<u64, String> {
    use s3m_protocol::emergency::{emergency_entry_envelope, merge_manifest, open_emergency_entry};
    let k = sh.session.k_attach().map_err(|e| e.to_string())?;
    let key = s3m_protocol::dht::emergency_dht_key(&k).to_vec();
    let mut last = String::new();
    for _ in 0..2 {
        let current = dht
            .get(key.clone())
            .await
            .ok()
            .flatten()
            .and_then(|env| open_emergency_entry(&k, &env).ok());
        let seq = current.as_ref().map_or(0, |(s, _)| *s) + 1;
        let merged = merge_manifest(current.as_ref().map(|(_, m)| m), mine);
        let nonce: [u8; 12] = random32().map_err(|e| e.to_string())?[..12]
            .try_into()
            .expect("12 octets");
        let env =
            emergency_entry_envelope(&k, seq, now, &nonce, &merged).map_err(|e| e.to_string())?;
        match dht.put(key.clone(), env).await {
            Ok(()) => return Ok(seq),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("publication du manifeste de secours : {last}"))
}

fn record_deposit(sh: &Shared, c: &crate::emergency::Candidate, hash: &[u8; 32]) {
    let mut e = sh.emergency.lock().unwrap();
    let n = hex::encode(c.partner.node_id);
    let h = hex::encode(hash);
    match e.deposits.iter_mut().find(|(p, _, _)| *p == n) {
        Some((_, _, v)) => {
            if !v.contains(&h) {
                v.push(h);
            }
        }
        None => e.deposits.push((n, c.addr.to_string(), vec![h])),
    }
}

/// Nœud revenu : réconcilie un dépôt fait par un autre Connecteur, puis
/// libère les partenaires une fois les modifications validées.
async fn reconcile_emergency(sh: &Arc<Shared>, drive: &Arc<Mutex<Drive>>, now: u64) {
    let (pending, current) = with_drive(drive, |d| (d.pending(), d.emergency_current())).await;
    // Dépôt d'un autre Connecteur, construit sur notre racine.
    if pending == 0 {
        adopt_from_manifest(sh, drive, now).await;
    }
    // Nos propres dépôts : libérés dès que plus rien ne les attend (validés
    // par la synchronisation, ou remplacés par des modifications plus
    // récentes que les copies locales enverront).
    if current {
        return;
    }
    let deposits = sh.emergency.lock().unwrap().deposits.clone();
    if deposits.is_empty() {
        return;
    }
    let Some(keys) = sh.session.k_attach().ok().and_then(|k| s3m_protocol::emergency::emergency_keys(&k).ok()) else {
        return;
    };
    let client = sh.session.client().clone();
    let mut next = sh.emergency.lock().unwrap().last_release_ts.max(now) + 1;
    let mut remaining = Vec::new();
    for (node, addr, hashes) in deposits {
        let hs: Vec<[u8; 32]> = hashes
            .iter()
            .filter_map(|h| hex::decode(h).ok()?.try_into().ok())
            .collect();
        let Ok(a) = addr.parse::<Multiaddr>() else {
            continue;
        };
        match crate::emergency::release_blocks(&client, a, &keys, &mut next, &hs).await {
            Ok(n) => sh.emergency.lock().unwrap().released_blocks += n,
            Err(_) => remaining.push((node, addr, hashes)),
        }
    }
    {
        let mut e = sh.emergency.lock().unwrap();
        e.deposits = remaining;
        e.last_release_ts = next;
        e.reconciled_at = Some(now);
    }
    save_emergency(sh);
}

/// Suivi des dépôts d'urgence pas encore repris par le Nœud principal
/// (`protocols.espace-secours#suivi-connecteur`) : blocs lus dans l'entrée
/// de secours (tous les Connecteurs de l'Utilisateur), présence vérifiée
/// chez le Nœud ; Nœud injoignable, tous les blocs listés comptent. Un
/// échec de lecture garde le relevé précédent.
/// Délai entre deux recherches des Nœuds de secours prévus.
const RESCUE_PLAN_S: u64 = 300;

/// Nœuds de secours prévus (`protocols.mesures-flux#connecteur`) : cherchés
/// pendant l'absence du Nœud hôte, au plus toutes les 5 min, et oubliés à
/// son retour.
async fn rescue_plan_tick(sh: &Shared, now: u64, reachable: bool) {
    if reachable || !sh.config.emergency_write {
        *sh.rescue_planned.lock().unwrap() = Default::default();
        return;
    }
    let last = sh.rescue_planned.lock().unwrap().0;
    if last != 0 && now.saturating_sub(last) < RESCUE_PLAN_S {
        return;
    }
    let Some(dht) = sh.dht.get().cloned() else {
        return;
    };
    let n = sh.config.n_secours.max(1);
    let found = crate::emergency::discover(&dht, &sh.pub_user, &sh.pub_node, n).await;
    *sh.rescue_planned.lock().unwrap() = (now, found.iter().map(|c| c.partner.node_id).collect());
}

async fn emergency_tracking_tick(sh: &Shared, now: u64, reachable: bool) {
    if !sh.config.emergency_write {
        return;
    }
    let Some(dht) = sh.dht.get().cloned() else {
        return;
    };
    let Ok(k) = sh.session.k_attach() else { return };
    let key = s3m_protocol::dht::emergency_dht_key(&k).to_vec();
    let m = match dht.get(key).await {
        Ok(Some(env)) => match s3m_protocol::emergency::open_emergency_entry(&k, &env) {
            Ok((_, m)) => Some(m),
            Err(_) => return,
        },
        Ok(None) => None,
        Err(_) => return,
    };
    let rows = match m {
        None => Vec::new(),
        Some(m) => {
            let mut taken = std::collections::HashSet::new();
            if reachable {
                let hashes: Vec<[u8; 32]> = m.blocks.iter().map(|(h, _)| *h).collect();
                for c in hashes.chunks(s3m_protocol::exchange::MAX_RELEASE_BLOCKS) {
                    match sh.session.block_status(c).await {
                        Ok(st) => taken.extend(c.iter().zip(st).filter(|(_, (here, _))| *here).map(|(h, _)| *h)),
                        Err(_) => return,
                    }
                }
            }
            m.not_taken_by_partner(&|h| taken.contains(h))
                .into_iter()
                .map(|(n, blocks, bytes)| {
                    let addr = m
                        .partners
                        .iter()
                        .find(|p| p.node_id == n && !p.ip.is_empty())
                        .map(|p| format!("{}:{}", p.ip, p.port))
                        .unwrap_or_default();
                    (hex::encode(n), addr, blocks, bytes)
                })
                .collect()
        }
    };
    let changed = {
        let mut e = sh.emergency.lock().unwrap();
        let changed = e.not_taken != rows;
        e.not_taken = rows;
        e.tracked_at = Some(now);
        changed
    };
    if changed {
        save_emergency(sh);
    }
}

/// Section « Nœuds de secours » : nombre de Nœuds détenant des blocs non
/// repris, total, et fenêtre de détail par Nœud
/// (`deploiement.packaging#espace-de-secours-ecrans`).
fn not_taken_status(e: &EmergencyStatus) -> Value {
    let nodes = e.not_taken.len();
    let blocks: u64 = e.not_taken.iter().map(|(_, _, b, _)| b).sum();
    let summary = if nodes == 0 {
        json!("Aucun")
    } else {
        json!(format!(
            "{nodes} Nœud(s) de secours détiennent {blocks} bloc(s) pas encore repris par votre Nœud"
        ))
    };
    let rows: Vec<Value> = e
        .not_taken
        .iter()
        .map(|(n, a, b, o)| {
            json!({ "Nœud de secours": format!("{}…", &n[..16.min(n.len())]),
                    "adresse": a, "volume (octets, blocs)": [o, b] })
        })
        .collect();
    let mut out = json!({
        "nœuds de secours": nodes,
        "blocs non repris": blocks,
        "état": summary,
        "dernier relevé": e.tracked_at,
    });
    if nodes > 0 {
        out = json!({ "_contenu": out, "_formulaires": [
            { "nom": "_details_secours", "libellé": "Détails", "style": "secondary",
              "panneau": { "titre": "Nœuds de secours", "large": true,
                "texte": "Blocs déposés pendant une absence de votre Nœud, pas encore repris par lui. Ils sont libérés chez ces Nœuds une fois repris.",
                "contenu": rows } }
        ] });
    }
    out
}

/// Changement de racine déposé par un autre Connecteur sur la racine de
/// ce lecteur : blocs complétés chez le Nœud, validation, adoption,
/// libération des partenaires.
async fn adopt_from_manifest(sh: &Arc<Shared>, drive: &Arc<Mutex<Drive>>, now: u64) {
    use s3m_protocol::emergency::open_emergency_entry;
    let Some(dht) = sh.dht.get().cloned() else {
        return;
    };
    let Ok(k) = sh.session.k_attach() else { return };
    let key = s3m_protocol::dht::emergency_dht_key(&k).to_vec();
    let Some(env) = dht.get(key).await.ok().flatten() else {
        return;
    };
    let Ok((_, m)) = open_emergency_entry(&k, &env) else {
        return;
    };
    let root = with_drive(drive, |g| g.root_hash()).await;
    let Some(change) = m.pending_root(&root).copied() else {
        return;
    };
    let Some(keys) = sh.session.k_attach().ok().and_then(|k| s3m_protocol::emergency::emergency_keys(&k).ok()) else {
        return;
    };
    let client = sh.session.client().clone();
    let mut addrs = std::collections::HashMap::new();
    for p in &m.partners {
        if let Some(a) = crate::emergency::partner_addr(Some(&dht), p).await {
            addrs.insert(p.node_id, a);
        }
    }
    for (h, p) in &m.blocks {
        match sh.session.get_block(h).await {
            Ok(_) => continue,
            Err(ExchangeError::Refused(Refusal::NotFound)) => {}
            Err(_) => return,
        }
        let Some(a) = addrs.get(p).cloned() else {
            return;
        };
        let Some(d) = crate::emergency::fetch_block(&client, a, &keys.sig_pub, h).await else {
            return;
        };
        if sh.session.put_block(d).await.is_err() {
            return;
        }
    }
    let next_root = Root {
        fs_root_hash: change.new_root,
        encryption_salt: change.encryption_salt,
        key_version: change.key_version,
    };
    let r2 = next_root.clone();
    let touched = with_drive(drive, move |g| {
        let old = g.root();
        g.touched_between(&old, &r2)
    })
    .await;
    let Ok((committed, current)) = sh.session.commit_root(&root, &change.new_root).await else {
        return;
    };
    if !committed && current != change.new_root.to_vec() {
        return;
    }
    // Contrôlée comme une version écrite ailleurs : validée chez le Nœud
    // (restaurable), mais pas adoptée avant la décision de l'Utilisateur.
    let n = sh.mass_recent_remote.lock().unwrap().count_with(&touched, now);
    if !touched.is_empty() && n >= mass_threshold(sh) {
        eprintln!("{}", s3m_protocol::i18n::tr("modification massive d'un autre appareil : version non adoptée, espace bloqué"));
        let _ = sh.session.freeze_space(Some(&change.new_root), u32::try_from(n).unwrap_or(u32::MAX)).await;
        return;
    }
    let adopted = with_drive(drive, move |g| g.advance_root(&root, next_root)).await;
    if !matches!(adopted, Ok(true)) {
        return;
    }
    sh.mass_recent_remote.lock().unwrap().add(touched, now);
    let mut next = sh.emergency.lock().unwrap().last_release_ts.max(now) + 1;
    let mut freed = 0;
    for p in &m.partners {
        let Some(a) = addrs.get(&p.node_id).cloned() else {
            continue;
        };
        let hs = m.blocks_at(&p.node_id);
        freed += crate::emergency::release_blocks(&client, a, &keys, &mut next, &hs)
            .await
            .unwrap_or(0);
    }
    {
        let mut e = sh.emergency.lock().unwrap();
        e.released_blocks += freed;
        e.last_release_ts = next;
        e.reconciled_at = Some(now);
    }
    save_emergency(sh);
}

// ------------------------------------------------------ changer de Nœud
//
// `deploiement.packaging#changer-de-noeud`, `protocols.migration-noeud`.

/// Intervalle de conduite d'une migration.
pub const NODE_MOVE_POLL_S: u64 = 15;

fn unhex_n<const N: usize>(s: &str) -> Result<[u8; N], String> {
    hex::decode(s)
        .ok()
        .and_then(|b| <[u8; N]>::try_from(b).ok())
        .ok_or_else(|| format!("valeur hexadécimale de {N} octets attendue"))
}

/// Adresse suffixée de `/p2p/<PeerId>` du Nœud `node_id` si elle ne l'a pas.
fn with_p2p(addr: &str, node_id: &[u8; 32]) -> Result<Multiaddr, String> {
    let mut a: Multiaddr = addr.trim().parse().map_err(|e| format!("adresse : {e}"))?;
    if !a.iter().any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_))) {
        let pk = libp2p::identity::ed25519::PublicKey::try_from_bytes(node_id).map_err(|e| e.to_string())?;
        a.push(libp2p::multiaddr::Protocol::P2p(libp2p::identity::PublicKey::from(pk).to_peer_id()));
    }
    Ok(a)
}

/// Session vers un autre Nœud que celui de l'identité, avec l'identité
/// réseau de l'appareil propre à ce Nœud (comme au démarrage).
fn session_for(sh: &Shared, node_id: &[u8; 32], addr: &str, salt: &[u8]) -> Result<NodeSession, String> {
    let device = device_key(&sh.config.data_dir).map_err(|e| e.to_string())?;
    let mut seed = s3m_protocol::network::tag_bytes(b"s3m/appareil-libp2p");
    seed.extend_from_slice(&device);
    seed.extend_from_slice(node_id);
    let keypair = libp2p::identity::Keypair::ed25519_from_bytes(s3m_core::symmetric_suite::hash_sha256(&seed))
        .map_err(|e| e.to_string())?;
    let client = BlockClient::start_with(keypair).map_err(|e| e.to_string())?;
    NodeSession::new(client, with_p2p(addr, node_id)?, &sh.priv_user, &sh.pub_user, node_id, salt)
        .map(|s| s.with_keys_dir(&sh.config.data_dir))
        .map_err(|e| e.to_string())
}

/// Session vers le nouveau Nœud de la tâche (gardée d'un tour à l'autre).
fn move_session(sh: &Shared, job: &crate::migration::Job) -> Result<NodeSession, String> {
    let key = format!("{}/{}/{}", job.new_node_id, job.new_addr, job.new_salt);
    if let Some((k, s)) = sh.move_session.lock().unwrap().as_ref() {
        if *k == key {
            return Ok(s.clone());
        }
    }
    let s = session_for(sh, &unhex_n(&job.new_node_id)?, &job.new_addr, &unhex_n::<16>(&job.new_salt)?)?;
    *sh.move_session.lock().unwrap() = Some((key, s.clone()));
    Ok(s)
}

/// Rattachement à `node` (nouvel attachement), dans la configuration de
/// l'identité ; l'identité redémarre avec lui.
fn write_node_config(sh: &Shared, node_id: &str, addr: &str, salt: &[u8]) -> Result<(), String> {
    let path = sh.config.source.clone().ok_or("fichier de configuration inconnu")?;
    let text = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let mut raw: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    raw["node"] = json!({ "addr": addr, "node_id": node_id, "salt": hex::encode(salt) });
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(&raw).expect("sérialisable"))
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        let _ = std::fs::write(dir.join("attach.salt"), hex::encode(salt));
    }
    let _ = std::fs::remove_file(sh.config.data_dir.join(LEARNED_ADDR_FILE));
    let _ = std::fs::remove_file(sh.config.data_dir.join("grant.bin"));
    Ok(())
}

/// « Changer pour ce Nœud » : la tâche est enregistrée, la conduite se fait
/// en arrière-plan ([`node_move_tick`]).
fn start_node_move(sh: &Shared, v: &Value) -> Result<Value, String> {
    use crate::migration::Job;
    let dir = &sh.config.data_dir;
    let previous = Job::load(dir);
    if previous.as_ref().is_some_and(|j| j.active()) {
        return Err("une migration est déjà en cours".into());
    }
    let id = v.get("identifiant du Nœud").and_then(|x| x.as_str()).unwrap_or("").trim().to_lowercase();
    let node: [u8; 32] = unhex_n(&id).map_err(|_| "identifiant du Nœud : 64 caractères hexadécimaux attendus".to_string())?;
    if node == sh.pub_node {
        return Err("c'est déjà votre Nœud".into());
    }
    let proposed = sh.proposed.lock().unwrap().iter().find(|f| f.node_id == node).cloned();
    let given = v.get("adresse").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let addr = if !given.is_empty() {
        with_p2p(&given, &node)?.to_string()
    } else {
        proposed.as_ref().map(|f| f.addr.clone()).unwrap_or_default()
    };
    let r = random32().map_err(|e| e.to_string())?;
    let job = Job {
        migration_id: hex::encode(&r[..16]),
        new_node_id: id,
        new_addr: addr,
        new_name: proposed.and_then(|f| f.name),
        new_salt: hex::encode(&r[16..]),
        old_node_id: sh.config.node.node_id.clone(),
        old_addr: sh.session.node_addr().to_string(),
        old_salt: hex::encode(&sh.salt),
        started_at: (sh.clock)(),
        ..Default::default()
    };
    // Avis encore dus par la migration précédente : en tâche de fond.
    if let Some(p) = previous {
        Job::defer(dir, p).map_err(|e| e.to_string())?;
    }
    job.save(dir).map_err(|e| e.to_string())?;
    sh.wake.notify_one();
    Ok(json!({ "ok": true, "message": "Migration lancée : vos fichiers restent utilisables pendant le transfert." }))
}

fn cancel_node_move(sh: &Shared) -> Result<Value, String> {
    use crate::migration::{Job, Phase};
    let dir = &sh.config.data_dir;
    let mut job = Job::load(dir).ok_or("aucune migration en cours")?;
    if !job.active() {
        return Err("la migration n'est plus en cours".into());
    }
    job.cancel_requested = true;
    job.cancel_new_pending = true;
    job.phase = Phase::Cancelled;
    job.finished_at = (sh.clock)();
    job.rotation_due = job.handoff_sent;
    job.save(dir).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true, "message": "Migration annulée : vos fichiers restent sur votre Nœud actuel." }))
}

/// « Fermer » : une migration finie quitte la page ; ses avis encore dus
/// (annulation, libération, rotation) continuent en tâche de fond
/// (`protocols.migration-noeud#annulation`).
fn dismiss_node_move(sh: &Shared) -> Result<Value, String> {
    use crate::migration::Job;
    let dir = &sh.config.data_dir;
    if let Some(j) = Job::load(dir) {
        if j.active() {
            return Err("migration pas encore terminée".into());
        }
        Job::defer(dir, j).map_err(|e| e.to_string())?;
    }
    Job::remove(dir);
    Ok(json!({ "ok": true }))
}

/// « Repartir avec un espace vide » : proposé après 30 minutes d'échec
/// continu, confirmé par 4 mots de la phrase
/// (`protocols.migration-noeud#rien-de-recuperable`).
fn fresh_node_move(sh: &Shared, v: &Value) -> Result<Value, String> {
    use crate::migration::Job;
    let dir = &sh.config.data_dir;
    let mut job = Job::load(dir).ok_or("aucune migration en cours")?;
    if !job.active() {
        return Err("la migration n'est plus en cours".into());
    }
    if !job.choice_offered {
        return Err("choix proposé seulement après 30 minutes d'échec continu".into());
    }
    verify_phrase_proof(sh, v)?;
    job.fresh_requested = true;
    job.save(dir).map_err(|e| e.to_string())?;
    sh.wake.notify_one();
    Ok(json!({ "ok": true, "message": "Bascule vers un espace vide lancée : les fichiers entiers sur cet appareil y sont repris." }))
}

/// Page « Changer de Nœud » : sections et actions selon l'étape.
fn node_move_page(sh: &Shared, v: &mut Value) {
    use crate::migration::Job;
    let job = Job::load(&sh.config.data_dir);
    let busy = job.as_ref().is_some_and(|j| j.active());
    v["migration"] = node_move_status(sh);
    let found = sh.proposed.lock().unwrap().clone();
    let rows: Vec<Value> = found
        .iter()
        .filter(|n| n.node_id != sh.pub_node && !n.to_configure)
        .map(|n| {
            let name = s3m_protocol::pseudo::display(&[n.name.as_deref()], &n.node_id);
            let mut r = json!({
                "nœud": name,
                "adresse": n.addr,
                "trouvé par": n.origin.label(),
                "état": if n.accepting_users { json!("accepte de nouveaux utilisateurs") } else { json!({ "_texte": "fermé", "_badge": "Fermé au rattachement automatique" }) },
            });
            if !busy {
                r["_actions"] = json!([{ "nom": "start_node_move", "libellé": "Changer pour ce Nœud",
                    "valeurs": { "identifiant du Nœud": hex::encode(n.node_id), "adresse": n.addr },
                    "confirmer": format!("Déplacer vos fichiers vers {name} ? Votre identité reste sur votre Nœud actuel pendant le transfert, et vous pourrez annuler jusqu'à la bascule.") }]);
            }
            r
        })
        .collect();
    v["nœuds de destination"] = if rows.is_empty() { json!("aucun Nœud proposé pour l'instant : saisissez l'identifiant du Nœud choisi") } else { Value::Array(rows) };
    let a = v.get_mut("actions").and_then(|a| a.as_array_mut()).expect("actions");
    match &job {
        Some(j) if j.active() => {
            if j.choice_offered && !j.fresh_requested {
                a.push(json!({ "nom": "wait_node_move", "libellé": "Attendre leur retour", "style": "secondary", "champs": [] }));
                a.push(json!({ "nom": "fresh_node_move", "libellé": "Repartir avec un espace vide", "style": "danger", "champs": [],
                    "confirmer": format!("Repartir avec un espace vide ? {} fichier(s) entier(s) sur cet appareil seront repris, {} perdu(s), ainsi que l'historique des versions. Votre ancien Nœud sera déclaré perdu.", j.salvage_kept, j.salvage_lost.len()) }));
            }
            a.push(json!({ "nom": "cancel_node_move", "libellé": "Annuler la migration", "style": "danger", "champs": [],
                "confirmer": format!("Annuler la migration ? {}", j.cancel_explanation()) }));
        }
        Some(_) => a.push(json!({ "nom": "dismiss_node_move", "libellé": "Fermer", "style": "secondary", "champs": [] })),
        None => a.push(json!({ "nom": "start_node_move", "titre": "Autre Nœud", "libellé": "Changer pour ce Nœud",
            "champs": ["identifiant du Nœud", "adresse"],
            "aide": { "identifiant du Nœud": "Identifiant du Nœud choisi (64 caractères), donné par son opérateur", "adresse": "Facultatif : adresse d'échange de blocs du Nœud ; sinon lue dans l'annuaire" },
            "confirmer": "Déplacer vos fichiers vers ce Nœud ? Votre identité reste sur votre Nœud actuel pendant le transfert, et vous pourrez annuler jusqu'à la bascule." })),
    }
}

/// Section « migration » de la page « Changer de Nœud ».
fn node_move_status(sh: &Shared) -> Value {
    use crate::migration::{Job, Phase};
    let now = (sh.clock)();
    let Some(j) = Job::load(&sh.config.data_dir) else {
        return json!({ "message": "Aucune migration en cours. Choisissez un Nœud parmi les Nœuds proposés (ou saisissez son identifiant), puis « Changer pour ce Nœud ». Votre identité reste sur votre Nœud actuel jusqu'à la bascule ; vous pouvez annuler à tout moment avant." });
    };
    let mut v = json!({
        "message": j.summary(),
        "nouveau nœud": j.new_name.clone().unwrap_or_else(|| j.new_node_id.clone()),
        "blocs à transférer": j.total,
        "reçus du nœud actuel": j.from_old_node,
        "reconstruits depuis la parité": j.rebuilt,
        "restants": j.total.saturating_sub(j.received()),
    });
    if let Some((per_min, eta)) = j.rate(now).filter(|_| j.phase == Phase::Transferring) {
        v["débit (blocs par minute)"] = json!((per_min * 10.0).round() / 10.0);
        v["durée restante estimée (s)"] = json!(eta);
    }
    if j.choice_offered {
        v["fichiers entiers sur cet appareil"] = json!(j.salvage_kept);
        v["fichiers perdus"] = json!(j.salvage_lost.len());
        if j.salvage_kept > 0 && !j.salvage_lost.is_empty() {
            v["liste des fichiers perdus"] = json!(j.salvage_lost);
        }
    }
    // Textes du catalogue seulement : le détail d'une erreur réseau ou
    // système est au journal (`protocols.migration-noeud#rien-de-recuperable`).
    if let Some(e) = &j.error {
        let known = s3m_protocol::i18n::keyify_str(e).is_some_and(|k| !k.contains('|'));
        v["dernière erreur"] = json!(if known { e.as_str() } else { "étape en attente : nouvel essai automatique (détail dans le journal)" });
    }
    if j.active() {
        v["annulation"] = json!(j.cancel_explanation());
    }
    v
}

/// Autres appareils : avis `Migrated` du Nœud actuel, signé par l'identité
/// elle-même — rattachement au nouveau Nœud, l'identité redémarre et rejoue
/// ses modifications en attente (`protocols.migration-noeud#bascule`).
fn follow_migration_notice(sh: &Shared, notice: &[u8]) {
    let Ok(n) = s3m_protocol::migration::open_notice(notice, &sh.pub_user, Some(&s3m_protocol::dht::signer_id(&sh.priv_user))) else { return };
    if n.old_node_id != sh.pub_node || sh.restart_identity.load(std::sync::atomic::Ordering::SeqCst) {
        return;
    }
    // Migration conduite par cet appareil : sa bascule s'en charge.
    if crate::migration::Job::load(&sh.config.data_dir).is_some_and(|j| j.migration_id == hex::encode(n.migration_id)) {
        return;
    }
    let Some(addr) = n.new_node_addrs.iter().find_map(|a| with_p2p(a, &n.new_node_id).ok()) else { return };
    if write_node_config(sh, &hex::encode(n.new_node_id), &addr.to_string(), &n.new_salt).is_ok() {
        eprintln!("{}", s3m_protocol::i18n::tr("identité déplacée vers un autre Nœud depuis un autre appareil : suivi"));
        sh.restart_identity.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Un tour de conduite de la migration de cet appareil.
pub async fn node_move_tick(sh: &Arc<Shared>) {
    use crate::migration::Job;
    if let Some(n) = sh.session.migrated_notice() {
        follow_migration_notice(sh, &n);
    }
    let dir = sh.config.data_dir.clone();
    let now = (sh.clock)();
    deferred_node_moves(sh, now).await;
    let Some(mut job) = Job::load(&dir) else { return };
    let before = job.clone();
    if let Err(e) = node_move_step(sh, &mut job, now).await {
        if job.error.as_ref() != Some(&e) {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("déplacement vers un autre Nœud : {e}")));
        }
        job.error = Some(e);
    }
    // Bascule faite ailleurs pendant ce tour : la tâche n'est pas réécrite.
    if job != before && Job::load(&dir).is_some_and(|j| j.migration_id == job.migration_id) {
        let _ = job.save(&dir);
    }
    if !job.active() && !job.obligations() && now >= job.finished_at + crate::migration::SHOW_DONE_S {
        Job::remove(&dir);
    }
}

/// Avis encore dus par des migrations retirées de la page (annulation,
/// libération, rotation) : réessayés à chaque tour, sans rien bloquer ;
/// abandonnés à l'expiration de l'avis (6 mois) ou si l'ancien Nœud est
/// déclaré perdu (`protocols.migration-noeud#bascule`).
async fn deferred_node_moves(sh: &Arc<Shared>, now: u64) {
    use crate::migration::Job;
    let dir = &sh.config.data_dir;
    let jobs = Job::deferred(dir);
    if jobs.is_empty() {
        return;
    }
    let mut keep = Vec::new();
    for mut j in jobs {
        let _ = node_move_step(sh, &mut j, now).await;
        if j.obligations() {
            keep.push(j);
        }
    }
    let _ = Job::save_deferred(dir, &keep);
}

async fn node_move_step(sh: &Arc<Shared>, job: &mut crate::migration::Job, now: u64) -> Result<(), String> {
    use crate::migration::Phase;
    use s3m_protocol::migration::{self as pm, State};
    let mid: [u8; 16] = unhex_n(&job.migration_id)?;
    // Ancien Nœud déclaré perdu, ou avis expiré : plus rien ne lui est
    // demandé ; rotation d'un attachement qui n'est plus le courant : sans objet.
    if job.lost || (!job.active() && now >= job.finished_at + pm::NOTICE_KEEP_S) {
        job.drop_obligations();
    }
    if job.rotation_due && !job.old_node_id.eq_ignore_ascii_case(&sh.config.node.node_id) {
        job.rotation_due = false;
    }
    if job.cancel_requested || job.cancel_new_pending {
        // Les deux Nœuds, chacun jusqu'à son accusé de réception : le nouveau
        // abandonne et libère le compte, l'ancien révoque et dégèle.
        let mut errors = Vec::new();
        if !job.attached {
            job.cancel_new_pending = false; // aucun compte chez le nouveau Nœud
        }
        if job.cancel_new_pending {
            match move_session(sh, job) {
                Ok(new) => {
                    // Rattaché mais autorisation pas encore envoyée : le nouveau
                    // Nœud ne sait pas encore que ce compte sert à une migration ;
                    // il l'apprend d'abord, pour libérer le compte à l'annulation.
                    let known = if job.attached && job.grant_at == 0 {
                        let new_id: [u8; 32] = unhex_n(&job.new_node_id)?;
                        let g = pm::issue_grant(&sh.priv_user, &sh.pub_node, &new_id, &mid, now, pm::GRANT_MAX_S);
                        match new.start_migration(g, vec![job.old_addr.clone()]).await {
                            Ok(_) => {
                                job.grant_at = now;
                                true
                            }
                            Err(e) => {
                                errors.push(format!("annulation chez le nouveau Nœud : {e}"));
                                false
                            }
                        }
                    } else {
                        true
                    };
                    if known {
                        match new.cancel_migration(&mid).await {
                            Ok(()) => job.cancel_new_pending = false,
                            Err(e) => errors.push(format!("annulation chez le nouveau Nœud : {e}")),
                        }
                    }
                }
                Err(e) => errors.push(format!("annulation chez le nouveau Nœud : {e}")),
            }
        }
        if job.cancel_requested {
            match sh.session.cancel_migration(&mid).await {
                Ok(()) => job.cancel_requested = false,
                Err(e) => errors.push(format!("annulation chez votre Nœud actuel : {e}")),
            }
        }
        if errors.is_empty() {
            job.error = None;
            return Ok(());
        }
        return Err(errors.join(" ; "));
    }
    // Catalogue confié au Nœud abandonné (annulation, ou bascule refusée) :
    // clé d'attachement renouvelée, réessayée à chaque tour
    // (`protocols.migration-noeud#annulation`).
    if job.rotation_due && !job.active() {
        start_salt_rotation(sh, crate::salt_rotation::Reason::MigrationCancelled)?;
        job.rotation_due = false;
        return Ok(());
    }
    if job.phase == Phase::Done {
        if job.conclude_pending {
            conclude_old_node(sh, job, &mid).await?;
        }
        // Bascule vide interrompue avant la nouvelle configuration : reprise.
        if job.lost && !job.new_node_id.eq_ignore_ascii_case(&sh.config.node.node_id) {
            become_new_node(sh, job)?;
        }
        return Ok(());
    }
    if !job.active() {
        return Ok(());
    }
    let new_id: [u8; 32] = unhex_n(&job.new_node_id)?;
    // Adresse du nouveau Nœud : son entrée DHT si elle n'a pas été donnée.
    if job.new_addr.is_empty() {
        let dht = sh.dht.get().ok_or("adresse du nouveau Nœud inconnue (DHT indisponible)")?;
        let env = dht
            .get(new_id.to_vec())
            .await
            .map_err(|e| e.to_string())?
            .ok_or("nouveau Nœud introuvable dans l'annuaire : saisissez son adresse")?;
        job.new_addr = node_candidates(&new_id, &env).first().ok_or("entrée du nouveau Nœud sans adresse")?.to_string();
    }
    let new = move_session(sh, job)?;
    if !job.attached {
        // Annulation précédente vers ce même Nœud pas encore reçue : elle
        // passe d'abord, pour ne jamais libérer le compte de ce nouvel essai.
        let earlier = crate::migration::Job::deferred(&sh.config.data_dir)
            .iter()
            .any(|d| d.cancel_new_pending && d.attached && d.new_node_id == job.new_node_id);
        if earlier {
            return Ok(());
        }
        attach_new_node(sh, &new, &new_id, job).await?;
        return Ok(()); // session refaite au tour suivant si le sel a changé
    }
    let p = if job.grant_at == 0 || now >= job.grant_at + pm::GRANT_RENEW_S {
        let g = pm::issue_grant(&sh.priv_user, &sh.pub_node, &new_id, &mid, now, pm::GRANT_MAX_S);
        let p = new.start_migration(g, vec![job.old_addr.clone()]).await.map_err(|e| format!("nouveau Nœud : {e}"))?;
        job.grant_at = now;
        if job.handoff_sent {
            // Délégation de secours renouvelée comme l'autorisation.
            if let Ok(d) = sh.keeper.lock().await.delegate_to(&new_id, now + pm::GRANT_MAX_S) {
                let _ = new.delegate(d).await;
            }
        }
        p
    } else {
        new.migration_status().await.map_err(|e| format!("nouveau Nœud : {e}"))?
    };
    job.note_progress(&p, now);
    job.error = None;
    if p.needs_handoff && !job.handoff_sent {
        match send_handoff(sh, &new, &new_id, now).await {
            Ok(()) => {
                job.handoff_sent = true;
                job.no_catalog_since = 0;
            }
            // Rien à confier au nouveau Nœud : l'appareil compte lui-même.
            Err(e) if e == NO_CATALOG => {
                if job.no_catalog_since == 0 {
                    job.no_catalog_since = now;
                }
            }
            Err(e) => return Err(e),
        }
    } else {
        job.no_catalog_since = 0;
    }
    // Échec continu depuis 30 min : choix proposé, avec l'inventaire de
    // l'appareil (`protocols.migration-noeud#rien-de-recuperable`).
    job.choice_offered = job.phase == Phase::Transferring && job.choice_due(now);
    if job.choice_offered {
        if let Some(d) = sh.drive.clone() {
            if let Ok(s) = with_drive(&d, |g| g.salvage(None)).await {
                job.salvage_kept = s.files.len() as u64;
                job.salvage_lost = s.lost;
            }
        }
    } else {
        job.salvage_kept = 0;
        job.salvage_lost.clear();
    }
    if job.fresh_requested && job.phase == Phase::Transferring {
        if p.state != State::Complete {
            return fresh_switch(sh, job, now).await;
        }
        job.fresh_requested = false; // transfert complet entre-temps : bascule ordinaire
    }
    match job.phase {
        Phase::Transferring if p.state == State::Complete => {
            // Version des autres appareils reprise avant le gel.
            follow_remote_root(sh).await;
            freeze_old_node(sh, job, &new_id, &mid, now).await?;
            job.phase = Phase::Switching;
            job.frozen_at = now;
        }
        // Blocs introuvables, peut-être hors de la version courante : elle
        // est vérifiée sans geler ; complète, la bascule ordinaire suit.
        Phase::Transferring if p.state == State::Failed && p.failure == pm::Failure::BlocksMissing => {
            if missing_on_new(sh, &new).await.is_ok_and(|(root, m)| m.is_empty() && root.fs_root_hash != [0u8; 32]) {
                follow_remote_root(sh).await;
                freeze_old_node(sh, job, &new_id, &mid, now).await?;
                job.phase = Phase::Switching;
                job.frozen_at = now;
            }
        }
        Phase::Switching => switch_to_new_node(sh, &new, job, now).await?,
        _ => {}
    }
    Ok(())
}

/// Bascule vide (`protocols.migration-noeud#rien-de-recuperable`) : les
/// fichiers entiers sur l'appareil sont mis de côté, l'ancien Nœud est
/// déclaré perdu et l'identité redémarre sur le nouveau Nœud, où ils forment
/// la nouvelle racine ([`fresh_start_prepare`]).
async fn fresh_switch(sh: &Arc<Shared>, job: &mut crate::migration::Job, now: u64) -> Result<(), String> {
    let d = sh.drive.clone().ok_or("espace local indisponible")?;
    let dest = sh.config.data_dir.join(crate::migration::SALVAGE_DIR);
    let s = with_drive(&d, move |g| g.salvage(Some(&dest))).await.map_err(|e| {
        eprintln!("{}", s3m_protocol::i18n::tr(&format!("reprise des fichiers de l'appareil : {e}")));
        "reprise des fichiers de l'appareil impossible : nouvel essai automatique".to_string()
    })?;
    job.phase = crate::migration::Phase::Done;
    job.lost = true;
    job.salvaged = s.files.len() as u64;
    job.fresh_requested = false;
    job.choice_offered = false;
    job.drop_obligations();
    job.finished_at = now;
    job.error = None;
    job.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
    become_new_node(sh, job)
}

/// Rattachement de l'identité au nouveau Nœud de la tâche ; elle redémarre.
fn become_new_node(sh: &Shared, job: &crate::migration::Job) -> Result<(), String> {
    write_node_config(sh, &job.new_node_id, &job.new_addr, &unhex_n::<16>(&job.new_salt)?)?;
    eprintln!("{}", s3m_protocol::i18n::tr("changement de Nœud terminé : l'identité redémarre sur son nouveau Nœud"));
    sh.restart_identity.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// Au démarrage, avant l'ouverture de l'espace : bascule vide faite, l'espace
/// de l'ancien Nœud et ses copies pas encore dispersées sont écartés. Rend
/// le dossier des fichiers repris, à recréer dans l'espace vide.
fn fresh_start_prepare(config: &Config) -> Option<std::path::PathBuf> {
    let dir = &config.data_dir;
    let salvage = dir.join(crate::migration::SALVAGE_DIR);
    let due = salvage.join(crate::drive::SALVAGE_INDEX).exists()
        && crate::migration::Job::load(dir).is_some_and(|j| j.lost && j.new_node_id.eq_ignore_ascii_case(&config.node.node_id));
    if !due {
        return None;
    }
    let _ = std::fs::remove_dir_all(dir.join("workspace"));
    let _ = std::fs::remove_dir_all(dir.join("unsent"));
    Some(salvage)
}

/// Rattachement au nouveau Nœud (preuve VDF de l'identité, déjà calculée).
async fn attach_new_node(sh: &Shared, new: &NodeSession, new_id: &[u8; 32], job: &mut crate::migration::Job) -> Result<(), String> {
    let proof = user_proof(sh).await?;
    let sig_priv = s3m_core::keys::derive_sig_priv_user(&sh.priv_user, &sh.pub_user).map_err(|e| e.to_string())?;
    let sig_pub = s3m_protocol::dht::signer_id(&sig_priv);
    let signature = s3m_protocol::exchange::attach_signature(&sig_priv, &sh.pub_user, new_id);
    let salt: [u8; 16] = unhex_n(&job.new_salt)?;
    let (_, known) = new
        .attach(&sig_pub, &proof, signature)
        .await
        .map_err(|e| format!("rattachement au nouveau Nœud refusé : {e}"))?;
    if known.len() == 16 && known != salt {
        // Déjà rattaché à ce Nœud sous un autre sel : celui-ci est repris.
        job.new_salt = hex::encode(&known);
    }
    job.attached = true;
    Ok(())
}

/// Ni l'annuaire ni l'appareil n'ont de catalogue à confier au nouveau Nœud.
const NO_CATALOG: &str = "aucun catalogue de dispersion publié par votre Nœud actuel";

/// Catalogue de l'ancien attachement et délégation de secours confiés au
/// nouveau Nœud (`protocols.migration-noeud#reconstruction`) : jamais
/// l'ancien `K_attach` ni `sig_priv_dispersal`.
async fn send_handoff(sh: &Shared, new: &NodeSession, new_id: &[u8; 32], now: u64) -> Result<(), String> {
    let k_attach = sh.session.k_attach().map_err(|e| e.to_string())?;
    // Annuaire, sinon la dernière référence gardée sur l'appareil.
    let env = crate::rescue::dispersal_entry(sh, &k_attach).await.map_err(|_| NO_CATALOG.to_string())?;
    let pointer = s3m_protocol::dispersal::open_dispersal_entry(&k_attach, &env).map_err(|e| e.to_string())?;
    let kdc = s3m_core::k_dispersal::derive_k_dispersal_content(&k_attach).map_err(|e| e.to_string())?;
    let d = sh
        .keeper
        .lock()
        .await
        .delegate_to(new_id, now + s3m_protocol::migration::GRANT_MAX_S)
        .map_err(|_| "autorisation de secours absente : reconstruction impossible".to_string())?;
    new.delegate(d).await.map_err(|e| e.to_string())?;
    new.handoff_dispersal(s3m_protocol::dispersal::encode_root_pointer(&pointer), kdc)
        .await
        .map_err(|e| e.to_string())
}

fn signed_notice(sh: &Shared, job: &crate::migration::Job, new_id: &[u8; 32], mid: &[u8; 16], now: u64) -> Result<Vec<u8>, String> {
    Ok(s3m_protocol::migration::sign_notice(
        &sh.priv_user,
        &s3m_protocol::migration::Notice {
            user_id: sh.pub_user,
            old_node_id: unhex_n(&job.old_node_id)?,
            new_node_id: *new_id,
            new_node_addrs: vec![job.new_addr.clone()],
            new_salt: unhex_n(&job.new_salt)?,
            migration_id: *mid,
            frozen_at: now,
        },
    ))
}

/// Gel chez l'ancien Nœud ; injoignable, la bascule se fait quand même
/// (le gel et la libération lui seront envoyés à son retour).
async fn freeze_old_node(sh: &Shared, job: &crate::migration::Job, new_id: &[u8; 32], mid: &[u8; 16], now: u64) -> Result<(), String> {
    let notice = signed_notice(sh, job, new_id, mid, now)?;
    match sh.session.freeze_for_migration(notice).await {
        Ok(()) | Err(ExchangeError::Network(_)) => Ok(()),
        Err(e) => Err(format!("gel chez votre Nœud actuel : {e}")),
    }
}

/// Vérification sur le nouveau Nœud de chaque bloc de la version courante
/// de cet appareil, validation, puis rattachement de l'identité.
async fn switch_to_new_node(sh: &Arc<Shared>, new: &NodeSession, job: &mut crate::migration::Job, now: u64) -> Result<(), String> {
    use crate::migration::{Phase, FINAL_PASS_S};
    let (root, missing) = missing_on_new(sh, new).await?;
    if !missing.is_empty() {
        if now < job.frozen_at + FINAL_PASS_S {
            return Ok(()); // dernière passe du nouveau Nœud en cours
        }
        // Bascule refusée : gel levé, migration abandonnée des deux côtés.
        job.missing_blocks = missing.iter().map(hex::encode).collect();
        // Annulation envoyée aux deux Nœuds au tour suivant, jusqu'à leur accusé.
        job.cancel_requested = true;
        job.cancel_new_pending = true;
        job.phase = Phase::Failed;
        job.finished_at = now;
        job.rotation_due = job.handoff_sent;
        return Ok(());
    }
    new.note_root(&root.fs_root_hash, &root.encryption_salt, root.key_version);
    let (ok, cur) = new
        .commit_root(&[0u8; 32], &root.fs_root_hash)
        .await
        .map_err(|e| format!("validation chez le nouveau Nœud : {e}"))?;
    if !ok && cur != root.fs_root_hash.to_vec() {
        return Err("le nouveau Nœud détient déjà une autre version de vos fichiers".into());
    }
    write_node_config(sh, &job.new_node_id, &job.new_addr, &unhex_n::<16>(&job.new_salt)?)?;
    job.phase = Phase::Done;
    job.conclude_pending = true;
    job.finished_at = now;
    job.save(&sh.config.data_dir).map_err(|e| e.to_string())?;
    eprintln!("{}", s3m_protocol::i18n::tr("changement de Nœud terminé : l'identité redémarre sur son nouveau Nœud"));
    sh.restart_identity.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

/// Blocs de la version courante de cet appareil absents du nouveau Nœud,
/// après renvoi des copies locales pas encore dispersées
/// (`protocols.dispersion-transactionnelle#copie-locale`).
async fn missing_on_new(sh: &Shared, new: &NodeSession) -> Result<(Root, Vec<BlockHash>), String> {
    let d = sh.drive.clone().ok_or("espace local indisponible")?;
    let (root, reach) = with_drive(&d, |g| (g.root(), g.reachable())).await;
    let reach = reach.ok_or("arborescence illisible sur cet appareil : vérification reportée")?;
    let list: Vec<BlockHash> = reach.into_iter().collect();
    let mut missing = Vec::new();
    for chunk in list.chunks(s3m_protocol::exchange::MAX_RELEASE_BLOCKS) {
        let st = new.block_status(chunk).await.map_err(|e| format!("vérification : {e}"))?;
        missing.extend(chunk.iter().zip(st).filter(|(_, (present, _))| !present).map(|(h, _)| *h));
    }
    if let Some(u) = sh.unsent.clone() {
        let mut still = Vec::new();
        for h in missing {
            let sent = match u.read(&h) {
                Some(frame) => new.put_block(frame).await.is_ok_and(|x| x == h.to_vec()),
                None => false,
            };
            if !sent {
                still.push(h);
            }
        }
        missing = still;
    }
    Ok((root, missing))
}

/// Après la bascule : gel (s'il n'a pas pu être fait) puis libération chez
/// l'ancien Nœud ; injoignable, réessayée à chaque tour.
async fn conclude_old_node(sh: &Shared, job: &mut crate::migration::Job, mid: &[u8; 16]) -> Result<(), String> {
    let old_id: [u8; 32] = unhex_n(&job.old_node_id)?;
    let old = session_for(sh, &old_id, &job.old_addr, &unhex_n::<16>(&job.old_salt)?)?;
    let new_id: [u8; 32] = unhex_n(&job.new_node_id)?;
    let notice = signed_notice(sh, job, &new_id, mid, (sh.clock)())?;
    match old.freeze_for_migration(notice).await {
        Ok(()) | Err(ExchangeError::Migrated(_)) => {}
        Err(e) => return Err(format!("libération de l'ancienne copie en attente : {e}")),
    }
    match old.conclude_migration(mid).await {
        Ok(_) | Err(ExchangeError::Migrated(_)) => {
            job.conclude_pending = false;
            job.error = None;
            Ok(())
        }
        Err(e) => Err(format!("libération de l'ancienne copie en attente : {e}")),
    }
}

// ------------------------------------------------ rotation du sel d'attachement

/// Un dépôt d'urgence attend : la rotation le rendrait illisible
/// (`securite.rotation-attachement#deroule`, étape 1).
fn emergency_deposit(sh: &Shared) -> bool {
    let current = sh.drive.as_ref().is_some_and(|d| d.lock().unwrap().emergency_current());
    current || !sh.emergency.lock().unwrap().deposits.is_empty()
}

/// Rotation demandée (bouton, ou annulation d'une migration) : la tâche est
/// enregistrée, la conduite se fait au tour de surveillance.
pub(crate) fn start_salt_rotation(sh: &Shared, reason: crate::salt_rotation::Reason) -> Result<(), String> {
    use crate::salt_rotation::{SaltJob, DEPOSIT_REFUSAL};
    let dir = &sh.config.data_dir;
    if SaltJob::load(dir).is_some_and(|j| j.pending()) {
        return Ok(()); // déjà demandée
    }
    if emergency_deposit(sh) {
        return Err(DEPOSIT_REFUSAL.into());
    }
    if crate::migration::Job::load(dir).is_some_and(|j| j.active()) {
        return Err("migration de Nœud en cours : renouvelez la clé d'attachement après la bascule ou l'annulation".into());
    }
    let now = (sh.clock)();
    SaltJob::new(&sh.salt, &sh.salt, reason, now)?.save(dir).map_err(|e| e.to_string())?;
    sh.wake.notify_one();
    Ok(())
}

fn renew_attachment_key(sh: &Shared) -> Result<Value, String> {
    start_salt_rotation(sh, crate::salt_rotation::Reason::Manual)?;
    Ok(json!({ "ok": true, "message": "Renouvellement de la clé d'attachement lancé : vos autres appareils suivront seuls." }))
}

/// Section « clé d'attachement » de l'écran « Mon compte », avec son bouton.
fn attachment_key_page(sh: &Shared, v: &mut Value) {
    use crate::salt_rotation::{SaltJob, CONFIRM, DEPOSIT_REFUSAL};
    let job = SaltJob::load(&sh.config.data_dir);
    let content = match &job {
        Some(j) => {
            let mut s = json!({ "message": j.summary() });
            if let Some(e) = j.error.as_ref().filter(|_| j.pending()) {
                s["dernière erreur"] = json!(e);
            }
            s
        }
        None => json!({ "message": "Clé propre à votre rattachement à ce Nœud. Renouvelez-la si vous l'avez confiée à un autre Nœud (migration annulée) ; vos fichiers et vos autres appareils ne sont pas touchés." }),
    };
    let mut a = json!({ "nom": "renew_attachment_key", "libellé": "Renouveler la clé d'attachement",
        "style": "secondary", "champs": [], "confirmer": CONFIRM });
    if emergency_deposit(sh) {
        a["désactivé"] = json!(DEPOSIT_REFUSAL);
    } else if job.as_ref().is_some_and(|j| j.pending()) {
        a["désactivé"] = json!("Renouvellement déjà en cours.");
    }
    v["clé d'attachement"] = json!({ "_contenu": content, "_formulaires": [a] });
}

/// Sel courant adopté (`SaltRotated`, entrée User, ou rotation confirmée) :
/// configuration réécrite, l'identité redémarre sous ce sel.
fn adopt_salt(sh: &Shared, salt: &[u8], why: &str) -> bool {
    if salt.len() != 16 || salt == sh.salt.as_slice() {
        return false;
    }
    let addr = sh.session.node_addr().to_string();
    match write_node_config(sh, &hex::encode(sh.pub_node), &addr, salt) {
        Ok(()) => {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("clé de rattachement : {why} ; redémarrage de l'identité")));
            sh.restart_identity.store(true, std::sync::atomic::Ordering::SeqCst);
            true
        }
        Err(e) => {
            eprintln!("{}", s3m_protocol::i18n::tr(&format!("clé de rattachement : {why}, configuration non écrite : {e}")));
            false
        }
    }
}

/// Un tour de rotation du sel, après la sonde du Nœud ; vrai si l'identité
/// redémarre (`securite.rotation-attachement`).
async fn salt_rotation_tick(sh: &Shared, probe: &Result<Vec<u8>, ExchangeError>, now: u64) -> bool {
    use crate::salt_rotation::{Reason, SaltJob};
    let dir = sh.config.data_dir.clone();
    // Autre appareil, ou configuration restaurée : le Nœud donne le sel courant.
    if let Err(ExchangeError::SaltRotated(new)) = probe {
        return adopt_salt(sh, new, "renouvelée depuis un autre appareil");
    }
    let job = SaltJob::load(&dir);
    if let Some(mut j) = job.clone().filter(|j| j.pending()) {
        let Some(new) = j.new_salt() else {
            SaltJob::remove(&dir);
            return false;
        };
        if emergency_deposit(sh) {
            j.error = Some(crate::salt_rotation::DEPOSIT_REFUSAL.into());
            let _ = j.save(&dir);
            return false;
        }
        let session = if j.via_salt == hex::encode(&sh.salt) {
            Ok(sh.session.clone())
        } else {
            let via = hex::decode(&j.via_salt).unwrap_or_default();
            session_for(sh, &sh.pub_node, &sh.session.node_addr().to_string(), &via)
        };
        let r = match session {
            Ok(s) => s.rotate_attachment(&new).await,
            Err(e) => {
                j.error = Some(e);
                let _ = j.save(&dir);
                return false;
            }
        };
        match r {
            Ok(()) => {}
            Err(ExchangeError::SaltRotated(cur)) if cur == new => {} // déjà appliquée, accusé perdu
            Err(ExchangeError::Refused(Refusal::Malformed)) => {
                // Sel déjà utilisé : un autre, au tour suivant.
                let _ = j.reroll();
                j.error = None;
                let _ = j.save(&dir);
                return false;
            }
            Err(ExchangeError::Migrated(_)) => {
                SaltJob::remove(&dir);
                return false;
            }
            Err(e) => {
                j.error = Some(e.to_string());
                let _ = j.save(&dir);
                return false;
            }
        }
        // Accusé du Nœud : le sel change ici aussi (`#deroule`, étape 4).
        j.acked_at = now;
        j.error = None;
        let _ = j.save(&dir);
        return adopt_salt(sh, &new, "renouvelée");
    }
    if !matches!(probe, Err(ExchangeError::Refused(Refusal::Unauthorized))) {
        if job.as_ref().is_some_and(|j| !j.recent(now)) {
            SaltJob::remove(&dir);
        }
        return false;
    }
    // Nœud restauré avec le sel précédent (`#reprise`) : il l'accepte encore ?
    // Alors nouvelle rotation, avec un sel neuf, envoyée sous ce sel-là.
    if let Some(j) = job.filter(|j| j.recent(now) && j.new_salt == hex::encode(&sh.salt)) {
        let old = hex::decode(&j.old_salt).unwrap_or_default();
        if let Ok(s) = session_for(sh, &sh.pub_node, &sh.session.node_addr().to_string(), &old) {
            if matches!(s.probe().await, Ok(_) | Err(ExchangeError::Refused(Refusal::NotFound))) {
                if let Ok(next) = SaltJob::new(&old, &old, Reason::Resume, now) {
                    let _ = next.save(&dir);
                    eprintln!("{}", s3m_protocol::i18n::tr("clé de rattachement : Nœud restauré avec l'ancienne clé ; nouveau renouvellement"));
                }
                return false;
            }
        }
    }
    // Transition passée : le sel courant de l'entrée User (publiée par les
    // appareils qui ont suivi).
    if let Some(client) = sh.dht.get() {
        if let Some(plain) = crate::publish::read_user_entry(client, &sh.priv_user, &sh.pub_user).await {
            if let Some(a) = plain.attachments.iter().find(|a| a.node_id == sh.pub_node) {
                return adopt_salt(sh, &a.salt, "clé courante lue dans l'annuaire");
            }
        }
    }
    false
}
