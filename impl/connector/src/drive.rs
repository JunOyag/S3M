//! Moteur du lecteur monté — id `protocols.acces-applicatif` (backends) et
//! `protocols.ecriture-differee`. Réf. spec :
//! docs/04-protocols/acces-applicatif.md, docs/04-protocols/ecriture-differee.md.
//!
//! Indépendant du système (WinFsp, FUSE) : opérations par chemin (`/a/b`).
//! - Lecture : modifications locales d'abord, sinon système de fichiers
//!   distant (`access::Volume`, récupération paresseuse) ; blocs bruts
//!   (chiffrés) gardés dans le cache local (`crate::block_cache`), seuls les
//!   blocs de la plage lue sont déchiffrés.
//! - Écriture : copie locale reconstituée, modifiée par plages d'octets ;
//!   les modifications (fichier, répertoire, déplacement, suppression) sont
//!   journalisées sur disque.
//! - Synchronisation : réémission copy-on-write des fichiers modifiés et des
//!   seuls répertoires ancêtres, envoi des blocs au Nœud, puis validation de
//!   la nouvelle racine (`CommitRoot`) ; un refus = conflit, rien n'est perdu.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::access::{AccessError, FileChain, Root, Volume, DIRECTORY_MIME};
use crate::block_cache::{BlockCache, Kind};
use crate::fs::{write_directory, write_file, BlockHash, Entry, Sealing};
use crate::integrity::{BlockSource, RepairRequest};

/// Version de clé maîtresse utilisée par ce Connecteur.
pub const KEY_VERSION: u16 = 1;
const FILE_MIME: &str = "application/octet-stream";
const NO_ROOT: BlockHash = [0; 32];

/// Droits d'un fichier : seul le droit d'exécution est conservé
/// (`protocols.acces-applicatif#lecteur-fuse`).
fn file_mode(exec: bool) -> u16 {
    if exec {
        0o755
    } else {
        0o644
    }
}

/// Droit d'exécution du propriétaire.
const EXEC_BIT: u16 = 0o100;

/// Accès aux blocs et à la racine chez le Nœud.
pub trait BlockIo: Send + Sync {
    /// Bloc absent ou altéré chez le Nœud : reconstruit depuis la parité des
    /// partenaires (`protocols.integrite-lecture`).
    fn reconstruct(&self, _: &BlockHash) -> Option<Vec<u8>> {
        None
    }
    fn get(&self, hash: &BlockHash) -> Option<Vec<u8>>;
    fn put(&self, hash: &BlockHash, frame: Vec<u8>) -> Result<(), String>;
    /// `Ok(None)` : validée ; `Ok(Some(courante))` : conflit.
    fn commit(&self, base: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String>;
    /// Racine connue (sel et version) : son descripteur scellé accompagnera
    /// sa validation (`crypto.k-self#k-root`).
    fn note_root(&self, _root: &Root) {}
    /// Copie chiffrée du bloc gardée sur cet appareil (blocs envoyés pas
    /// encore dispersés) : lisible sans le Nœud.
    fn holds(&self, _hash: &BlockHash) -> bool {
        false
    }
}

/// Blocs lus au Nœud, gardés dans le cache local (`Kind::Dir` : blocs de
/// répertoire, relus hors ligne pour réémettre l'arborescence — écriture
/// d'urgence).
struct Source<'a>(&'a dyn BlockIo, Option<(&'a BlockCache, Kind)>);

impl BlockSource for Source<'_> {
    fn fetch_from_node(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        let Some((cache, kind)) = self.1 else {
            return self.0.get(hash);
        };
        if let Some(b) = cache.get(hash) {
            return Some(b);
        }
        let b = self.0.get(hash)?;
        // Seul un bloc conforme à son hash est gardé.
        if s3m_core::symmetric_suite::hash_sha256(&b) == *hash {
            cache.put(hash, &b, kind);
        }
        Some(b)
    }
    fn reconstruct(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        let b = self.0.reconstruct(hash)?;
        if s3m_core::symmetric_suite::hash_sha256(&b) != *hash {
            return None;
        }
        if let Some((cache, kind)) = self.1 {
            cache.put(hash, &b, kind);
        }
        Some(b)
    }
}

/// Erreurs du lecteur.
#[derive(Debug, thiserror::Error)]
pub enum DriveError {
    #[error("introuvable")]
    NotFound,
    #[error("existe déjà")]
    Exists,
    #[error("pas un répertoire")]
    NotADirectory,
    #[error("est un répertoire")]
    IsADirectory,
    #[error("répertoire non vide")]
    NotEmpty,
    #[error("conflit : la racine a changé chez le Nœud")]
    Conflict,
    #[error("en lecture seule (partage reçu)")]
    ReadOnly,
    #[error("« .shared » est réservé aux partages reçus : choisissez un autre nom")]
    Reserved,
    #[error("« .. » n'est pas un nom de fichier")]
    BadName,
    #[error("Nœud : {0}")]
    Node(String),
    #[error(transparent)]
    Access(#[from] AccessError),
    #[error(transparent)]
    Fs(#[from] crate::fs::FsError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Attributs présentés au système.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub is_dir: bool,
    pub size: u64,
    pub created_at: u64,
    pub modified_at: u64,
}

impl Meta {
    pub fn of(e: &Entry) -> Self {
        Meta {
            is_dir: e.mime_type == DIRECTORY_MIME,
            size: e.size_bytes,
            created_at: e.created_at,
            modified_at: e.modified_at,
        }
    }
}

// --------------------------------------------------- journal persistant

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SavedEntry {
    name: String,
    size_bytes: u64,
    mime_type: String,
    first_block_hash: String,
    encryption_salt: String,
    key_version: u16,
    permissions: u16,
    created_at: u64,
    modified_at: u64,
}

impl From<&Entry> for SavedEntry {
    fn from(e: &Entry) -> Self {
        SavedEntry {
            name: e.name.clone(),
            size_bytes: e.size_bytes,
            mime_type: e.mime_type.clone(),
            first_block_hash: hex::encode(e.first_block_hash),
            encryption_salt: hex::encode(e.encryption_salt),
            key_version: e.key_version,
            permissions: e.permissions,
            created_at: e.created_at,
            modified_at: e.modified_at,
        }
    }
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .unwrap_or([0; N])
}

impl From<&SavedEntry> for Entry {
    fn from(e: &SavedEntry) -> Self {
        Entry {
            name: e.name.clone(),
            size_bytes: e.size_bytes,
            mime_type: e.mime_type.clone(),
            first_block_hash: arr(&e.first_block_hash),
            encryption_salt: arr(&e.encryption_salt),
            key_version: e.key_version,
            permissions: e.permissions,
            created_at: e.created_at,
            modified_at: e.modified_at,
            wrapped_key: Vec::new(),
        }
    }
}

/// Modification locale en attente de synchronisation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
enum Change {
    /// Contenu local complet (fichier du répertoire de travail).
    File {
        cache: String,
        created_at: u64,
        modified_at: u64,
        /// Droit d'exécution (`protocols.acces-applicatif#lecteur-fuse`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        exec: bool,
    },
    /// Nouveau répertoire.
    Dir {
        created_at: u64,
    },
    /// Élément distant inchangé, déplacé ici.
    Moved(SavedEntry),
    Deleted,
    /// Contenu local déposé chez les Nœuds de secours puis libéré : il ne
    /// reste ici que ses blocs chiffrés, dans la zone d'urgence
    /// (`protocols.espace-secours#liberation`). Toujours à envoyer.
    Sealed { entry: SavedEntry, blocks: Vec<String> },
}

/// Arborescence déposée en urgence (`protocols.espace-secours`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct SavedEmergency {
    /// `Journal::revision` au moment du dépôt.
    revision: u64,
    base: String,
    first: String,
    salt: String,
    key_version: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Journal {
    fs_root_hash: String,
    encryption_salt: String,
    key_version: u16,
    changes: BTreeMap<String, Change>,
    next_file: u64,
    /// Incrémenté à chaque modification locale.
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    emergency: Option<SavedEmergency>,
    /// Blocs de l'ancienne racine à libérer chez le Nœud, après un
    /// `CommitRoot` confirmé (`protocols.echange-blocs` § Libération).
    #[serde(default)]
    to_release: Vec<String>,
    /// Blocs remplacés gardés pour l'historique : `(hash, remplacé le)`,
    /// libérés après la durée de conservation
    /// (`protocols.historique-versions`).
    #[serde(default)]
    held: Vec<(String, u64)>,
}

/// Arborescence construite pour un dépôt d'urgence : racine de base,
/// nouvelle racine et blocs chiffrés à déposer.
#[derive(Debug, Clone)]
pub struct EmergencyBuild {
    /// `Journal::revision` de l'arborescence construite.
    pub revision: u64,
    pub base: BlockHash,
    pub root: Root,
    pub blocks: Vec<(BlockHash, Vec<u8>)>,
}

/// `BlockIo` qui garde les blocs émis au lieu de les envoyer.
struct Collector {
    inner: Arc<dyn BlockIo>,
    blocks: std::sync::Mutex<Vec<(BlockHash, Vec<u8>)>>,
}

impl BlockIo for Collector {
    fn get(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        self.inner.get(hash)
    }
    fn put(&self, hash: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        self.blocks.lock().unwrap().push((*hash, frame));
        Ok(())
    }
    fn holds(&self, hash: &BlockHash) -> bool {
        self.inner.holds(hash)
    }
    fn commit(&self, _: &BlockHash, _: &BlockHash) -> Result<Option<BlockHash>, String> {
        Err("dépôt d'urgence : pas de validation".into())
    }
}

/// Blocs gardés sur cet appareil seulement (copies pas encore dispersées) :
/// jamais le Nœud ni la parité (`protocols.migration-noeud#rien-de-recuperable`).
struct LocalOnly(Arc<dyn BlockIo>);

impl BlockIo for LocalOnly {
    fn get(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        if self.0.holds(hash) {
            self.0.get(hash)
        } else {
            None
        }
    }
    fn put(&self, _: &BlockHash, _: Vec<u8>) -> Result<(), String> {
        Err("lecture sur l'appareil seulement".into())
    }
    fn commit(&self, _: &BlockHash, _: &BlockHash) -> Result<Option<BlockHash>, String> {
        Err("lecture sur l'appareil seulement".into())
    }
    fn holds(&self, hash: &BlockHash) -> bool {
        self.0.holds(hash)
    }
}

/// Fichiers de la version courante entiers sur cet appareil : chemin et
/// tout le contenu lisibles sans le Nœud ni la parité
/// (`protocols.migration-noeud#rien-de-recuperable`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Salvage {
    /// Répertoires à recréer, parents d'abord.
    pub dirs: Vec<String>,
    /// Fichiers entiers ; copiés, le `i`-ième sous le nom `{i:08}`.
    pub files: Vec<String>,
    /// Fichiers perdus ; un répertoire illisible finit par « / ».
    pub lost: Vec<String>,
}

/// Fichier d'index d'une reprise, dans son dossier.
pub const SALVAGE_INDEX: &str = "index.json";
/// Taille des lectures et écritures d'une reprise.
const SALVAGE_CHUNK: usize = 1 << 20;

/// Zone d'urgence de l'appareil d'abord (hash vérifié), puis le Nœud.
struct Vault {
    dir: PathBuf,
    inner: Arc<dyn BlockIo>,
}

/// Bloc chiffré de la zone d'urgence `dir`, vérifié.
fn vault_block(dir: &std::path::Path, hash: &BlockHash) -> Option<Vec<u8>> {
    std::fs::read(dir.join(hex::encode(hash)))
        .ok()
        .filter(|b| s3m_core::symmetric_suite::hash_sha256(b) == *hash)
}

impl BlockIo for Vault {
    fn get(&self, hash: &BlockHash) -> Option<Vec<u8>> {
        vault_block(&self.dir, hash).or_else(|| self.inner.get(hash))
    }
    fn put(&self, hash: &BlockHash, frame: Vec<u8>) -> Result<(), String> {
        self.inner.put(hash, frame)
    }
    fn commit(&self, base: &BlockHash, new: &BlockHash) -> Result<Option<BlockHash>, String> {
        self.inner.commit(base, new)
    }
    fn note_root(&self, root: &Root) {
        self.inner.note_root(root)
    }
    fn holds(&self, hash: &BlockHash) -> bool {
        self.inner.holds(hash)
    }
}

// ---------------------------------------------------------------- chemins

fn norm(path: &str) -> String {
    let parts: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    format!("/{}", parts.join("/"))
}

fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

fn base_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or("")
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// « dossier/nom (conflit AAAA-MM-JJ HHhMM).ext », unique parmi `taken`.
pub(crate) fn conflict_name(path: &str, now: u64, taken: &[String]) -> String {
    let (dir, file) = path.rsplit_once('/').unwrap_or(("", path));
    let (stem, ext) = match file.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s, format!(".{e}")),
        _ => (file, String::new()),
    };
    // Date civile UTC (algorithme de H. Hinnant).
    let z = (now / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let (h, mi) = ((now % 86_400) / 3600, (now % 3600) / 60);
    let base = format!("{dir}/{stem} (conflit {y}-{m:02}-{d:02} {h:02}h{mi:02})");
    let mut name = format!("{base}{ext}");
    let mut n = 2;
    while taken.contains(&name) {
        name = format!("{base} {n}{ext}");
        n += 1;
    }
    name
}

/// Contenus encore présents ailleurs dans l'espace (éléments déplacés) ;
/// chacun n'excuse qu'une disparition.
#[derive(Default)]
struct Kept(HashMap<BlockHash, usize>);

impl Kept {
    fn add(&mut self, h: BlockHash) {
        *self.0.entry(h).or_default() += 1;
    }

    fn take(&mut self, h: &BlockHash) -> bool {
        match self.0.get_mut(h) {
            Some(n) if *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }
}

fn is_under(path: &str, ancestor: &str) -> bool {
    ancestor == "/" && path != "/"
        || path.len() > ancestor.len()
            && path.starts_with(ancestor)
            && path.as_bytes()[ancestor.len()] == b'/'
}

// ------------------------------------------------------------------ lecteur

/// Lecteur : vue fusionnée (distant + modifications locales).
/// Dossier virtuel des partages reçus (`protocols.partage#connecteur`) :
/// toujours `.shared`, nom réservé à la racine (ni créé, ni importé, ni
/// renommé par l'utilisateur).
pub const SHARED_DIR: &str = "/.shared";

/// Source des partages reçus, en lecture seule ; chemins relatifs à
/// [`SHARED_DIR`] (`/` : sa racine).
pub trait SharedTree: Send + Sync {
    fn stat(&self, rel: &str) -> Result<Option<Meta>, DriveError>;
    fn list(&self, rel: &str) -> Result<Vec<(String, Meta)>, DriveError>;
    fn read(&self, rel: &str, offset: u64, len: usize) -> Result<Vec<u8>, DriveError>;
    /// Change quand les partages reçus changent (ajout, mise à jour,
    /// retrait) : les vues déjà ouvertes se rafraîchissent.
    fn version(&self) -> u64 {
        0
    }
}

/// Élément de son propre espace à partager : version synchronisée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedElement {
    pub is_dir: bool,
    pub name: String,
    pub size_bytes: u64,
    pub modified_at: u64,
    pub first_block_hash: BlockHash,
    pub element_key: [u8; 32],
}

/// Chemin sous [`SHARED_DIR`] : relatif (`/…`), sinon `None`.
fn shared_rel(p: &str) -> Option<String> {
    if p == SHARED_DIR {
        return Some("/".into());
    }
    p.strip_prefix(SHARED_DIR)
        .filter(|r| r.starts_with('/'))
        .map(str::to_string)
}

/// Écriture refusée sous [`SHARED_DIR`] : le nom lui-même est réservé,
/// son contenu en lecture seule, que des partages soient montés ou non ;
/// refusée aussi sous un nom qui désigne le dossier parent.
fn reserved(p: &str) -> Result<(), DriveError> {
    if p != "/" && !p[1..].split('/').all(crate::fs::is_plain_name) {
        return Err(DriveError::BadName);
    }
    match shared_rel(p) {
        Some(r) if r == "/" => Err(DriveError::Reserved),
        Some(_) => Err(DriveError::ReadOnly),
        None => Ok(()),
    }
}

/// Contenu d'un fichier supprimé ou remplacé pendant qu'il est ouvert
/// (`protocols.acces-applicatif#lecteur-fuse`) — voir [`Drive::detach`].
#[derive(Debug)]
pub enum Detached {
    /// Copie locale ouverte, déjà sans nom sur le disque.
    Local(std::fs::File),
    /// Contenu resté chez le Nœud, lu à la demande.
    Remote(Box<Entry>),
}

pub struct Drive {
    /// Partages reçus, montés sous [`SHARED_DIR`].
    pub shared: Option<Arc<dyn SharedTree>>,
    io: Arc<dyn BlockIo>,
    keys: HashMap<u16, [u8; 32]>,
    root: Root,
    journal: Journal,
    workspace: PathBuf,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    nonce: Box<dyn FnMut() -> [u8; 12] + Send>,
    salt: Box<dyn FnMut() -> [u8; 16] + Send>,
    /// Blocs altérés ou absents chez le Nœud, reconstruits depuis la parité :
    /// à lui renvoyer ([`crate::repairs`]).
    pub repairs: Vec<RepairRequest>,
    /// Éléments dont un bloc n'a pu être ni lu ni reconstruit, par chemin.
    pub damaged: BTreeMap<String, Damaged>,
    /// Blocs irrécupérables de l'opération en cours.
    unreadable: Vec<BlockHash>,
    /// Dernier conflit de synchronisation (racine courante chez le Nœud).
    pub conflict: Option<BlockHash>,
    /// Conservation de l'historique (s) ; 0 : blocs remplacés libérés
    /// aussitôt.
    retention_s: u64,
    /// Version de la clé maîtresse des nouvelles écritures
    /// (`crypto.master-key-chain`).
    version: u16,
    /// Cache local des blocs bruts (`deploiement.packaging#cache-local`).
    cache: Arc<BlockCache>,
    /// Chaînes des fichiers déjà ouverts (par `first_block_hash`).
    chains: HashMap<BlockHash, FileChain>,
    /// Répertoires distants déjà déchiffrés.
    dirs: std::cell::RefCell<crate::access::DirCache>,
    /// Contenus envoyés d'avance, par empreinte du contenu clair.
    presealed: HashMap<[u8; 32], Presealed>,
    /// Modifications déjà traitées d'avance : chemin → (copie locale,
    /// modifié le).
    preseal_seen: HashMap<String, (String, u64)>,
}

/// Bloc illisible d'un élément (`protocols.integrite-lecture`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Damaged {
    pub block: BlockHash,
    /// Premier bloc de l'élément lors de la lecture : un autre depuis veut
    /// dire que l'élément a été remplacé.
    first: Option<BlockHash>,
}

/// Réparations et éléments illisibles gardés au plus.
const REPAIRS_MAX: usize = 64;

/// Chaînes gardées en mémoire au plus.
const CHAINS_MAX: usize = 256;

/// Contenu chiffré et envoyé d'avance ([`Drive::preseal_next`]).
#[derive(Debug, Clone)]
struct Presealed {
    first: BlockHash,
    salt: [u8; 16],
    version: u16,
    blocks: Vec<BlockHash>,
    /// Repris par la synchronisation en cours (jamais deux fois : deux
    /// entrées ne partagent pas de blocs, sinon la libération de l'une
    /// emporterait l'autre).
    used: bool,
}

/// Fichier chiffré sous le verrou de l'espace, à envoyer au Nœud hors du
/// verrou ([`PresealJob::upload`]) puis à rendre ([`Drive::preseal_done`]).
pub struct PresealJob {
    path: String,
    mark: (String, u64),
    digest: [u8; 32],
    salt: [u8; 16],
    version: u16,
    chain: crate::fs::Chain,
}

impl PresealJob {
    pub fn upload(&self, io: &dyn BlockIo) -> Result<(), DriveError> {
        for (h, frame) in &self.chain.blocks {
            io.put(h, frame.clone()).map_err(DriveError::Node)?;
        }
        Ok(())
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("CSPRNG du système");
    b
}

impl Drive {
    /// Ouvre le lecteur : `workspace` contient le journal, les copies
    /// locales et, par défaut, le cache des blocs (`workspace\cache`, 2 Gio).
    pub fn open(
        io: Arc<dyn BlockIo>,
        master_key: [u8; 32],
        workspace: PathBuf,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Self, DriveError> {
        let cache = Arc::new(BlockCache::open(&workspace.join("cache"), crate::block_cache::DEFAULT_MAX_BYTES)?);
        Self::open_with_cache(io, master_key, workspace, clock, cache)
    }

    /// Comme [`Drive::open`], avec un cache de blocs choisi (chemin et
    /// taille réglés dans « Stockage local »).
    pub fn open_with_cache(
        io: Arc<dyn BlockIo>,
        master_key: [u8; 32],
        workspace: PathBuf,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
        cache: Arc<BlockCache>,
    ) -> Result<Self, DriveError> {
        std::fs::create_dir_all(workspace.join("files"))?;
        // Ancien cache de fichiers déchiffrés : effacé ; anciens blocs de
        // répertoire (`dirs`) repris dans le cache des blocs.
        crate::block_cache::purge_legacy(&workspace.join("cache"));
        let dirs = workspace.join("dirs");
        if let Ok(rd) = std::fs::read_dir(&dirs) {
            for e in rd.flatten() {
                let name = e.file_name();
                let hash = name.to_str().and_then(|n| hex::decode(n).ok()).and_then(|b| <BlockHash>::try_from(b).ok());
                if let (Some(h), Ok(b)) = (hash, std::fs::read(e.path())) {
                    if s3m_core::symmetric_suite::hash_sha256(&b) == h {
                        cache.put(&h, &b, Kind::Dir);
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&dirs);
        }
        let journal: Journal = match std::fs::read(workspace.join("journal.json")) {
            Ok(b) => serde_json::from_slice(&b).map_err(std::io::Error::other)?,
            Err(_) => Journal {
                fs_root_hash: hex::encode(NO_ROOT),
                encryption_salt: hex::encode([0u8; 16]),
                key_version: KEY_VERSION,
                ..Default::default()
            },
        };
        let root = Root {
            fs_root_hash: arr(&journal.fs_root_hash),
            encryption_salt: arr(&journal.encryption_salt),
            key_version: journal.key_version,
        };
        io.note_root(&root);
        Ok(Self {
            shared: None,
            io,
            keys: [(KEY_VERSION, master_key)].into(),
            root,
            journal,
            workspace,
            clock,
            nonce: Box::new(random::<12>),
            salt: Box::new(random::<16>),
            repairs: Vec::new(),
            damaged: BTreeMap::new(),
            unreadable: Vec::new(),
            conflict: None,
            retention_s: 0,
            version: KEY_VERSION,
            cache,
            chains: HashMap::new(),
            dirs: Default::default(),
            presealed: HashMap::new(),
            preseal_seen: HashMap::new(),
        })
    }

    /// Clés maîtresses connues (anciennes comprises) et version courante,
    /// après une rotation d'identité (`crypto.master-key-chain`).
    pub fn set_keys(&mut self, keys: HashMap<u16, [u8; 32]>, current: u16) {
        self.keys = keys;
        self.dirs = Default::default();
        self.version = current;
    }

    /// Clés maîtresses connues.
    pub fn keys(&self) -> HashMap<u16, [u8; 32]> {
        self.keys.clone()
    }

    /// Version de la clé maîtresse des nouvelles écritures.
    pub fn key_version(&self) -> u16 {
        self.version
    }

    /// `path` (dossier : lui ou son contenu) est-il encore chiffré avec une
    /// clé antérieure à la courante (rotation d'identité) ? Au plus
    /// `budget` éléments examinés.
    pub fn uses_old_key(&mut self, path: &str, budget: &mut usize) -> bool {
        if self.version <= KEY_VERSION || *budget == 0 {
            return false;
        }
        *budget -= 1;
        let p = norm(path);
        let own = match self.journal.changes.get(&p) {
            Some(Change::File { .. }) => return false,
            Some(Change::Sealed { entry, .. }) => return entry.key_version < self.version,
            Some(Change::Dir { .. }) => self.version,
            Some(Change::Moved(e)) => Entry::from(e).key_version,
            Some(Change::Deleted) => return false,
            None if p == "/" => self.root.key_version,
            None => match self.remote_entry(&p) {
                Ok(Some(e)) if e.mime_type != DIRECTORY_MIME => return e.key_version < self.version,
                Ok(Some(e)) => e.key_version,
                _ => return false,
            },
        };
        if own < self.version {
            return true;
        }
        let Ok(children) = self.list(&p) else {
            return false;
        };
        children.iter().any(|(n, _)| {
            let c = format!("{}/{n}", p.trim_end_matches('/'));
            c != SHARED_DIR && self.uses_old_key(&c, budget)
        })
    }

    /// Dossier vide encore à une clé antérieure : reconstruit sous la clé
    /// courante (les autres le sont avec leur contenu). Rend `true` si fait.
    pub fn rekey_empty_dir(&mut self, path: &str) -> Result<bool, DriveError> {
        let p = norm(path);
        if p == "/" || self.journal.changes.contains_key(&p) || !self.list(&p)?.is_empty() {
            return Ok(false);
        }
        let Some(e) = self.remote_entry(&p)?.filter(|e| e.mime_type == DIRECTORY_MIME && e.key_version < self.version) else {
            return Ok(false);
        };
        self.journal.changes.insert(p, Change::Dir { created_at: e.created_at });
        self.persist()?;
        Ok(true)
    }

    /// Éléments de la racine courante encore chiffrés avec une clé antérieure
    /// (dossiers compris, trousseau exclu). `None` : modifications en attente,
    /// partie illisible, ou plus de `max` éléments. `Some(0)` est vérifié en
    /// relisant chaque répertoire avec la seule clé courante : un dossier
    /// reconstruit après une rotation peut annoncer une version erronée.
    pub fn old_key_items(&mut self, max: usize) -> Option<usize> {
        if self.version <= KEY_VERSION || self.root.fs_root_hash == NO_ROOT {
            return Some(0);
        }
        if !self.journal.changes.is_empty() {
            return None;
        }
        let n = self.count_old(max)?;
        if n > 0 {
            return Some(n);
        }
        let current = *self.keys.get(&self.version)?;
        let all = std::mem::replace(&mut self.keys, [(self.version, current)].into());
        self.dirs = Default::default();
        let sure = self.count_old(max);
        self.keys = all;
        self.dirs = Default::default();
        sure
    }

    fn count_old(&mut self, max: usize) -> Option<usize> {
        let (root, version) = (self.root.clone(), self.version);
        let mut old = usize::from(root.key_version < version);
        let mut seen = 0;
        self.with_volume(root, |v| {
            let mut todo = vec!["/".to_string()];
            while let Some(d) = todo.pop() {
                for e in v.list(&d)? {
                    let p = format!("{}/{}", d.trim_end_matches('/'), e.name);
                    if crate::keychain::hidden(&p) {
                        continue;
                    }
                    seen += 1;
                    old += usize::from(e.key_version < version);
                    if seen > max {
                        return Ok(None);
                    }
                    if e.mime_type == DIRECTORY_MIME && e.first_block_hash != NO_ROOT {
                        todo.push(p);
                    }
                }
            }
            Ok(Some(old))
        })
        .ok()?
    }

    /// Conservation de l'historique, alignée sur celle du Nœud.
    pub fn set_retention(&mut self, s: u64) {
        self.retention_s = s;
    }

    /// Éléments existants modifiés ou supprimés par les modifications en
    /// attente (`protocols.historique-versions#seuil`) : le contenu d'un
    /// dossier supprimé compte, un élément déplacé ou renommé ne compte pas.
    pub fn touched_existing(&mut self) -> Vec<String> {
        let changes: Vec<(String, Change)> = self.journal.changes.iter().map(|(k, c)| (k.clone(), c.clone())).collect();
        let mut kept = Kept::default();
        for (_, c) in &changes {
            if let Change::Moved(e) = c {
                kept.add(arr(&e.first_block_hash));
            }
        }
        let mut budget = 20_000usize;
        let mut out = Vec::new();
        for (p, c) in changes {
            let Ok(Some(old)) = self.remote_entry(&p) else { continue };
            match c {
                Change::Moved(e) if arr(&e.first_block_hash) == old.first_block_hash => {}
                Change::Moved(_) | Change::Deleted => self.gone(&p, &old, &mut kept, &mut out, &mut budget),
                // Dossier recréé à la place de l'ancien : son contenu a disparu.
                Change::Dir { .. } if old.mime_type == DIRECTORY_MIME => {
                    self.gone_children(&p, &old, &mut kept, &mut out, &mut budget)
                }
                Change::Dir { .. } => self.gone(&p, &old, &mut kept, &mut out, &mut budget),
                Change::File { .. } | Change::Sealed { .. } if old.mime_type == DIRECTORY_MIME => {
                    self.gone(&p, &old, &mut kept, &mut out, &mut budget)
                }
                Change::File { .. } | Change::Sealed { .. } => out.push(p),
            }
        }
        out
    }

    /// Éléments de la version `old` modifiés ou supprimés dans `new`, comptés
    /// comme [`Drive::touched_existing`].
    pub fn touched_between(&mut self, old: &Root, new: &Root) -> Vec<String> {
        let mut budget = 20_000usize;
        let (mut gone, mut kept, mut out) = (Vec::new(), Kept::default(), Vec::new());
        self.split_diff(old, new, "/", &mut gone, &mut kept, &mut out, &mut budget);
        for (p, e) in gone {
            self.gone(&p, &e, &mut kept, &mut out, &mut budget);
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn split_diff(
        &mut self,
        old: &Root,
        new: &Root,
        p: &str,
        gone: &mut Vec<(String, Entry)>,
        kept: &mut Kept,
        out: &mut Vec<String>,
        budget: &mut usize,
    ) {
        if *budget == 0 {
            return;
        }
        *budget -= 1;
        let a: BTreeMap<String, Entry> = self.entries_at(old, p).into_iter().map(|e| (e.name.clone(), e)).collect();
        let b: BTreeMap<String, Entry> = self.entries_at(new, p).into_iter().map(|e| (e.name.clone(), e)).collect();
        for n in a.keys().chain(b.keys().filter(|n| !a.contains_key(*n))) {
            let child = format!("{}/{n}", p.trim_end_matches('/'));
            let dir = |e: &Entry| e.mime_type == DIRECTORY_MIME;
            match (a.get(n), b.get(n)) {
                (Some(x), Some(y)) if x.first_block_hash == y.first_block_hash => {}
                (Some(x), Some(y)) if dir(x) && dir(y) => self.split_diff(old, new, &child, gone, kept, out, budget),
                (Some(x), Some(y)) if !dir(x) && !dir(y) => out.push(child),
                (x, y) => {
                    if let Some(x) = x {
                        gone.push((child.clone(), x.clone()));
                    }
                    if let Some(y) = y {
                        self.keep_all(y, kept, budget);
                    }
                }
            }
        }
    }

    /// Éléments ajoutés dans la nouvelle version : peut-être déplacés.
    fn keep_all(&mut self, e: &Entry, kept: &mut Kept, budget: &mut usize) {
        kept.add(e.first_block_hash);
        for c in self.children_of(e, budget) {
            self.keep_all(&c, kept, budget);
        }
    }

    /// Compte `p` (et son contenu) comme supprimé, sauf s'il a été déplacé.
    fn gone(&mut self, p: &str, e: &Entry, kept: &mut Kept, out: &mut Vec<String>, budget: &mut usize) {
        if kept.take(&e.first_block_hash) {
            return;
        }
        out.push(p.to_string());
        self.gone_children(p, e, kept, out, budget);
    }

    fn gone_children(&mut self, p: &str, e: &Entry, kept: &mut Kept, out: &mut Vec<String>, budget: &mut usize) {
        for c in self.children_of(e, budget) {
            self.gone(&format!("{}/{}", p.trim_end_matches('/'), c.name), &c, kept, out, budget);
        }
    }

    /// Contenu d'un dossier synchronisé (vide pour un fichier).
    fn children_of(&mut self, e: &Entry, budget: &mut usize) -> Vec<Entry> {
        if e.mime_type != DIRECTORY_MIME || *budget == 0 {
            return Vec::new();
        }
        *budget -= 1;
        let root = Root {
            fs_root_hash: e.first_block_hash,
            encryption_salt: e.encryption_salt,
            key_version: e.key_version,
        };
        self.entries_at(&root, "/")
    }

    /// Blocs gardés pour l'historique.
    pub fn held_hashes(&self) -> Vec<BlockHash> {
        self.journal.held.iter().map(|(h, _)| arr(h)).collect()
    }

    /// Blocs gardés à libérer : remplacés depuis plus que la conservation,
    /// ou avant `before` (purge demandée) ; jamais ceux de `keep` (encore
    /// atteints par la racine courante ou une version gardée), qui sont
    /// simplement retirés de l'historique. Rend le nombre de blocs à libérer.
    pub fn mature_held(
        &mut self,
        now: u64,
        before: Option<u64>,
        keep: &std::collections::HashSet<BlockHash>,
    ) -> Result<usize, DriveError> {
        let r = self.retention_s;
        let due = |at: u64| at.saturating_add(r) <= now || before.is_some_and(|b| b == 0 || at < b);
        let mut out = Vec::new();
        self.journal.held.retain(|(h, at)| {
            let hash: BlockHash = arr(h);
            if keep.contains(&hash) {
                return false;
            }
            if due(*at) {
                out.push(h.clone());
                return false;
            }
            true
        });
        let n = out.len();
        if n > 0 {
            self.journal.to_release.extend(out);
            self.journal.to_release.sort();
            self.journal.to_release.dedup();
        }
        self.persist()?;
        Ok(n)
    }

    /// Liste `path` dans la version `root` (lecture seule).
    pub fn list_at(&mut self, root: &Root, path: &str) -> Result<Vec<(String, Meta)>, DriveError> {
        let p = norm(path);
        if root.fs_root_hash == NO_ROOT {
            return Ok(Vec::new());
        }
        let entries = self.with_volume(root.clone(), |v| v.list(&p))?;
        Ok(entries.iter().map(|e| (e.name.clone(), Meta::of(e))).collect())
    }

    /// Entrées de `path` dans la version `root`.
    fn entries_at(&mut self, root: &Root, path: &str) -> Vec<Entry> {
        if root.fs_root_hash == NO_ROOT {
            return Vec::new();
        }
        let p = norm(path);
        self.with_volume(root.clone(), |v| v.list(&p)).unwrap_or_default()
    }

    /// Éléments (fichiers et dossiers) ajoutés, supprimés et modifiés sous
    /// `path` de la version `old` à la version `new` ; les sous-arbres
    /// identiques ne sont pas parcourus. `None` : un dossier est illisible
    /// (hors ligne), le décompte serait faux.
    pub fn diff_at(&mut self, old: &Root, new: &Root, path: &str) -> Option<(u64, u64, u64)> {
        let mut budget = 20_000usize;
        let mut acc = (0, 0, 0);
        self.diff_dir(old, new, &norm(path), &mut acc, &mut budget)?;
        Some(acc)
    }

    /// Entrées de `path` dans la version `root` ; vide s'il n'y existe pas,
    /// `None` s'il est illisible.
    fn readable_entries_at(&mut self, root: &Root, path: &str) -> Option<Vec<Entry>> {
        if root.fs_root_hash == NO_ROOT {
            return Some(Vec::new());
        }
        match self.with_volume(root.clone(), |v| v.list(&norm(path))) {
            Ok(e) => Some(e),
            Err(DriveError::Access(AccessError::NotFound(_) | AccessError::NotADirectory(_))) => Some(Vec::new()),
            Err(_) => None,
        }
    }

    fn diff_dir(&mut self, old: &Root, new: &Root, p: &str, acc: &mut (u64, u64, u64), budget: &mut usize) -> Option<()> {
        if *budget == 0 {
            return Some(());
        }
        *budget -= 1;
        let a: BTreeMap<String, Entry> = self.readable_entries_at(old, p)?.into_iter().map(|e| (e.name.clone(), e)).collect();
        let b: BTreeMap<String, Entry> = self.readable_entries_at(new, p)?.into_iter().map(|e| (e.name.clone(), e)).collect();
        let names: std::collections::BTreeSet<&String> = a.keys().chain(b.keys()).collect();
        for n in names {
            let child = format!("{}/{n}", p.trim_end_matches('/'));
            match (a.get(n), b.get(n)) {
                (None, Some(e)) => acc.0 += self.count_at(new, &child, e, budget)?,
                (Some(e), None) => acc.1 += self.count_at(old, &child, e, budget)?,
                (Some(x), Some(y)) if x.first_block_hash == y.first_block_hash => {}
                (Some(x), Some(y)) if x.mime_type == DIRECTORY_MIME && y.mime_type == DIRECTORY_MIME => {
                    self.diff_dir(old, new, &child, acc, budget)?
                }
                _ => acc.2 += 1,
            }
        }
        Some(())
    }

    fn count_at(&mut self, root: &Root, p: &str, e: &Entry, budget: &mut usize) -> Option<u64> {
        if e.mime_type != DIRECTORY_MIME || *budget == 0 {
            return Some(1);
        }
        *budget -= 1;
        let children = self.readable_entries_at(root, p)?;
        let mut n = 1;
        for c in &children {
            n += self.count_at(root, &format!("{}/{}", p.trim_end_matches('/'), c.name), c, budget)?;
        }
        Some(n)
    }

    /// Attributs de `path` dans la version `root`.
    pub fn stat_at(&mut self, root: &Root, path: &str) -> Result<Option<Meta>, DriveError> {
        let p = norm(path);
        if p == "/" {
            return Ok(Some(Meta {
                is_dir: true,
                size: 0,
                created_at: 0,
                modified_at: 0,
            }));
        }
        Ok(self.lookup_in(root, &p)?.as_ref().map(Meta::of))
    }

    /// Lit `len` octets de `path` dans la version `root`.
    pub fn read_at(
        &mut self,
        root: &Root,
        path: &str,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>, DriveError> {
        let e = self
            .lookup_in(root, &norm(path))?
            .ok_or(DriveError::NotFound)?;
        if e.mime_type == DIRECTORY_MIME {
            return Err(DriveError::IsADirectory);
        }
        self.remote_range(&e, offset, len)
    }

    /// Racine courante (`fs_root_hash`).
    pub fn root_hash(&self) -> BlockHash {
        self.root.fs_root_hash
    }

    /// Version des partages reçus montés (0 sans partages).
    pub fn shared_version(&self) -> u64 {
        self.shared.as_ref().map_or(0, |t| t.version())
    }

    /// Racine courante complète (hash, sel, version).
    pub fn root(&self) -> Root {
        self.root.clone()
    }

    /// Inventaire de ce qui est entier sur cet appareil ; avec `dest`, les
    /// fichiers entiers y sont copiés avec leur index ([`SALVAGE_INDEX`]).
    /// Rien n'est demandé au Nœud ni à la parité. Les partages reçus et le
    /// trousseau de l'identité (`/.s3m`) ne sont pas repris.
    pub fn salvage(&mut self, dest: Option<&std::path::Path>) -> Result<Salvage, DriveError> {
        if let Some(d) = dest {
            let _ = std::fs::remove_dir_all(d);
            std::fs::create_dir_all(d)?;
        }
        let local: Arc<dyn BlockIo> = Arc::new(LocalOnly(self.io.clone()));
        let io = std::mem::replace(&mut self.io, local);
        // Seulement ce qui est sur le disque : répertoires en mémoire oubliés.
        self.dirs = Default::default();
        let r = self.salvage_walk(dest);
        self.dirs = Default::default();
        self.io = io;
        let s = r?;
        if let Some(d) = dest {
            std::fs::write(d.join(SALVAGE_INDEX), serde_json::to_vec(&s).map_err(std::io::Error::other)?)?;
        }
        Ok(s)
    }

    fn salvage_walk(&mut self, dest: Option<&std::path::Path>) -> Result<Salvage, DriveError> {
        let mut out = Salvage::default();
        let mut todo = vec!["/".to_string()];
        while let Some(d) = todo.pop() {
            let Ok(list) = self.list(&d) else {
                out.lost.push(format!("{}/", d.trim_end_matches('/')));
                continue;
            };
            for (n, m) in list {
                let full = format!("{}/{n}", d.trim_end_matches('/'));
                if full == SHARED_DIR || full == crate::keychain::TREE_DIR {
                    continue;
                }
                if m.is_dir {
                    out.dirs.push(full.clone());
                    todo.push(full);
                    continue;
                }
                let whole = self.is_local(&full) && self.salvage_copy(&full, m.size, dest, out.files.len()).is_ok();
                if whole {
                    out.files.push(full);
                } else {
                    out.lost.push(full);
                }
            }
        }
        out.dirs.sort();
        out.lost.sort();
        Ok(out)
    }

    /// Lit tout `path` (sur l'appareil seulement) ; avec `dest`, le copie
    /// sous le nom `{index:08}`.
    fn salvage_copy(&mut self, path: &str, size: u64, dest: Option<&std::path::Path>, index: usize) -> Result<(), DriveError> {
        let mut f = match dest {
            Some(d) => Some(std::fs::File::create(d.join(format!("{index:08}")))?),
            None => None,
        };
        let mut at = 0u64;
        while at < size {
            let b = self.read(path, at, SALVAGE_CHUNK)?;
            if b.is_empty() {
                return Err(DriveError::NotFound);
            }
            if let Some(f) = f.as_mut() {
                f.write_all(&b)?;
            }
            at += b.len() as u64;
        }
        Ok(())
    }

    /// Recrée dans l'espace (vide) les répertoires et fichiers d'une reprise
    /// ([`Drive::salvage`]), plus le répertoire du trousseau : la nouvelle
    /// racine n'est jamais vide, sa validation clôt la migration chez le
    /// nouveau Nœud. Rend le nombre de fichiers recréés.
    pub fn import_salvage(&mut self, dir: &std::path::Path) -> Result<usize, DriveError> {
        let s: Salvage = serde_json::from_slice(&std::fs::read(dir.join(SALVAGE_INDEX))?).map_err(std::io::Error::other)?;
        let mut dirs = s.dirs.clone();
        dirs.push(crate::keychain::TREE_DIR.to_string());
        for f in &s.files {
            let mut p = parent(f).to_string();
            while p != "/" {
                dirs.push(p.clone());
                p = parent(&p).to_string();
            }
        }
        dirs.sort_by_key(|d| d.matches('/').count());
        dirs.dedup();
        for d in &dirs {
            match self.create(d, true) {
                Ok(()) | Err(DriveError::Exists) => {}
                Err(e) => return Err(e),
            }
        }
        for (i, f) in s.files.iter().enumerate() {
            match self.create(f, false) {
                Ok(()) | Err(DriveError::Exists) => {}
                Err(e) => return Err(e),
            }
            let mut src = std::fs::File::open(dir.join(format!("{i:08}")))?;
            let mut at = 0u64;
            let mut buf = vec![0u8; SALVAGE_CHUNK];
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                self.write(f, at, &buf[..n])?;
                at += n as u64;
            }
            self.set_size(f, at)?;
        }
        Ok(s.files.len())
    }

    /// Nouvel appareil : adopte la racine relue dans l'entrée DHT User si le
    /// lecteur est vide et sans modification en attente.
    pub fn adopt_root(&mut self, root: Root) -> Result<bool, DriveError> {
        if self.root.fs_root_hash != NO_ROOT || self.pending() > 0 || root.fs_root_hash == NO_ROOT {
            return Ok(false);
        }
        self.io.note_root(&root);
        self.journal.fs_root_hash = hex::encode(root.fs_root_hash);
        self.journal.encryption_salt = hex::encode(root.encryption_salt);
        self.journal.key_version = root.key_version;
        self.root = root;
        self.persist()?;
        Ok(true)
    }

    /// Appareil sans modification en attente : adopte la racine `root`
    /// écrite par un autre appareil, si la racine locale est toujours `base`
    /// (`protocols.write-queue#appareil-au-repos`).
    pub fn follow_root(&mut self, base: BlockHash, root: Root) -> Result<bool, DriveError> {
        if self.pending() > 0
            || root.fs_root_hash == NO_ROOT
            || self.root.fs_root_hash != base
            || root.fs_root_hash == base
        {
            return Ok(false);
        }
        self.io.note_root(&root);
        self.journal.fs_root_hash = hex::encode(root.fs_root_hash);
        self.journal.encryption_salt = hex::encode(root.encryption_salt);
        self.journal.key_version = root.key_version;
        self.root = root;
        self.persist()?;
        Ok(true)
    }

    /// Élément de l'arborescence `root` (sans les modifications locales).
    fn lookup_in(&mut self, root: &Root, path: &str) -> Result<Option<Entry>, DriveError> {
        if root.fs_root_hash == NO_ROOT {
            return Ok(None);
        }
        match self.with_volume(root.clone(), |v| v.lookup(path)) {
            Err(DriveError::Access(AccessError::NotFound(_))) => Ok(None),
            Err(DriveError::Access(AccessError::NotADirectory(_))) => Ok(None),
            r => r,
        }
    }

    /// Résolution d'un conflit (`protocols.write-queue#resolution-de-conflit`) :
    /// la racine `root` écrite par un autre appareil devient la base, et les
    /// modifications locales sont rejouées par-dessus. Un élément modifié
    /// des deux côtés : le plus récent (`modified_at`) gagne, l'autre est
    /// gardé à côté (« nom (conflit …) »). Une suppression locale ne
    /// l'emporte que si l'élément n'a pas changé de l'autre côté. Rend les
    /// copies de conflit créées.
    pub fn rebase(&mut self, root: Root, now: u64) -> Result<Vec<String>, DriveError> {
        if root.fs_root_hash == NO_ROOT {
            return Err(DriveError::Conflict);
        }
        let old = self.root.clone();
        let changes = self.journal.changes.clone();
        let mut before = BTreeMap::new();
        for p in changes.keys() {
            before.insert(p.clone(), self.lookup_in(&old, p)?);
        }
        self.io.note_root(&root);
        self.root = root.clone();
        self.journal.fs_root_hash = hex::encode(root.fs_root_hash);
        self.journal.encryption_salt = hex::encode(root.encryption_salt);
        self.journal.key_version = root.key_version;
        let mut copies = Vec::new();
        for (p, ch) in changes {
            let now_remote = self.lookup_in(&root, &p)?;
            let was = before.remove(&p).flatten();
            // Inchangé de l'autre côté : la modification locale s'applique.
            let untouched = match (&was, &now_remote) {
                (None, None) => true,
                (Some(a), Some(b)) => a.first_block_hash == b.first_block_hash,
                _ => false,
            };
            if untouched {
                continue;
            }
            match (ch, now_remote) {
                (Change::Deleted, Some(_)) => {
                    // Modifié ailleurs entre-temps : gardé.
                    self.journal.changes.remove(&p);
                }
                (Change::Dir { .. }, Some(r)) if r.mime_type == DIRECTORY_MIME => {
                    // Dossier créé des deux côtés : celui du Nœud, avec son
                    // contenu (les ajouts locaux dedans restent).
                    self.journal.changes.remove(&p);
                }
                // Droits ou date changés sur place, contenu changé de l'autre
                // côté : le contenu du Nœud, avec le droit d'exécution
                // choisi ici.
                (Change::Moved(e), r)
                    if was.as_ref().is_some_and(|w| arr::<32>(&e.first_block_hash) == w.first_block_hash) =>
                {
                    self.journal.changes.remove(&p);
                    if let Some(mut r) = r.filter(|r| r.mime_type != DIRECTORY_MIME) {
                        if (r.permissions ^ e.permissions) & EXEC_BIT != 0 {
                            r.permissions = file_mode(e.permissions & EXEC_BIT != 0);
                            self.journal.changes.insert(p.clone(), Change::Moved(SavedEntry::from(&r)));
                        }
                    }
                }
                (ch @ (Change::File { .. } | Change::Sealed { .. }), Some(r)) => {
                    let local = match &ch {
                        Change::File { modified_at, .. } => *modified_at,
                        Change::Sealed { entry, .. } => entry.modified_at,
                        _ => 0,
                    };
                    let name = conflict_name(&p, now, &copies);
                    if r.mime_type != DIRECTORY_MIME && r.modified_at <= local {
                        // Local plus récent : la version du Nœud est gardée à côté.
                        self.journal
                            .changes
                            .insert(name.clone(), Change::Moved(SavedEntry::from(&r)));
                    } else {
                        // Version du Nœud plus récente (ou dossier) : la locale
                        // est gardée à côté.
                        self.journal.changes.remove(&p);
                        self.journal.changes.insert(name.clone(), ch);
                    }
                    copies.push(name);
                }
                _ => {}
            }
        }
        self.conflict = None;
        self.journal.revision += 1;
        self.persist()?;
        Ok(copies)
    }

    /// Annule les modifications en attente des éléments déjà envoyés
    /// (`protocols.historique-versions#decision`) : modifiés, supprimés,
    /// renommés ou déplacés, ils reviennent à leur dernière version chez le
    /// Nœud. Les éléments nouveaux restent, à envoyer : rien d'autre ne les
    /// garde. Rend le nombre d'éléments rétablis.
    pub fn revert_existing(&mut self) -> Result<usize, DriveError> {
        let root = self.root.clone();
        let mut back = Vec::new();
        let mut restored = HashSet::new();
        for p in self.journal.changes.keys().cloned().collect::<Vec<_>>() {
            if let Some(e) = self.lookup_in(&root, &p)? {
                restored.insert(hex::encode(e.first_block_hash));
                back.push(p);
            }
        }
        let n = back.len();
        // Nouvel emplacement d'un élément qui revient à l'ancien.
        back.extend(self.journal.changes.iter().filter_map(|(p, c)| match c {
            Change::Moved(e) if restored.contains(&e.first_block_hash) => Some(p.clone()),
            _ => None,
        }));
        for p in &back {
            self.drop_change(p);
        }
        // Nouveaux fichiers rangés dans un dossier qui n'existe plus.
        let now = (self.clock)();
        for p in self.journal.changes.keys().cloned().collect::<Vec<_>>() {
            let mut up = parent(&p).to_string();
            while up != "/" && !self.journal.changes.contains_key(&up) && self.lookup_in(&root, &up)?.is_none() {
                self.journal.changes.insert(up.clone(), Change::Dir { created_at: now });
                up = parent(&up).to_string();
            }
        }
        self.conflict = None;
        self.journal.revision += 1;
        self.persist()?;
        Ok(n)
    }

    /// Change à chaque modification enregistrée, envoyée ou non.
    pub fn revision(&self) -> u64 {
        self.journal.revision
    }

    /// Nombre de modifications en attente.
    pub fn pending(&self) -> usize {
        self.journal.changes.len()
    }

    /// Octets des contenus en attente d'envoi (copies locales).
    pub fn pending_bytes(&self) -> u64 {
        self.journal
            .changes
            .values()
            .filter_map(|c| match c {
                Change::File { cache, .. } => {
                    std::fs::metadata(self.workspace.join("files").join(cache)).ok().map(|m| m.len())
                }
                Change::Sealed { entry, .. } => Some(entry.size_bytes),
                _ => None,
            })
            .sum()
    }

    /// Fichiers en attente d'envoi dont le contenu est lisible sur
    /// l'appareil (pas seulement en blocs chiffrés).
    pub fn pending_readable(&self) -> usize {
        self.journal.changes.values().filter(|c| matches!(c, Change::File { .. })).count()
    }

    /// Modification locale : nouvelle révision, puis écriture du journal.
    fn changed(&mut self) -> Result<(), DriveError> {
        self.journal.revision += 1;
        self.persist()
    }

    fn persist(&self) -> Result<(), DriveError> {
        let tmp = self.workspace.join("journal.json.tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec(&self.journal).expect("sérialisable"),
        )?;
        std::fs::rename(tmp, self.workspace.join("journal.json"))?;
        Ok(())
    }

    fn with_volume<T>(
        &mut self,
        root: Root,
        f: impl FnOnce(&Volume<'_>) -> Result<T, AccessError>,
    ) -> Result<T, DriveError> {
        let io = self.io.clone();
        let cache = self.cache.clone();
        self.with_source(Source(io.as_ref(), Some((&cache, Kind::Dir))), root, f)
    }

    fn with_source<T>(
        &mut self,
        src: Source<'_>,
        root: Root,
        f: impl FnOnce(&Volume<'_>) -> Result<T, AccessError>,
    ) -> Result<T, DriveError> {
        let v = Volume::new(&src, &self.keys, root).with_dirs(&self.dirs);
        let r = f(&v);
        let log = v.integrity.into_inner();
        for r in log.pending_repairs {
            if self.repairs.len() < REPAIRS_MAX && !self.repairs.contains(&r) {
                self.repairs.push(r);
            }
        }
        self.unreadable.extend(log.corrupted);
        Ok(r?)
    }

    /// Entrée distante de `path` en tenant compte des déplacements et
    /// suppressions d'ancêtres (`path` lui-même hors journal).
    fn remote_entry(&mut self, path: &str) -> Result<Option<Entry>, DriveError> {
        let ancestor = self
            .journal
            .changes
            .iter()
            .filter(|(k, _)| is_under(path, k))
            .max_by_key(|(k, _)| k.len())
            .map(|(k, c)| (k.clone(), c.clone()));
        let (root, rel) = match ancestor {
            None => {
                if self.root.fs_root_hash == NO_ROOT {
                    return Ok(None);
                }
                (self.root.clone(), path.to_string())
            }
            Some((k, Change::Moved(e))) if e.mime_type == DIRECTORY_MIME => {
                let e = Entry::from(&e);
                (
                    Root {
                        fs_root_hash: e.first_block_hash,
                        encryption_salt: e.encryption_salt,
                        key_version: e.key_version,
                    },
                    path[k.len()..].to_string(),
                )
            }
            Some(_) => return Ok(None),
        };
        match self.with_volume(root, |v| v.lookup(&rel)) {
            Err(DriveError::Access(AccessError::NotFound(_))) => Ok(None),
            Err(DriveError::Access(AccessError::NotADirectory(_))) => Ok(None),
            r => r,
        }
    }

    /// Élément synchronisé de `path` et sa clé d'élément, à confier par un
    /// partage (`protocols.partage`) ; `/` : la racine.
    pub fn shared_element(&mut self, path: &str) -> Result<Option<SharedElement>, DriveError> {
        let p = norm(path);
        if p == "/" {
            let key = *self
                .keys
                .get(&self.root.key_version)
                .ok_or(DriveError::NotFound)?;
            if self.root.fs_root_hash == NO_ROOT {
                return Ok(None);
            }
            return Ok(Some(SharedElement {
                is_dir: true,
                name: "Mes fichiers".into(),
                size_bytes: 0,
                modified_at: 0,
                first_block_hash: self.root.fs_root_hash,
                element_key: s3m_core::k_block::derive_k_elem(&key, &self.root.encryption_salt)
                    .map_err(crate::fs::FsError::from)?,
            }));
        }
        let Some(e) = self.remote_entry(&p)? else {
            return Ok(None);
        };
        let key = *self.keys.get(&e.key_version).ok_or(DriveError::NotFound)?;
        Ok(Some(SharedElement {
            is_dir: e.mime_type == DIRECTORY_MIME,
            name: e.name.clone(),
            size_bytes: e.size_bytes,
            modified_at: e.modified_at,
            first_block_hash: e.first_block_hash,
            element_key: s3m_core::k_block::derive_k_elem(&key, &e.encryption_salt)
                .map_err(crate::fs::FsError::from)?,
        }))
    }

    /// Attributs de `path` (`None` : absent).
    pub fn stat(&mut self, path: &str) -> Result<Option<Meta>, DriveError> {
        let p = norm(path);
        if let (Some(rel), Some(t)) = (shared_rel(&p), self.shared.clone()) {
            return t.stat(&rel);
        }
        if p == "/" {
            return Ok(Some(Meta {
                is_dir: true,
                size: 0,
                created_at: 0,
                modified_at: 0,
            }));
        }
        match self.journal.changes.get(&p).cloned() {
            Some(Change::File {
                cache,
                created_at,
                modified_at,
                ..
            }) => Ok(Some(Meta {
                is_dir: false,
                size: std::fs::metadata(self.workspace.join("files").join(cache))?.len(),
                created_at,
                modified_at,
            })),
            Some(Change::Dir { created_at }) => Ok(Some(Meta {
                is_dir: true,
                size: 0,
                created_at,
                modified_at: created_at,
            })),
            Some(Change::Moved(e) | Change::Sealed { entry: e, .. }) => Ok(Some(Meta::of(&Entry::from(&e)))),
            Some(Change::Deleted) => Ok(None),
            None => Ok(self.remote_entry(&p)?.map(|e| Meta::of(&e))),
        }
    }

    /// Entrées distantes du répertoire `path` (avant modifications locales).
    fn base_entries(&mut self, path: &str) -> Result<Vec<Entry>, DriveError> {
        let dir = match self.journal.changes.get(path).cloned() {
            Some(Change::Dir { .. }) => return Ok(Vec::new()),
            Some(Change::Moved(e)) => Some(Entry::from(&e)),
            Some(_) => return Err(DriveError::NotADirectory),
            None if path == "/" => {
                if self.root.fs_root_hash == NO_ROOT {
                    return Ok(Vec::new());
                }
                let root = self.root.clone();
                return self.with_volume(root, |v| v.list("/"));
            }
            None => self.remote_entry(path)?,
        };
        match dir {
            None => Ok(Vec::new()),
            Some(e) if e.mime_type == DIRECTORY_MIME => {
                let root = Root {
                    fs_root_hash: e.first_block_hash,
                    encryption_salt: e.encryption_salt,
                    key_version: e.key_version,
                };
                self.with_volume(root, |v| v.list("/"))
            }
            Some(_) => Err(DriveError::NotADirectory),
        }
    }

    /// Liste le répertoire `path` : `(nom, attributs)`.
    pub fn list(&mut self, path: &str) -> Result<Vec<(String, Meta)>, DriveError> {
        self.unreadable.clear();
        let r = self.list_any(path);
        self.note_damage(path, r.is_err());
        r
    }

    /// Élément dont la lecture vient d'échouer sur un bloc irrécupérable.
    fn note_damage(&mut self, path: &str, failed: bool) {
        let Some(block) = self.unreadable.pop().filter(|_| failed) else { return };
        let p = norm(path);
        let first = self.first_block(&p).ok().flatten();
        if self.damaged.len() < REPAIRS_MAX || self.damaged.contains_key(&p) {
            self.damaged.insert(p, Damaged { block, first });
        }
    }

    /// Premier bloc distant de `p` ; `None` : modifié ici ou supprimé.
    fn first_block(&mut self, p: &str) -> Result<Option<BlockHash>, DriveError> {
        if self.journal.changes.contains_key(p) {
            return Ok(None);
        }
        if p == "/" {
            return Ok(Some(self.root.fs_root_hash));
        }
        Ok(self.remote_entry(p)?.map(|e| e.first_block_hash))
    }

    /// Oublie les éléments illisibles supprimés ou remplacés depuis ; rend les
    /// autres.
    pub fn still_damaged(&mut self) -> Vec<(String, BlockHash)> {
        for (p, d) in self.damaged.clone() {
            // Dossier parent illisible : on ne sait pas, gardé.
            if self.first_block(&p).is_ok_and(|now| now.is_none() || d.first.is_some() && now != d.first) {
                self.damaged.remove(&p);
            }
        }
        self.damaged.iter().map(|(p, d)| (p.clone(), d.block)).collect()
    }

    fn list_any(&mut self, path: &str) -> Result<Vec<(String, Meta)>, DriveError> {
        let p = norm(path);
        if let (Some(rel), Some(t)) = (shared_rel(&p), self.shared.clone()) {
            return t.list(&rel);
        }
        match self.stat(&p)? {
            None => return Err(DriveError::NotFound),
            Some(m) if !m.is_dir => return Err(DriveError::NotADirectory),
            _ => {}
        }
        let mut out: BTreeMap<String, Meta> = self
            .base_entries(&p)?
            .iter()
            .map(|e| (e.name.clone(), Meta::of(e)))
            .collect();
        let children: Vec<String> = self
            .journal
            .changes
            .keys()
            .filter(|k| parent(k) == p && *k != "/")
            .cloned()
            .collect();
        for k in children {
            let name = base_name(&k).to_string();
            match self.stat(&k)? {
                Some(m) => out.insert(name, m),
                None => out.remove(&name),
            };
        }
        if p == "/" && self.shared.is_some() {
            out.entry(base_name(SHARED_DIR).to_string())
                .or_insert(Meta {
                    is_dir: true,
                    size: 0,
                    created_at: 0,
                    modified_at: 0,
                });
        }
        Ok(out.into_iter().collect())
    }

    /// Racine d'accès à un fichier isolé.
    fn file_root(e: &Entry) -> Root {
        Root {
            fs_root_hash: NO_ROOT,
            encryption_salt: e.encryption_salt,
            key_version: e.key_version,
        }
    }

    /// Chaîne d'un fichier distant (blocs reçus gardés dans le cache).
    fn remote_chain(&mut self, e: &Entry) -> Result<FileChain, DriveError> {
        if let Some(c) = self.chains.get(&e.first_block_hash) {
            return Ok(c.clone());
        }
        let entry = e.clone();
        let io = self.io.clone();
        let cache = self.cache.clone();
        let c = self.with_source(Source(io.as_ref(), Some((&cache, Kind::Content))), Self::file_root(e), move |v| {
            v.file_chain(&entry)
        })?;
        self.remember_chain(e.first_block_hash, c.clone());
        Ok(c)
    }

    fn remember_chain(&mut self, first: BlockHash, c: FileChain) {
        if self.chains.len() >= CHAINS_MAX {
            self.chains.clear();
        }
        self.chains.insert(first, c);
    }

    /// Plage d'un fichier distant : seuls les blocs couverts sont lus (cache,
    /// sinon Nœud) et déchiffrés.
    fn remote_range(&mut self, e: &Entry, offset: u64, len: usize) -> Result<Vec<u8>, DriveError> {
        if e.size_bytes == 0 || len == 0 || offset >= e.size_bytes {
            return Ok(Vec::new());
        }
        let chain = self.remote_chain(e)?;
        let size = e.size_bytes;
        let io = self.io.clone();
        let cache = self.cache.clone();
        self.with_source(Source(io.as_ref(), Some((&cache, Kind::Content))), Self::file_root(e), move |v| {
            v.read_range(&chain, size, offset, len)
        })
    }

    /// Blocs d'un fichier présents dans le cache, et si toute la chaîne y est.
    fn local_blocks(&mut self, e: &Entry) -> (Vec<BlockHash>, bool) {
        if let Some(c) = self.chains.get(&e.first_block_hash) {
            let io = self.io.clone();
            let present: Vec<BlockHash> =
                c.blocks.iter().filter(|h| self.cache.contains(h) || io.holds(h)).copied().collect();
            let complete = present.len() == c.blocks.len();
            return (present, complete);
        }
        let mut versions = vec![e.key_version];
        versions.extend(self.keys.keys().copied().filter(|v| *v != e.key_version));
        let cache = self.cache.clone();
        let io = self.io.clone();
        let local = |h: &BlockHash| cache.peek(h).or_else(|| if io.holds(h) { io.get(h) } else { None });
        for v in versions {
            let Some(k) = self.keys.get(&v).and_then(|m| s3m_core::k_block::derive_k_elem(m, &e.encryption_salt).ok()) else {
                continue;
            };
            let (blocks, complete) = crate::fs::file_chain_prefix(&e.first_block_hash, &k, &local);
            if complete {
                self.remember_chain(e.first_block_hash, FileChain { k_elem: k, blocks: blocks.clone() });
            }
            if !blocks.is_empty() {
                return (blocks, complete);
            }
        }
        (Vec::new(), false)
    }

    /// Contenu complet d'un fichier distant (blocs gardés dans le cache).
    fn remote_content(&mut self, e: &Entry) -> Result<Vec<u8>, DriveError> {
        if e.size_bytes == 0 {
            return Ok(Vec::new());
        }
        let entry = e.clone();
        let io = self.io.clone();
        let cache = self.cache.clone();
        let data = self.with_source(Source(io.as_ref(), Some((&cache, Kind::Content))), Self::file_root(e), move |v| {
            v.read_entry(&entry)
        })?;
        Ok(data)
    }

    fn file_entry(&mut self, p: &str) -> Result<Entry, DriveError> {
        let e = match self.journal.changes.get(p).cloned() {
            Some(Change::Moved(e) | Change::Sealed { entry: e, .. }) => Some(Entry::from(&e)),
            Some(_) => None,
            None => self.remote_entry(p)?,
        };
        match e {
            None => Err(DriveError::NotFound),
            Some(e) if e.mime_type == DIRECTORY_MIME => Err(DriveError::IsADirectory),
            Some(e) => Ok(e),
        }
    }

    /// Fichiers sous `path` (lui-même s'il est un fichier).
    pub fn files_under(&mut self, path: &str) -> Vec<String> {
        let p = norm(path);
        match self.stat(&p) {
            Ok(Some(m)) if !m.is_dir => return vec![p],
            Ok(Some(_)) => {}
            _ => return Vec::new(),
        }
        let mut out = Vec::new();
        let mut todo = vec![p];
        while let Some(d) = todo.pop() {
            for (n, m) in self.list(&d).unwrap_or_default() {
                let full = format!("{}/{n}", d.trim_end_matches('/'));
                if full.starts_with(SHARED_DIR) {
                    continue;
                }
                if m.is_dir {
                    todo.push(full);
                } else {
                    out.push(full);
                }
            }
        }
        out
    }

    /// Blocs de la chaîne d'un fichier déjà envoyé ; `None` : introuvable,
    /// modifié localement ou illisible.
    pub fn file_blocks(&mut self, path: &str) -> Option<Vec<BlockHash>> {
        let e = self.file_entry(&norm(path)).ok()?;
        if e.first_block_hash == NO_ROOT {
            return Some(Vec::new());
        }
        if let Some(c) = self.chains.get(&e.first_block_hash) {
            return Some(c.blocks.clone());
        }
        self.strict_subtree(&e)
    }

    /// Copie locale d'un fichier distant (sans effet s'il y est déjà).
    pub fn fetch_local(&mut self, path: &str) -> Result<(), DriveError> {
        if self.is_local(path) {
            return Ok(());
        }
        let e = self.file_entry(&norm(path))?;
        self.remote_chain(&e).map(|_| ())
    }

    /// Retire la copie locale d'un fichier déjà envoyé (il reste visible et
    /// revient à l'ouverture) ; rend les octets libérés.
    pub fn free_local(&mut self, path: &str) -> u64 {
        let p = norm(path);
        if let Some(Change::Sealed { blocks, .. }) = self.journal.changes.get(&p) {
            // Relu depuis la zone d'urgence : copies du cache inutiles.
            let blocks: Vec<BlockHash> = blocks.iter().map(|h| arr(h)).collect();
            return self.cache.remove(&blocks);
        }
        if self.journal.changes.contains_key(&p) {
            return 0;
        }
        let Ok(e) = self.file_entry(&p) else { return 0 };
        let (blocks, _) = self.local_blocks(&e);
        self.cache.remove(&blocks)
    }

    /// Fichier en attente d'envoi, dont tout le contenu est déposé chez les
    /// Nœuds de secours et gardé chiffré dans la zone d'urgence
    /// (`protocols.espace-secours#liberation`) : sa copie de travail, en
    /// clair, est retirée. Le contenu est d'abord relu en entier dans la
    /// zone d'urgence et comparé. Rend les octets libérés (0 : déjà fait),
    /// `None` si le fichier n'est pas en attente ou pas couvert par le
    /// dernier dépôt.
    pub fn seal_deposited(&mut self, path: &str) -> Option<u64> {
        let p = norm(path);
        let cache = match self.journal.changes.get(&p)? {
            Change::Sealed { .. } => return Some(0),
            Change::File { cache, .. } => cache.clone(),
            _ => return None,
        };
        let saved = self.current_emergency()?;
        let root = Root {
            fs_root_hash: arr(&saved.first),
            encryption_salt: arr(&saved.salt),
            key_version: saved.key_version,
        };
        let e = self.with_vault(|d| d.lookup_in(&root, &p)).ok().flatten()?;
        let dir = self.workspace.join("emergency");
        let get = |h: &BlockHash| vault_block(&dir, h);
        let k = self.k_elem_of(&e)?;
        let (blocks, complete) = crate::fs::file_chain_prefix(&e.first_block_hash, &k, &get);
        if !complete {
            return None;
        }
        // Comparaison bloc à bloc avec la copie de travail.
        let local = self.workspace.join("files").join(&cache);
        let mut f = std::io::BufReader::new(std::fs::File::open(&local).ok()?);
        let mut total = 0u64;
        for (i, h) in blocks.iter().enumerate() {
            let data = crate::fs::read_file_block(h, i as u32, &k, &get).ok()?;
            let mut mine = vec![0u8; data.len()];
            f.read_exact(&mut mine).ok()?;
            if mine != data {
                return None;
            }
            total += data.len() as u64;
        }
        if total != e.size_bytes || f.read(&mut [0u8; 1]).ok()? != 0 {
            return None;
        }
        let previous = self.journal.changes.insert(
            p.clone(),
            Change::Sealed { entry: SavedEntry::from(&e), blocks: blocks.iter().map(hex::encode).collect() },
        );
        // Journal d'abord : la copie de travail n'est retirée qu'une fois
        // sa remplaçante enregistrée.
        if self.persist().is_err() {
            self.journal.changes.insert(p, previous?);
            return None;
        }
        drop(f);
        let _ = std::fs::remove_file(local);
        Some(total)
    }

    /// Exécute `f` en lisant d'abord les blocs de la zone d'urgence.
    fn with_vault<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let vault = Arc::new(Vault { dir: self.workspace.join("emergency"), inner: self.io.clone() });
        let orig = std::mem::replace(&mut self.io, vault);
        let r = f(self);
        self.io = orig;
        r
    }

    /// Épingle les blocs des éléments gardés hors connexion (jamais retirés
    /// par l'éviction du cache).
    pub fn pin_offline(&mut self, keep: &[String]) {
        let mut set = HashSet::new();
        for k in keep {
            for f in self.files_under(k) {
                if let Ok(e) = self.file_entry(&f) {
                    set.extend(self.local_blocks(&e).0);
                }
            }
        }
        self.cache.set_pinned(set);
    }

    /// Cache des blocs de ce lecteur.
    pub fn block_cache(&self) -> Arc<BlockCache> {
        self.cache.clone()
    }

    /// « Vider le cache » : blocs de contenu retirés (épinglés exceptés),
    /// blocs de répertoire hors de l'arborescence courante élagués. Rend
    /// les octets libérés.
    pub fn clear_cache(&mut self) -> u64 {
        let freed = self.cache.clear();
        self.chains.clear();
        self.dirs = Default::default();
        freed + self.prune_dir_blocks()
    }

    /// Blocs de répertoire hors de l'arborescence courante retirés du cache
    /// (rien si une partie de l'arborescence est illisible).
    pub fn prune_dir_blocks(&mut self) -> u64 {
        if self.root.fs_root_hash == NO_ROOT {
            return 0;
        }
        let e = Entry {
            first_block_hash: self.root.fs_root_hash,
            encryption_salt: self.root.encryption_salt,
            key_version: self.root.key_version,
            mime_type: DIRECTORY_MIME.into(),
            ..Default::default()
        };
        let mut keep = HashSet::new();
        if self.dir_blocks(&e, &mut keep).is_none() {
            return 0;
        }
        self.cache.prune_dirs(&keep)
    }

    /// Blocs des répertoires sous `e` (lus dans le cache, sinon au Nœud).
    fn dir_blocks(&mut self, e: &Entry, out: &mut HashSet<BlockHash>) -> Option<()> {
        let io = self.io.clone();
        let cache = self.cache.clone();
        let get = |h: &BlockHash| {
            cache.peek(h).or_else(|| {
                let b = io.get(h)?;
                (s3m_core::symmetric_suite::hash_sha256(&b) == *h).then(|| cache.put(h, &b, Kind::Dir));
                Some(b)
            })
        };
        let mut versions = vec![e.key_version];
        versions.extend(self.keys.keys().copied().filter(|v| *v != e.key_version));
        let (k, chain) = versions.iter().find_map(|v| {
            let mut x = e.clone();
            x.key_version = *v;
            let k = self.k_elem_of(&x)?;
            let c = crate::fs::chain_hashes(&e.first_block_hash, &k, true, &get).ok()?;
            Some((k, c))
        })?;
        out.extend(chain);
        let children = crate::fs::read_directory_elem(&e.first_block_hash, &k, &get).ok()?;
        for c in children {
            if c.mime_type == DIRECTORY_MIME && c.first_block_hash != NO_ROOT {
                self.dir_blocks(&c, out)?;
            }
        }
        Some(())
    }

    /// Le contenu de `path` est-il sur cet appareil (lisible sans le Nœud) ?
    pub fn is_local(&mut self, path: &str) -> bool {
        let p = norm(path);
        match self.journal.changes.get(&p) {
            Some(Change::File { .. } | Change::Dir { .. } | Change::Sealed { .. }) => return true,
            Some(Change::Deleted) => return false,
            _ => {}
        }
        match self.file_entry(&p) {
            Ok(e) => e.size_bytes == 0 || self.local_blocks(&e).1,
            Err(DriveError::IsADirectory) => true,
            Err(_) => false,
        }
    }

    /// Lit `len` octets à partir de `offset`.
    pub fn read(&mut self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, DriveError> {
        self.unreadable.clear();
        let r = self.read_any(path, offset, len);
        self.note_damage(path, r.is_err());
        r
    }

    fn read_any(&mut self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, DriveError> {
        let p = norm(path);
        if let (Some(rel), Some(t)) = (shared_rel(&p), self.shared.clone()) {
            return t.read(&rel, offset, len);
        }
        if let Some(Change::File { cache, .. }) = self.journal.changes.get(&p) {
            let mut f = std::fs::File::open(self.workspace.join("files").join(cache))?;
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = Vec::with_capacity(len);
            f.take(len as u64).read_to_end(&mut buf)?;
            return Ok(buf);
        }
        let e = self.file_entry(&p)?;
        if matches!(self.journal.changes.get(&p), Some(Change::Sealed { .. })) {
            return self.with_vault(|d| d.remote_range(&e, offset, len));
        }
        self.remote_range(&e, offset, len)
    }

    /// Copie locale modifiable de `path` (reconstituée si distante).
    fn ensure_local(&mut self, p: &str) -> Result<PathBuf, DriveError> {
        if let Some(Change::File { cache, .. }) = self.journal.changes.get(p) {
            return Ok(self.workspace.join("files").join(cache));
        }
        let e = self.file_entry(p)?;
        let data = match self.journal.changes.get(p) {
            Some(Change::Sealed { .. }) => self.with_vault(|d| d.remote_content(&e))?,
            _ => self.remote_content(&e)?,
        };
        let name = self.new_file_name();
        let path = self.workspace.join("files").join(&name);
        std::fs::write(&path, data)?;
        self.journal.changes.insert(
            p.to_string(),
            Change::File {
                cache: name,
                created_at: e.created_at,
                modified_at: (self.clock)(),
                exec: e.permissions & EXEC_BIT != 0,
            },
        );
        self.persist()?;
        Ok(path)
    }

    fn new_file_name(&mut self) -> String {
        self.journal.next_file += 1;
        format!("{:016x}", self.journal.next_file)
    }

    fn touch(&mut self, p: &str) {
        let now = (self.clock)();
        if let Some(Change::File { modified_at, .. }) = self.journal.changes.get_mut(p) {
            *modified_at = now;
        }
    }

    /// Écrit `data` à `offset` (plage d'octets) ; rend la nouvelle taille.
    pub fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<u64, DriveError> {
        let p = norm(path);
        reserved(&p)?;
        let local = self.ensure_local(&p)?;
        let mut f = OpenOptions::new().write(true).open(local)?;
        f.seek(SeekFrom::Start(offset))?;
        f.write_all(data)?;
        let size = f.metadata()?.len();
        self.touch(&p);
        self.changed()?;
        Ok(size)
    }

    /// Fixe la taille du fichier.
    pub fn set_size(&mut self, path: &str, size: u64) -> Result<(), DriveError> {
        let p = norm(path);
        reserved(&p)?;
        let local = self.ensure_local(&p)?;
        OpenOptions::new().write(true).open(local)?.set_len(size)?;
        self.touch(&p);
        self.changed()
    }

    /// Crée un fichier vide ou un répertoire.
    pub fn create(&mut self, path: &str, is_dir: bool) -> Result<(), DriveError> {
        let p = norm(path);
        reserved(&p)?;
        if p == "/" || self.stat(&p)?.is_some() {
            return Err(DriveError::Exists);
        }
        match self.stat(parent(&p))? {
            Some(m) if m.is_dir => {}
            Some(_) => return Err(DriveError::NotADirectory),
            None => return Err(DriveError::NotFound),
        }
        let now = (self.clock)();
        let change = if is_dir {
            Change::Dir { created_at: now }
        } else {
            let name = self.new_file_name();
            std::fs::write(self.workspace.join("files").join(&name), [])?;
            Change::File {
                cache: name,
                created_at: now,
                modified_at: now,
                exec: false,
            }
        };
        self.journal.changes.insert(p, change);
        self.changed()
    }

    /// Un fichier peut-il prendre la place de `path` ? Rend celui qu'il
    /// remplacerait.
    pub fn can_place(&mut self, path: &str) -> Result<Option<Meta>, DriveError> {
        let p = norm(path);
        reserved(&p)?;
        match self.stat(parent(&p))? {
            Some(m) if m.is_dir => {}
            Some(_) => return Err(DriveError::NotADirectory),
            None => return Err(DriveError::NotFound),
        }
        match self.stat(&p)? {
            Some(m) if m.is_dir => Err(DriveError::IsADirectory),
            old => Ok(old),
        }
    }

    /// Donne au fichier `src` de l'appareil la place de `path`, d'un coup :
    /// création ou remplacement, sans état intermédiaire visible. `src` est
    /// déplacé. Le droit d'exécution et la date de création d'un fichier
    /// remplacé sont gardés.
    pub fn place_file(&mut self, path: &str, src: &Path, modified: Option<u64>) -> Result<(), DriveError> {
        let p = norm(path);
        let old = self.can_place(&p)?;
        let now = (self.clock)();
        let (created_at, exec) = match old {
            Some(m) => (m.created_at, self.executable(&p)?),
            None => (now, false),
        };
        let cache = self.new_file_name();
        let to = self.workspace.join("files").join(&cache);
        // Autre volume : copie, puis suppression de l'original.
        if std::fs::rename(src, &to).is_err() {
            std::fs::copy(src, &to)?;
            let _ = std::fs::remove_file(src);
        }
        self.drop_change(&p);
        self.journal.changes.insert(p, Change::File { cache, created_at, modified_at: modified.unwrap_or(now), exec });
        self.changed()
    }

    fn drop_change(&mut self, k: &str) {
        if let Some(Change::File { cache, .. }) = self.journal.changes.remove(k) {
            let _ = std::fs::remove_file(self.workspace.join("files").join(cache));
        }
    }

    /// Supprime un fichier ou un répertoire vide.
    pub fn remove(&mut self, path: &str) -> Result<(), DriveError> {
        let p = norm(path);
        if !self.read_only(&p) && self.stat(&p)?.is_some_and(|m| m.is_dir) && !self.list(&p)?.is_empty() {
            return Err(DriveError::NotEmpty);
        }
        self.remove_tree(&p)
    }

    /// Partage reçu : ni modifiable ni supprimable.
    pub fn read_only(&self, path: &str) -> bool {
        self.shared.is_some() && shared_rel(&norm(path)).is_some()
    }

    /// Supprime un fichier, ou un répertoire avec tout son contenu.
    pub fn remove_tree(&mut self, path: &str) -> Result<(), DriveError> {
        let p = norm(path);
        if self.read_only(&p) {
            return Err(DriveError::ReadOnly);
        }
        self.stat(&p)?.ok_or(DriveError::NotFound)?;
        let below: Vec<String> = self
            .journal
            .changes
            .keys()
            .filter(|k| is_under(k, &p))
            .cloned()
            .collect();
        for k in below {
            self.drop_change(&k);
        }
        self.drop_change(&p);
        if self.remote_entry(&p)?.is_some() {
            self.journal.changes.insert(p, Change::Deleted);
        }
        self.changed()
    }

    /// Déplace / renomme `from` vers `to` (`replace` : écrase la cible).
    pub fn rename(&mut self, from: &str, to: &str, replace: bool) -> Result<(), DriveError> {
        reserved(&norm(to))?;
        if self.shared.is_some() && shared_rel(&norm(from)).is_some() {
            return Err(DriveError::ReadOnly);
        }
        let (f, t) = (norm(from), norm(to));
        if f == t {
            return Ok(());
        }
        self.stat(&f)?.ok_or(DriveError::NotFound)?;
        // Dossier de destination inexistant : refus (sinon l'élément serait
        // rangé sous un chemin qu'aucun listage ne montre).
        match self.stat(parent(&t))? {
            None => return Err(DriveError::NotFound),
            Some(m) if !m.is_dir => return Err(DriveError::NotADirectory),
            Some(_) => {}
        }
        if self.stat(&t)?.is_some() {
            if !replace {
                return Err(DriveError::Exists);
            }
            self.remove(&t)?;
        }
        // Élément déplacé : changement local tel quel, ou entrée distante.
        let moved = match self.journal.changes.remove(&f) {
            Some(Change::Moved(mut e)) => {
                e.name = base_name(&t).to_string();
                Change::Moved(e)
            }
            Some(c) => c,
            None => {
                let mut e = self.remote_entry(&f)?.ok_or(DriveError::NotFound)?;
                e.name = base_name(&t).to_string();
                Change::Moved(SavedEntry::from(&e))
            }
        };
        let below: Vec<(String, Change)> = self
            .journal
            .changes
            .iter()
            .filter(|(k, _)| is_under(k, &f))
            .map(|(k, c)| (k.clone(), c.clone()))
            .collect();
        for (k, c) in below {
            self.journal.changes.remove(&k);
            self.journal
                .changes
                .insert(format!("{t}{}", &k[f.len()..]), c);
        }
        self.journal.changes.insert(t, moved);
        if self.remote_entry(&f)?.is_some() {
            self.journal.changes.insert(f, Change::Deleted);
        }
        self.changed()
    }

    /// Comme [`Drive::rename`], en gardant le droit d'exécution du fichier
    /// remplacé : sous Windows, un éditeur enregistre souvent par
    /// remplacement et ne connaît pas ce droit.
    pub fn rename_keeping(&mut self, from: &str, to: &str, replace: bool) -> Result<(), DriveError> {
        let keep = replace && norm(from) != norm(to) && self.executable(to)?;
        self.rename(from, to, replace)?;
        if keep {
            self.set_attributes(to, Some(true), None)?;
        }
        Ok(())
    }

    /// Le fichier `path` est-il exécutable ? (répertoire, partage reçu ou
    /// élément absent : non)
    pub fn executable(&mut self, path: &str) -> Result<bool, DriveError> {
        let p = norm(path);
        if p == "/" || shared_rel(&p).is_some() {
            return Ok(false);
        }
        let of = |e: &Entry| e.mime_type != DIRECTORY_MIME && e.permissions & EXEC_BIT != 0;
        Ok(match self.journal.changes.get(&p).cloned() {
            Some(Change::File { exec, .. }) => exec,
            Some(Change::Moved(e) | Change::Sealed { entry: e, .. }) => of(&Entry::from(&e)),
            Some(Change::Dir { .. } | Change::Deleted) => false,
            None => self.remote_entry(&p)?.is_some_and(|e| of(&e)),
        })
    }

    /// Change le droit d'exécution ou la date de modification (s) d'un
    /// fichier, sans toucher à son contenu ni le récupérer. Sans effet sur
    /// un répertoire. Rend `false` si rien ne change.
    pub fn set_attributes(
        &mut self,
        path: &str,
        exec: Option<bool>,
        modified: Option<u64>,
    ) -> Result<bool, DriveError> {
        let p = norm(path);
        reserved(&p)?;
        if p == "/" {
            return Ok(false);
        }
        let apply = |e: &mut SavedEntry| {
            let before = e.clone();
            if let Some(x) = exec.filter(|x| *x != (e.permissions & EXEC_BIT != 0)) {
                e.permissions = file_mode(x);
            }
            e.modified_at = modified.unwrap_or(e.modified_at);
            *e != before
        };
        let changed = match self.journal.changes.get_mut(&p) {
            Some(Change::Dir { .. }) => false,
            Some(Change::Deleted) => return Err(DriveError::NotFound),
            Some(Change::Moved(e)) if e.mime_type == DIRECTORY_MIME => false,
            Some(Change::Moved(e) | Change::Sealed { entry: e, .. }) => apply(e),
            Some(Change::File { modified_at, exec: x, .. }) => {
                let before = (*modified_at, *x);
                *modified_at = modified.unwrap_or(*modified_at);
                *x = exec.unwrap_or(*x);
                before != (*modified_at, *x)
            }
            None => {
                let e = self.remote_entry(&p)?.ok_or(DriveError::NotFound)?;
                let mut s = SavedEntry::from(&e);
                let changed = e.mime_type != DIRECTORY_MIME && apply(&mut s);
                if changed {
                    self.journal.changes.insert(p, Change::Moved(s));
                }
                changed
            }
        };
        if changed {
            self.changed()?;
        }
        Ok(changed)
    }

    /// Contenu de `path` détaché de l'arborescence : reste lisible et
    /// modifiable par les programmes qui l'ont ouvert, une fois le fichier
    /// supprimé ou remplacé. À appeler avant.
    pub fn detach(&mut self, path: &str) -> Result<Detached, DriveError> {
        let p = norm(path);
        if let Some(Change::File { cache, .. }) = self.journal.changes.get(&p) {
            return Ok(Detached::Local(Self::open_copy(&self.workspace.join("files").join(cache))?));
        }
        let e = self.file_entry(&p)?;
        // Blocs effacés avec le fichier (zone d'urgence) ou libérés aussitôt
        // chez le Nœud (sans historique) : contenu repris maintenant.
        let sealed = matches!(self.journal.changes.get(&p), Some(Change::Sealed { .. }));
        if sealed || self.retention_s == 0 {
            let data = if sealed {
                self.with_vault(|d| d.remote_content(&e))
            } else {
                self.remote_content(&e)
            };
            if let Ok(data) = data {
                return Ok(Detached::Local(self.loose_copy(&data)?));
            }
        }
        Ok(Detached::Remote(Box::new(e)))
    }

    fn open_copy(path: &std::path::Path) -> Result<std::fs::File, DriveError> {
        Ok(OpenOptions::new().read(true).write(true).open(path)?)
    }

    /// Copie locale sans nom : effacée par le système à sa fermeture.
    fn loose_copy(&mut self, data: &[u8]) -> Result<std::fs::File, DriveError> {
        let path = self.workspace.join("files").join(self.new_file_name());
        std::fs::write(&path, data)?;
        let f = Self::open_copy(&path);
        std::fs::remove_file(&path)?;
        f
    }

    /// Rend durable la copie locale de `path` (`fsync`) : contenu et
    /// journal écrits sur le disque ; rien n'est synchronisé.
    pub fn flush_local(&self, path: &str) -> Result<(), DriveError> {
        if let Some(Change::File { cache, .. }) = self.journal.changes.get(&norm(path)) {
            OpenOptions::new().write(true).open(self.workspace.join("files").join(cache))?.sync_all()?;
            OpenOptions::new().write(true).open(self.workspace.join("journal.json"))?.sync_all()?;
        }
        Ok(())
    }

    /// Taille d'un contenu détaché.
    pub fn detached_size(&self, d: &Detached) -> Result<u64, DriveError> {
        Ok(match d {
            Detached::Local(f) => f.metadata()?.len(),
            Detached::Remote(e) => e.size_bytes,
        })
    }

    /// Lit un contenu détaché.
    pub fn detached_read(&mut self, d: &Detached, offset: u64, len: usize) -> Result<Vec<u8>, DriveError> {
        match d {
            Detached::Local(f) => {
                let mut f = f;
                f.seek(SeekFrom::Start(offset))?;
                let mut buf = Vec::with_capacity(len);
                f.take(len as u64).read_to_end(&mut buf)?;
                Ok(buf)
            }
            Detached::Remote(e) => self.remote_range(e, offset, len),
        }
    }

    fn detached_file<'a>(&mut self, d: &'a mut Detached) -> Result<&'a mut std::fs::File, DriveError> {
        if let Detached::Remote(e) = d {
            let data = self.remote_content(e)?;
            *d = Detached::Local(self.loose_copy(&data)?);
        }
        match d {
            Detached::Local(f) => Ok(f),
            Detached::Remote(_) => Err(DriveError::NotFound),
        }
    }

    /// Écrit dans un contenu détaché (jamais synchronisé).
    pub fn detached_write(&mut self, d: &mut Detached, offset: u64, data: &[u8]) -> Result<(), DriveError> {
        let f = self.detached_file(d)?;
        f.seek(SeekFrom::Start(offset))?;
        Ok(f.write_all(data)?)
    }

    /// Fixe la taille d'un contenu détaché.
    pub fn detached_set_size(&mut self, d: &mut Detached, size: u64) -> Result<(), DriveError> {
        Ok(self.detached_file(d)?.set_len(size)?)
    }

    /// Accès aux blocs du Nœud (envoi d'avance hors du verrou).
    pub fn io(&self) -> Arc<dyn BlockIo> {
        self.io.clone()
    }

    /// Prochain fichier modifié à envoyer d'avance : chiffré ici, envoyé
    /// hors du verrou de l'espace ([`PresealJob::upload`]), repris par
    /// [`Drive::sync`] si son contenu n'a pas changé d'ici là. `None` :
    /// plus rien à préparer (ou dépôt d'urgence à valider tel quel).
    pub fn preseal_next(&mut self) -> Result<Option<PresealJob>, DriveError> {
        if self.current_emergency().is_some() {
            return Ok(None);
        }
        let todo: Vec<(String, (String, u64))> = self
            .journal
            .changes
            .iter()
            .filter_map(|(p, c)| match c {
                Change::File { cache, modified_at, .. } => Some((p.clone(), (cache.clone(), *modified_at))),
                _ => None,
            })
            .filter(|(p, mark)| self.preseal_seen.get(p) != Some(mark))
            .collect();
        for (path, mark) in todo {
            let data = match std::fs::read(self.workspace.join("files").join(&mark.0)) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let digest = s3m_core::symmetric_suite::hash_sha256(&data);
            if self.presealed.get(&digest).is_some_and(|x| x.version == self.version) {
                self.preseal_seen.insert(path, mark);
                continue;
            }
            let salt = (self.salt)();
            let master = self.keys[&self.version];
            let chain = {
                let mut sealing = Sealing {
                    master_key: &master,
                    encryption_salt: &salt,
                    nonce: &mut *self.nonce,
                };
                write_file(&data, &mut sealing)?
            };
            return Ok(Some(PresealJob { path, mark, digest, salt, version: self.version, chain }));
        }
        Ok(None)
    }

    /// Fichier envoyé d'avance : repris par la prochaine synchronisation.
    pub fn preseal_done(&mut self, job: PresealJob) {
        if job.version != self.version {
            return;
        }
        self.preseal_seen.insert(job.path, job.mark);
        self.presealed.insert(
            job.digest,
            Presealed {
                first: job.chain.first,
                salt: job.salt,
                version: job.version,
                blocks: job.chain.blocks.iter().map(|(h, _)| *h).collect(),
                used: false,
            },
        );
    }

    fn upload(&self, chain: &crate::fs::Chain) -> Result<(), DriveError> {
        for (h, frame) in &chain.blocks {
            self.io.put(h, frame.clone()).map_err(DriveError::Node)?;
        }
        Ok(())
    }

    /// Réémet le répertoire `path` et ses descendants modifiés ; rend
    /// `(premier bloc, sel)` du nouveau répertoire.
    fn build_dir(&mut self, path: &str) -> Result<(BlockHash, [u8; 16]), DriveError> {
        let mut entries: BTreeMap<String, Entry> = self
            .base_entries(path)?
            .into_iter()
            .map(|e| (e.name.clone(), e))
            .collect();
        let touched: Vec<String> = {
            let mut v: Vec<String> = self
                .journal
                .changes
                .keys()
                .filter(|k| is_under(k, path))
                .map(|k| {
                    let rest = &k[if path == "/" { 1 } else { path.len() + 1 }..];
                    join(path, rest.split('/').next().unwrap_or(rest))
                })
                .collect();
            v.sort();
            v.dedup();
            v
        };
        let now = (self.clock)();
        for child in touched {
            let name = base_name(&child).to_string();
            match self.journal.changes.get(&child).cloned() {
                Some(Change::Deleted) => {
                    entries.remove(&name);
                }
                Some(Change::File {
                    cache,
                    created_at,
                    modified_at,
                    exec,
                }) => {
                    let data = std::fs::read(self.workspace.join("files").join(cache))?;
                    let digest = s3m_core::symmetric_suite::hash_sha256(&data);
                    let version = self.version;
                    let ready = self
                        .presealed
                        .get_mut(&digest)
                        .filter(|x| x.version == version && !x.used);
                    let (first, salt) = match ready {
                        // Déjà chiffré et envoyé hors du verrou.
                        Some(x) => {
                            x.used = true;
                            (x.first, x.salt)
                        }
                        None => {
                            let salt = (self.salt)();
                            let master = self.keys[&self.version];
                            let chain = {
                                let mut sealing = Sealing {
                                    master_key: &master,
                                    encryption_salt: &salt,
                                    nonce: &mut *self.nonce,
                                };
                                write_file(&data, &mut sealing)?
                            };
                            self.upload(&chain)?;
                            (chain.first, salt)
                        }
                    };
                    entries.insert(
                        name.clone(),
                        Entry {
                            name: name.clone(),
                            size_bytes: data.len() as u64,
                            mime_type: FILE_MIME.into(),
                            first_block_hash: first,
                            encryption_salt: salt,
                            key_version: self.version,
                            permissions: file_mode(exec),
                            created_at,
                            modified_at,
                            wrapped_key: Vec::new(),
                        },
                    );
                }
                Some(Change::Sealed { entry, blocks }) => {
                    // Déjà chiffré : mêmes blocs, jamais une entrée dont un
                    // bloc manquerait.
                    let dir = self.workspace.join("emergency");
                    for h in &blocks {
                        let hash: BlockHash = arr(h);
                        let frame = vault_block(&dir, &hash)
                            .ok_or_else(|| DriveError::Node(format!("zone d'urgence : bloc {h} illisible")))?;
                        self.io.put(&hash, frame).map_err(DriveError::Node)?;
                    }
                    let mut en = Entry::from(&entry);
                    en.name = name.clone();
                    entries.insert(name.clone(), en);
                }
                Some(Change::Moved(e)) => {
                    // Le nom est celui de l'emplacement (copie de conflit).
                    let mut en = Entry::from(&e);
                    en.name = name.clone();
                    entries.insert(name.clone(), en);
                }
                Some(Change::Dir { created_at }) => {
                    entries.insert(
                        name.clone(),
                        Entry {
                            name: name.clone(),
                            size_bytes: 0,
                            mime_type: DIRECTORY_MIME.into(),
                            first_block_hash: NO_ROOT,
                            encryption_salt: [0; 16],
                            key_version: self.version,
                            permissions: 0o755,
                            created_at,
                            modified_at: created_at,
                            wrapped_key: Vec::new(),
                        },
                    );
                }
                None => {}
            }
            let is_dir = entries
                .get(&name)
                .is_some_and(|e| e.mime_type == DIRECTORY_MIME);
            let new_dir = matches!(self.journal.changes.get(&child), Some(Change::Dir { .. }));
            let deeper = self.journal.changes.keys().any(|k| is_under(k, &child));
            if is_dir && (deeper || new_dir) {
                let (first, salt) = self.build_dir(&child)?;
                if let Some(e) = entries.get_mut(&name) {
                    e.first_block_hash = first;
                    e.encryption_salt = salt;
                    // Reconstruit sous la clé courante : sa version aussi.
                    e.key_version = self.version;
                    e.modified_at = now;
                }
            }
        }
        let list: Vec<Entry> = entries.into_values().collect();
        let salt = (self.salt)();
        let master = self.keys[&self.version];
        let chain = {
            let mut sealing = Sealing {
                master_key: &master,
                encryption_salt: &salt,
                nonce: &mut *self.nonce,
            };
            write_directory(&list, &mut sealing)?
        };
        self.upload(&chain)?;
        // Répertoires relisibles sans le Nœud : sinon, rien ne s'ouvre ni ne
        // se supprime s'il s'arrête juste après une synchronisation.
        for (h, frame) in &chain.blocks {
            self.cache.put(h, frame, Kind::Dir);
        }
        Ok((chain.first, salt))
    }

    /// Synchronise les modifications : nouveaux blocs puis nouvelle racine.
    /// Si l'arborescence déposée en urgence est toujours à jour, c'est elle
    /// qui est validée (mêmes blocs). Rend le nombre de modifications
    /// appliquées.
    pub fn sync(&mut self) -> Result<usize, DriveError> {
        let n = self.journal.changes.len();
        if n == 0 {
            return Ok(0);
        }
        // Blocs que la nouvelle racine remplacera, libérés après validation.
        let release = self.release_set();
        let r = self.sync_inner(n);
        if r.is_ok() {
            // Contenus envoyés d'avance puis remplacés ou supprimés avant
            // la synchronisation : jamais référencés, libérés aussitôt.
            let unused: Vec<BlockHash> = self
                .presealed
                .drain()
                .filter(|(_, x)| !x.used)
                .flat_map(|(_, x)| x.blocks)
                .collect();
            self.preseal_seen.clear();
            if !unused.is_empty() {
                self.journal.to_release.extend(unused.iter().map(hex::encode));
                self.journal.to_release.sort();
                self.journal.to_release.dedup();
                if release.is_empty() {
                    self.persist()?;
                }
            }
        } else {
            for x in self.presealed.values_mut() {
                x.used = false;
            }
        }
        if r.is_ok() && !release.is_empty() {
            if self.retention_s > 0 {
                // Gardés pour l'historique (`protocols.historique-versions`).
                let now = (self.clock)();
                self.journal
                    .held
                    .extend(release.iter().map(|h| (hex::encode(h), now)));
            } else {
                self.journal
                    .to_release
                    .extend(release.iter().map(hex::encode));
                self.journal.to_release.sort();
                self.journal.to_release.dedup();
            }
            self.persist()?;
        }
        r
    }

    /// Blocs à libérer chez le Nœud (au plus `max`).
    pub fn pending_release(&self, max: usize) -> Vec<BlockHash> {
        self.journal
            .to_release
            .iter()
            .take(max)
            .map(|h| arr(h))
            .collect()
    }

    /// Blocs atteints par la racine courante (rattrapage des anciennes
    /// versions) ; `None` si une partie en est illisible (rien n'est alors
    /// libéré).
    pub fn reachable(&mut self) -> Option<std::collections::HashSet<BlockHash>> {
        let root = self.root.clone();
        self.reachable_of(&root)
    }

    /// Blocs atteints par la version `root` ; `None` si une partie en est
    /// illisible.
    pub fn reachable_of(&mut self, root: &Root) -> Option<std::collections::HashSet<BlockHash>> {
        let root = root.clone();
        if root.fs_root_hash == NO_ROOT {
            return Some(Default::default());
        }
        let e = Entry {
            first_block_hash: root.fs_root_hash,
            encryption_salt: root.encryption_salt,
            key_version: root.key_version,
            mime_type: DIRECTORY_MIME.into(),
            ..Default::default()
        };
        self.strict_subtree(&e).map(|v| v.into_iter().collect())
    }

    fn strict_subtree(&mut self, e: &Entry) -> Option<Vec<BlockHash>> {
        let io = self.io.clone();
        let is_dir = e.mime_type == DIRECTORY_MIME;
        // Clé de sa version d'abord, puis les autres (version d'entrée
        // erronée d'un dossier reconstruit après une rotation).
        let mut versions = vec![e.key_version];
        versions.extend(self.keys.keys().copied().filter(|v| *v != e.key_version));
        let (k, mut out) = versions.iter().find_map(|v| {
            let mut x = e.clone();
            x.key_version = *v;
            let k = self.k_elem_of(&x)?;
            let out = crate::fs::chain_hashes(&e.first_block_hash, &k, is_dir, &|h| io.get(h)).ok()?;
            Some((k, out))
        })?;
        if is_dir {
            let children =
                crate::fs::read_directory_elem(&e.first_block_hash, &k, &|h| io.get(h)).ok()?;
            for c in children {
                if c.first_block_hash == NO_ROOT {
                    continue;
                }
                out.extend(self.strict_subtree(&c)?);
            }
        }
        Some(out)
    }

    /// Ajoute des blocs à libérer (rattrapage).
    pub fn queue_release(&mut self, hashes: &[BlockHash]) -> Result<(), DriveError> {
        self.journal
            .to_release
            .extend(hashes.iter().map(hex::encode));
        self.journal.to_release.sort();
        self.journal.to_release.dedup();
        self.persist()
    }

    /// Libération accusée par le Nœud.
    pub fn confirm_release(&mut self, done: &[BlockHash]) -> Result<(), DriveError> {
        let done: std::collections::HashSet<String> = done.iter().map(hex::encode).collect();
        self.journal.to_release.retain(|h| !done.contains(h));
        self.persist()
    }

    /// Clé d'élément d'une entrée.
    fn k_elem_of(&self, e: &Entry) -> Option<[u8; 32]> {
        let master = self.keys.get(&e.key_version)?;
        s3m_core::k_block::derive_k_elem(master, &e.encryption_salt).ok()
    }

    /// Blocs de la chaîne d'une entrée (vide si illisible : jamais libéré).
    fn chain_of(&mut self, e: &Entry) -> Vec<BlockHash> {
        if e.first_block_hash == NO_ROOT {
            return Vec::new();
        }
        let Some(k) = self.k_elem_of(e) else {
            return Vec::new();
        };
        let io = self.io.clone();
        crate::fs::chain_hashes(
            &e.first_block_hash,
            &k,
            e.mime_type == DIRECTORY_MIME,
            &|h| io.get(h),
        )
        .unwrap_or_default()
    }

    /// Blocs d'une entrée et, pour un répertoire, de tout son contenu.
    fn subtree_of(&mut self, e: &Entry) -> Vec<BlockHash> {
        let mut out = self.chain_of(e);
        if e.mime_type == DIRECTORY_MIME && e.first_block_hash != NO_ROOT {
            let Some(k) = self.k_elem_of(e) else {
                return out;
            };
            let io = self.io.clone();
            let children = crate::fs::read_directory_elem(&e.first_block_hash, &k, &|h| io.get(h))
                .unwrap_or_default();
            for c in children {
                out.extend(self.subtree_of(&c));
            }
        }
        out
    }

    /// Blocs de l'ancienne racine que la nouvelle ne référencera plus :
    /// anciens répertoires réécrits, et tout ce qui se trouvait à un chemin
    /// modifié, supprimé ou déplacé — sauf ce qu'emporte un élément déplacé.
    fn release_set(&mut self) -> Vec<BlockHash> {
        let old = self.root.clone();
        if old.fs_root_hash == NO_ROOT {
            return Vec::new();
        }
        let changes = self.journal.changes.clone();
        let mut cand: std::collections::HashSet<BlockHash> = std::collections::HashSet::new();
        // Répertoires réécrits : la racine et les ancêtres des modifications.
        let mut dirs: std::collections::BTreeSet<String> = ["/".to_string()].into();
        for p in changes.keys() {
            let mut a = p.as_str();
            while let Some((up, _)) = a.rsplit_once('/') {
                if up.is_empty() {
                    break;
                }
                dirs.insert(up.to_string());
                a = up;
            }
        }
        for d in &dirs {
            let e = if d == "/" {
                Some(Entry {
                    first_block_hash: old.fs_root_hash,
                    encryption_salt: old.encryption_salt,
                    key_version: old.key_version,
                    mime_type: DIRECTORY_MIME.into(),
                    ..Default::default()
                })
            } else {
                self.lookup_in(&old, d).ok().flatten()
            };
            if let Some(e) = e.filter(|e| e.mime_type == DIRECTORY_MIME) {
                cand.extend(self.chain_of(&e));
            }
        }
        for p in changes.keys() {
            if let Some(e) = self.lookup_in(&old, p).ok().flatten() {
                cand.extend(self.subtree_of(&e));
            }
        }
        for c in changes.values() {
            if let Change::Moved(se) = c {
                for h in self.subtree_of(&Entry::from(se)) {
                    cand.remove(&h);
                }
            }
        }
        let mut v: Vec<BlockHash> = cand.into_iter().collect();
        v.sort();
        v
    }

    fn sync_inner(&mut self, n: usize) -> Result<usize, DriveError> {
        if let Some(e) = self.current_emergency() {
            let dir = self.workspace.join("emergency");
            for f in std::fs::read_dir(&dir)?.flatten() {
                let hash: BlockHash = arr(&f.file_name().to_string_lossy());
                let frame = std::fs::read(f.path())?;
                self.io.put(&hash, frame).map_err(DriveError::Node)?;
            }
            let (first, salt) = (arr(&e.first), arr(&e.salt));
            return self.commit_new_root(first, salt).map(|_| n);
        }
        let (first, salt) = self.build_dir("/")?;
        self.commit_new_root(first, salt).map(|_| n)
    }

    fn commit_new_root(&mut self, first: BlockHash, salt: [u8; 16]) -> Result<(), DriveError> {
        self.io.note_root(&Root {
            fs_root_hash: first,
            encryption_salt: salt,
            key_version: self.version,
        });
        match self
            .io
            .commit(&self.root.fs_root_hash, &first)
            .map_err(DriveError::Node)?
        {
            // Déjà validée par un autre Connecteur (réconciliation d'un
            // dépôt d'urgence) : même résultat.
            Some(current) if current != first => {
                self.conflict = Some(current);
                Err(DriveError::Conflict)
            }
            _ => {
                let keys: Vec<String> = self.journal.changes.keys().cloned().collect();
                for k in keys {
                    self.drop_change(&k);
                }
                self.root = Root {
                    fs_root_hash: first,
                    encryption_salt: salt,
                    key_version: self.version,
                };
                self.journal.fs_root_hash = hex::encode(first);
                self.journal.encryption_salt = hex::encode(salt);
                self.journal.key_version = self.version;
                self.conflict = None;
                self.clear_emergency();
                self.persist()
            }
        }
    }

    /// Dépôt d'urgence encore à jour : rien de modifié depuis, même base.
    fn current_emergency(&self) -> Option<SavedEmergency> {
        self.journal
            .emergency
            .clone()
            .filter(|e| e.revision == self.journal.revision)
            .filter(|e| arr::<32>(&e.base) == self.root.fs_root_hash)
    }

    fn clear_emergency(&mut self) {
        self.journal.emergency = None;
        self.prune_vault(&HashSet::new());
    }

    /// Retire de la zone d'urgence les blocs hors de `keep` que plus aucun
    /// fichier en attente n'attend.
    fn prune_vault(&self, keep: &HashSet<String>) {
        let dir = self.workspace.join("emergency");
        let sealed: HashSet<&String> = self
            .journal
            .changes
            .values()
            .filter_map(|c| match c {
                Change::Sealed { blocks, .. } => Some(blocks),
                _ => None,
            })
            .flatten()
            .collect();
        if keep.is_empty() && sealed.is_empty() {
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        for f in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = f.file_name().to_string_lossy().into_owned();
            if !keep.contains(&name) && !sealed.contains(&name) {
                let _ = std::fs::remove_file(f.path());
            }
        }
    }

    /// Un dépôt d'urgence couvre-t-il les modifications en attente ?
    pub fn emergency_current(&self) -> bool {
        self.current_emergency().is_some()
    }

    /// Construit l'arborescence à déposer en urgence (Nœud injoignable),
    /// sans rien envoyer : `None` s'il n'y a rien en attente ou si le
    /// dernier dépôt couvre déjà les modifications. Les répertoires
    /// inchangés sont relus dans le cache local.
    pub fn emergency_build(&mut self) -> Result<Option<EmergencyBuild>, DriveError> {
        if self.pending() == 0 || self.current_emergency().is_some() {
            return Ok(None);
        }
        let collector = Arc::new(Collector {
            inner: self.io.clone(),
            blocks: Default::default(),
        });
        let orig = std::mem::replace(&mut self.io, collector.clone());
        // Tous les blocs vont dans le dépôt : rien de repris d'avance.
        let pre = std::mem::take(&mut self.presealed);
        let built = self.build_dir("/");
        self.presealed = pre;
        self.io = orig;
        let (first, salt) = built?;
        let blocks = std::mem::take(&mut *collector.blocks.lock().unwrap());
        Ok(Some(EmergencyBuild {
            revision: self.journal.revision,
            base: self.root.fs_root_hash,
            root: Root {
                fs_root_hash: first,
                encryption_salt: salt,
                key_version: self.version,
            },
            blocks,
        }))
    }

    /// Dépôt réussi : l'arborescence déposée sera validée telle quelle au
    /// retour du Nœud si rien ne change d'ici là. Modifiée pendant le dépôt :
    /// il ne la couvre plus, le suivant la reprendra.
    pub fn emergency_confirm(&mut self, b: &EmergencyBuild) -> Result<(), DriveError> {
        // Nouveaux blocs d'abord, anciens retirés une fois le journal écrit :
        // ceux des fichiers libérés n'ont pas d'autre copie ici.
        let dir = self.workspace.join("emergency");
        std::fs::create_dir_all(&dir)?;
        let mut keep = HashSet::new();
        for (h, frame) in &b.blocks {
            let name = hex::encode(h);
            if vault_block(&dir, h).is_none() {
                std::fs::write(dir.join(&name), frame)?;
            }
            keep.insert(name);
        }
        self.journal.emergency = Some(SavedEmergency {
            revision: b.revision,
            base: hex::encode(b.base),
            first: hex::encode(b.root.fs_root_hash),
            salt: hex::encode(b.root.encryption_salt),
            key_version: b.root.key_version,
        });
        self.persist()?;
        self.prune_vault(&keep);
        Ok(())
    }

    /// Racine validée par un autre Connecteur (réconciliation d'un dépôt
    /// d'urgence) : adoptée si elle part de la racine courante et
    /// qu'aucune modification locale n'est en attente.
    /// Rétablit tout l'espace dans la version `root` (retour arrière choisi
    /// par l'Utilisateur, `protocols.historique-versions#retour-arriere`) :
    /// validée chez le Nœud comme une nouvelle racine ; la version courante
    /// entre dans l'historique.
    pub fn restore_root(&mut self, root: Root) -> Result<(), DriveError> {
        if self.pending() > 0 {
            return Err(DriveError::Node(
                "modifications en attente : synchronisez d'abord".into(),
            ));
        }
        self.io.note_root(&root);
        match self
            .io
            .commit(&self.root.fs_root_hash, &root.fs_root_hash)
            .map_err(DriveError::Node)?
        {
            Some(current) if current != root.fs_root_hash => {
                self.conflict = Some(current);
                Err(DriveError::Conflict)
            }
            _ => {
                self.journal.fs_root_hash = hex::encode(root.fs_root_hash);
                self.journal.encryption_salt = hex::encode(root.encryption_salt);
                self.journal.key_version = root.key_version;
                self.root = root;
                self.journal.revision += 1;
                self.persist()
            }
        }
    }

    pub fn advance_root(&mut self, base: &BlockHash, root: Root) -> Result<bool, DriveError> {
        if self.pending() > 0 || self.root.fs_root_hash != *base {
            return Ok(false);
        }
        self.journal.fs_root_hash = hex::encode(root.fs_root_hash);
        self.journal.encryption_salt = hex::encode(root.encryption_salt);
        self.journal.key_version = root.key_version;
        self.root = root;
        self.persist()?;
        Ok(true)
    }
}
