//! Accès applicatif — id `protocols.acces-applicatif`, component `connector`
//! (Phase 4). Réf. spec : docs/04-protocols/acces-applicatif.md.
//!
//! Moteur commun des backends de lecteur monté (WinFsp, FUSE) :
//! - résolution d'un chemin depuis `fs_root_hash`, répertoire par
//!   répertoire, en ne lisant **que** les blocs nécessaires (récupération
//!   paresseuse) ;
//! - chaque bloc passe par la vérification d'intégrité
//!   (`protocols.integrite-lecture`) : chemin normal au Nœud, chemin de
//!   secours par reconstruction (lecture seule) ;
//! - sous-répertoire : `mime_type = "inode/directory"` (le schéma
//!   `fs.DirectoryEntry` n'a pas de champ de type — convention retenue le
//!   2026-11-19).
//!
//! Backends : moteur d'écriture `drive`, WinFsp `winfsp_backend` ;
//! transport : `exchange` (`protocols.echange-blocs`).

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use crate::fs::{read_directory, read_file, BlockHash, Entry, FsError};
use crate::integrity::{BlockSource, IntegrityLog};

/// Type MIME d'un sous-répertoire.
pub const DIRECTORY_MIME: &str = "inode/directory";

/// Racine du système de fichiers (entrée DHT User).
#[derive(Debug, Clone)]
pub struct Root {
    pub fs_root_hash: BlockHash,
    pub encryption_salt: [u8; 16],
    pub key_version: u16,
}

/// Répertoire : premier bloc, sel, version de clé. Son contenu ne change
/// jamais (le premier bloc est désigné par son hash).
type DirId = (BlockHash, [u8; 16], u16);

/// Entrées gardées en mémoire au plus, tous répertoires confondus.
const DIR_ENTRIES_MAX: usize = 50_000;

/// Répertoires déchiffrés gardés en mémoire : sans eux, chaque opération sur
/// un fichier relit et déchiffre tous les dossiers de son chemin.
#[derive(Default)]
pub struct DirCache {
    lists: HashMap<DirId, Arc<Vec<Entry>>>,
    entries: usize,
}

impl DirCache {
    fn put(&mut self, id: DirId, l: &Arc<Vec<Entry>>) {
        if self.entries + l.len() > DIR_ENTRIES_MAX {
            self.lists.clear();
            self.entries = 0;
        }
        if self.lists.insert(id, l.clone()).is_none() {
            self.entries += l.len();
        }
    }
}

/// Erreurs d'accès.
#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    #[error(transparent)]
    Fs(#[from] FsError),
    #[error("chemin introuvable : {0}")]
    NotFound(String),
    #[error("pas un répertoire : {0}")]
    NotADirectory(String),
    #[error("clé maîtresse de version {0} inconnue")]
    UnknownKeyVersion(u16),
}

/// Volume monté : vue en lecture du système de fichiers de l'Utilisateur.
pub struct Volume<'a> {
    /// Répertoires déjà déchiffrés, gardés d'un appel à l'autre.
    dirs: Option<&'a RefCell<DirCache>>,
    src: &'a dyn BlockSource,
    master_keys: &'a HashMap<u16, [u8; 32]>,
    root: Root,
    /// Journal d'intégrité (incidents à signaler, blocs corrompus).
    pub integrity: RefCell<IntegrityLog>,
    retries: usize,
}

impl<'a> Volume<'a> {
    /// `master_keys` : `master_key[version]` résolues par
    /// `crypto.master-key-chain`.
    pub fn new(
        src: &'a dyn BlockSource,
        master_keys: &'a HashMap<u16, [u8; 32]>,
        root: Root,
    ) -> Self {
        Self {
            dirs: None,
            src,
            master_keys,
            root,
            integrity: RefCell::new(IntegrityLog::default()),
            retries: 1,
        }
    }

    fn key(&self, version: u16) -> Result<&[u8; 32], AccessError> {
        self.master_keys
            .get(&version)
            .ok_or(AccessError::UnknownKeyVersion(version))
    }

    fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        self.integrity.borrow_mut().read(self.src, h, self.retries)
    }

    /// Garde les répertoires lus dans `dirs`.
    pub fn with_dirs(mut self, dirs: &'a RefCell<DirCache>) -> Self {
        self.dirs = Some(dirs);
        self
    }

    fn list_dir(
        &self,
        first: &BlockHash,
        salt: &[u8; 16],
        version: u16,
    ) -> Result<Arc<Vec<Entry>>, AccessError> {
        let id = (*first, *salt, version);
        if let Some(l) = self.dirs.and_then(|d| d.borrow().lists.get(&id).cloned()) {
            return Ok(l);
        }
        let l = Arc::new(self.read_dir(first, salt, version)?);
        if let Some(d) = self.dirs {
            d.borrow_mut().put(id, &l);
        }
        Ok(l)
    }

    fn read_dir(
        &self,
        first: &BlockHash,
        salt: &[u8; 16],
        version: u16,
    ) -> Result<Vec<Entry>, AccessError> {
        let key = self.key(version)?;
        match read_directory(first, key, salt, &|h| self.get(h)) {
            Err(e) if aead_failed(&e) => {
                // Version d'entrée erronée (dossier reconstruit sous une
                // autre clé) : les autres clés connues sont essayées.
                for (v, k) in self.master_keys {
                    if *v != version {
                        if let Ok(x) = read_directory(first, k, salt, &|h| self.get(h)) {
                            return Ok(x);
                        }
                    }
                }
                Err(e.into())
            }
            r => Ok(r?),
        }
    }

    /// Entrée désignée par `path` (`/a/b/c`), en ne lisant que les
    /// répertoires traversés.
    pub fn lookup(&self, path: &str) -> Result<Option<Entry>, AccessError> {
        let mut dir = (
            self.root.fs_root_hash,
            self.root.encryption_salt,
            self.root.key_version,
        );
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let mut current: Option<Entry> = None;
        for (i, name) in parts.iter().enumerate() {
            let entries = self.list_dir(&dir.0, &dir.1, dir.2)?;
            let e = entries
                .iter()
                .find(|e| e.name == *name)
                .cloned()
                .ok_or_else(|| AccessError::NotFound(path.to_owned()))?;
            if i + 1 < parts.len() && e.mime_type != DIRECTORY_MIME {
                return Err(AccessError::NotADirectory(name.to_string()));
            }
            dir = (e.first_block_hash, e.encryption_salt, e.key_version);
            current = Some(e);
        }
        Ok(current)
    }

    /// Liste un répertoire (`/` = racine).
    pub fn list(&self, path: &str) -> Result<Vec<Entry>, AccessError> {
        match self.lookup(path)? {
            None => self
                .list_dir(
                    &self.root.fs_root_hash,
                    &self.root.encryption_salt,
                    self.root.key_version,
                )
                .map(|l| l.to_vec()),
            Some(e) if e.mime_type == DIRECTORY_MIME => {
                self.list_dir(&e.first_block_hash, &e.encryption_salt, e.key_version).map(|l| l.to_vec())
            }
            Some(_) => Err(AccessError::NotADirectory(path.to_owned())),
        }
    }

    /// Lit un fichier entier (seule sa chaîne de blocs est récupérée).
    pub fn read(&self, path: &str) -> Result<Vec<u8>, AccessError> {
        let e = self
            .lookup(path)?
            .ok_or_else(|| AccessError::NotFound(path.to_owned()))?;
        self.read_entry(&e)
    }

    /// Lit le fichier désigné par une entrée déjà résolue.
    pub fn read_entry(&self, e: &Entry) -> Result<Vec<u8>, AccessError> {
        let key = self.key(e.key_version)?;
        let read = |k: &[u8; 32]| {
            read_file(&e.first_block_hash, e.size_bytes, k, &e.encryption_salt, &|h| self.get(h))
        };
        match read(key) {
            Err(err) if aead_failed(&err) => {
                for (v, k) in self.master_keys {
                    if *v != e.key_version {
                        if let Ok(x) = read(k) {
                            return Ok(x);
                        }
                    }
                }
                Err(err.into())
            }
            r => Ok(r?),
        }
    }
}

/// Chaîne d'un fichier : clé d'élément qui l'ouvre et hashes de ses blocs.
#[derive(Debug, Clone)]
pub struct FileChain {
    pub k_elem: [u8; 32],
    pub blocks: Vec<BlockHash>,
}

impl Volume<'_> {
    /// Chaîne d'un fichier (blocs récupérés au passage) ; clé de sa version
    /// d'abord, puis les autres clés connues.
    pub fn file_chain(&self, e: &Entry) -> Result<FileChain, AccessError> {
        let mut versions = vec![e.key_version];
        versions.extend(self.master_keys.keys().copied().filter(|v| *v != e.key_version));
        let mut last = None;
        for v in versions {
            let Ok(master) = self.key(v) else { continue };
            let k_elem = s3m_core::k_block::derive_k_elem(master, &e.encryption_salt).map_err(FsError::from)?;
            match crate::fs::chain_hashes(&e.first_block_hash, &k_elem, false, &|h| self.get(h)) {
                Ok(blocks) => return Ok(FileChain { k_elem, blocks }),
                Err(err) if aead_failed(&err) => last = Some(err),
                Err(err) => return Err(err.into()),
            }
        }
        Err(last.map(AccessError::from).unwrap_or(AccessError::UnknownKeyVersion(e.key_version)))
    }

    /// `len` octets à partir de `offset` d'un fichier de `size` octets : seuls
    /// les blocs couverts sont lus et déchiffrés.
    pub fn read_range(&self, c: &FileChain, size: u64, offset: u64, len: usize) -> Result<Vec<u8>, AccessError> {
        let per = s3m_protocol::layout::FILE_BLOCK_DATA_BYTES as u64;
        let end = offset.saturating_add(len as u64).min(size);
        if offset >= end {
            return Ok(Vec::new());
        }
        let (first, last) = (offset / per, (end - 1) / per);
        let mut out = Vec::with_capacity((end - offset) as usize);
        for i in first..=last {
            let h = c.blocks.get(i as usize).ok_or(FsError::Format("size_bytes supérieur au contenu"))?;
            let data = crate::fs::read_file_block(h, i as u32, &c.k_elem, &|h| self.get(h))?;
            let base = i * per;
            let from = offset.saturating_sub(base) as usize;
            let to = ((end - base) as usize).min(data.len());
            if from < to {
                out.extend_from_slice(&data[from..to]);
            }
        }
        Ok(out)
    }
}

/// Échec d'authentification du chiffrement : clé (version) inadaptée.
fn aead_failed(e: &FsError) -> bool {
    matches!(e, FsError::Core(s3m_core::CoreError::AeadFailure))
}
