//! Cache local des blocs bruts (`deploiement.packaging#cache-local`) : blocs
//! reçus du Nœud, chiffrés tels qu'émis, nommés par leur hash (64 caractères
//! hexadécimaux). Rien de lisible n'y est écrit ; un bloc est déchiffré à
//! chaque lecture.
//!
//! Taille maximale : au-delà, les blocs de contenu les moins récemment lus
//! sont retirés. Jamais retirés par l'éviction : les blocs épinglés (éléments
//! « gardés hors connexion ») et les blocs de répertoire (relus hors ligne
//! par l'écriture d'urgence), élagués seulement hors de l'arborescence
//! courante ([`BlockCache::prune_dirs`]).
//!
//! Le cache ne touche jamais qu'à ses propres fichiers : noms de 64
//! caractères hexadécimaux, `index.json`, `format` — le chemin est choisi par
//! l'utilisateur et peut contenir autre chose.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::fs::BlockHash;

/// Taille maximale par défaut : 2 Gio.
pub const DEFAULT_MAX_BYTES: u64 = 2 << 30;
/// Après une éviction, le cache redescend à 90 % de sa taille maximale.
const EVICT_TO_PERCENT: u64 = 90;
const FORMAT_FILE: &str = "format";
const FORMAT: &str = "blocs-bruts-1";
const INDEX_FILE: &str = "index.json";
/// Index réécrit au plus tard après ce nombre de changements.
const FLUSH_EVERY: u32 = 256;

/// Nature d'un bloc mis en cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Bloc de répertoire (protégé de l'éviction).
    Dir,
    /// Bloc de contenu de fichier.
    Content,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct Rec {
    size: u64,
    /// Dernière lecture (compteur croissant).
    used: u64,
    #[serde(default)]
    dir: bool,
}

/// Occupation du cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub dir: PathBuf,
    pub max_bytes: u64,
    pub total_bytes: u64,
    pub blocks: usize,
    /// Blocs jamais retirés par l'éviction (épinglés et répertoires).
    pub protected_bytes: u64,
}

impl Stats {
    /// Les blocs protégés dépassent à eux seuls la taille maximale.
    pub fn over(&self) -> bool {
        self.protected_bytes > self.max_bytes
    }
}

struct Inner {
    dir: PathBuf,
    max: u64,
    blocks: HashMap<BlockHash, Rec>,
    total: u64,
    tick: u64,
    pinned: HashSet<BlockHash>,
    dirty: u32,
}

pub struct BlockCache {
    inner: Mutex<Inner>,
}

fn hash_name(name: &str) -> Option<BlockHash> {
    if name.len() != 64 {
        return None;
    }
    hex::decode(name).ok()?.try_into().ok()
}

/// Fichiers du cache (noms de 64 caractères hexadécimaux) d'un dossier.
fn own_files(dir: &Path) -> Vec<(BlockHash, PathBuf, u64)> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let h = hash_name(e.file_name().to_str()?)?;
            let m = e.metadata().ok().filter(|m| m.is_file())?;
            Some((h, e.path(), m.len()))
        })
        .collect()
}

/// Ancien cache de fichiers déchiffrés (avant les blocs bruts) : ses
/// fichiers, nommés eux aussi par un hash, sont effacés s'il n'y a pas le
/// marqueur de format.
pub fn purge_legacy(dir: &Path) {
    if std::fs::read_to_string(dir.join(FORMAT_FILE)).is_ok_and(|f| f.trim() == FORMAT) {
        return;
    }
    for (_, p, _) in own_files(dir) {
        let _ = std::fs::remove_file(p);
    }
}

impl BlockCache {
    /// Ouvre (ou crée) le cache rangé dans `dir`.
    pub fn open(dir: &Path, max_bytes: u64) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        purge_legacy(dir);
        std::fs::write(dir.join(FORMAT_FILE), FORMAT)?;
        let index: HashMap<String, Rec> = std::fs::read(dir.join(INDEX_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut blocks = HashMap::new();
        let mut total = 0;
        let mut tick = 0;
        for (h, _, size) in own_files(dir) {
            let rec = match index.get(&hex::encode(h)) {
                Some(r) => Rec { size, ..*r },
                None => Rec { size, used: 0, dir: false },
            };
            tick = tick.max(rec.used);
            total += size;
            blocks.insert(h, rec);
        }
        let c = Self {
            inner: Mutex::new(Inner {
                dir: dir.to_path_buf(),
                max: max_bytes,
                blocks,
                total,
                tick: tick + 1,
                pinned: HashSet::new(),
                dirty: 0,
            }),
        };
        c.inner.lock().unwrap().evict();
        Ok(c)
    }

    /// Bloc en cache (hash vérifié ; un fichier abîmé est retiré) ; compte
    /// comme une lecture pour l'éviction.
    pub fn get(&self, h: &BlockHash) -> Option<Vec<u8>> {
        self.read(h, true)
    }

    /// Comme [`BlockCache::get`], sans compter comme une lecture
    /// (vérification de présence d'un fichier).
    pub fn peek(&self, h: &BlockHash) -> Option<Vec<u8>> {
        self.read(h, false)
    }

    fn read(&self, h: &BlockHash, used: bool) -> Option<Vec<u8>> {
        let mut i = self.inner.lock().unwrap();
        i.blocks.get(h)?;
        let path = i.dir.join(hex::encode(h));
        match std::fs::read(&path) {
            Ok(b) if s3m_core::symmetric_suite::hash_sha256(&b) == *h => {
                if !used {
                    return Some(b);
                }
                let t = i.tick;
                i.tick += 1;
                if let Some(r) = i.blocks.get_mut(h) {
                    r.used = t;
                }
                i.touch();
                Some(b)
            }
            _ => {
                let _ = std::fs::remove_file(&path);
                i.forget(h);
                None
            }
        }
    }

    pub fn contains(&self, h: &BlockHash) -> bool {
        self.inner.lock().unwrap().blocks.contains_key(h)
    }

    /// Range un bloc reçu (déjà vérifié contre son hash).
    pub fn put(&self, h: &BlockHash, frame: &[u8], kind: Kind) {
        let mut i = self.inner.lock().unwrap();
        let t = i.tick;
        i.tick += 1;
        if let Some(r) = i.blocks.get_mut(h) {
            r.used = t;
            r.dir |= kind == Kind::Dir;
            i.touch();
            return;
        }
        let path = i.dir.join(hex::encode(h));
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, frame).and_then(|_| std::fs::rename(&tmp, &path)).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        let size = frame.len() as u64;
        i.blocks.insert(*h, Rec { size, used: t, dir: kind == Kind::Dir });
        i.total += size;
        i.evict();
        i.touch();
    }

    /// Retire des blocs de contenu (« Libérer l'espace ») ; les blocs de
    /// répertoire restent. Rend les octets libérés.
    pub fn remove(&self, hashes: &[BlockHash]) -> u64 {
        let mut i = self.inner.lock().unwrap();
        let mut freed = 0;
        for h in hashes {
            if i.blocks.get(h).is_some_and(|r| !r.dir) && std::fs::remove_file(i.dir.join(hex::encode(h))).is_ok() {
                freed += i.forget(h);
            }
        }
        if freed > 0 {
            i.touch();
        }
        freed
    }

    /// Blocs épinglés (éléments gardés hors connexion) : remplace la liste.
    pub fn set_pinned(&self, pinned: HashSet<BlockHash>) {
        self.inner.lock().unwrap().pinned = pinned;
    }

    /// Change la taille maximale ; l'éviction s'applique aussitôt.
    pub fn set_max(&self, max_bytes: u64) {
        let mut i = self.inner.lock().unwrap();
        i.max = max_bytes;
        i.evict();
        i.flush();
    }

    /// « Vider le cache » : blocs de contenu retirés, sauf les épinglés.
    /// Rend les octets libérés.
    pub fn clear(&self) -> u64 {
        let mut i = self.inner.lock().unwrap();
        let victims: Vec<BlockHash> = i
            .blocks
            .iter()
            .filter(|(h, r)| !r.dir && !i.pinned.contains(*h))
            .map(|(h, _)| *h)
            .collect();
        let mut freed = 0;
        for h in victims {
            if std::fs::remove_file(i.dir.join(hex::encode(h))).is_ok() {
                freed += i.forget(&h);
            }
        }
        i.flush();
        freed
    }

    /// Blocs de répertoire hors de `keep` (arborescence courante) retirés.
    pub fn prune_dirs(&self, keep: &HashSet<BlockHash>) -> u64 {
        let mut i = self.inner.lock().unwrap();
        let victims: Vec<BlockHash> = i
            .blocks
            .iter()
            .filter(|(h, r)| r.dir && !keep.contains(*h) && !i.pinned.contains(*h))
            .map(|(h, _)| *h)
            .collect();
        let mut freed = 0;
        for h in victims {
            if std::fs::remove_file(i.dir.join(hex::encode(h))).is_ok() {
                freed += i.forget(&h);
            }
        }
        i.flush();
        freed
    }

    /// Déplace le cache : les blocs protégés (épinglés, répertoires) suivent,
    /// les autres sont retirés de l'ancien emplacement.
    pub fn relocate(&self, to: &Path) -> std::io::Result<()> {
        let mut i = self.inner.lock().unwrap();
        if same_dir(&i.dir, to) {
            return Ok(());
        }
        std::fs::create_dir_all(to)?;
        purge_legacy(to);
        std::fs::write(to.join(FORMAT_FILE), FORMAT)?;
        let from = i.dir.clone();
        let all: Vec<(BlockHash, Rec)> = i.blocks.iter().map(|(h, r)| (*h, *r)).collect();
        let mut kept = HashMap::new();
        let mut total = 0;
        for (h, r) in all {
            let name = hex::encode(h);
            let src = from.join(&name);
            if r.dir || i.pinned.contains(&h) {
                let dst = to.join(&name);
                let moved = std::fs::rename(&src, &dst).is_ok()
                    || (std::fs::copy(&src, &dst).is_ok() && std::fs::remove_file(&src).is_ok());
                if moved {
                    kept.insert(h, r);
                    total += r.size;
                }
            } else {
                let _ = std::fs::remove_file(&src);
            }
        }
        let _ = std::fs::remove_file(from.join(INDEX_FILE));
        let _ = std::fs::remove_file(from.join(FORMAT_FILE));
        // Dossier laissé vide : retiré (jamais s'il contient autre chose).
        let _ = std::fs::remove_dir(&from);
        i.dir = to.to_path_buf();
        i.blocks = kept;
        i.total = total;
        i.evict();
        i.flush();
        Ok(())
    }

    pub fn stats(&self) -> Stats {
        let i = self.inner.lock().unwrap();
        Stats {
            dir: i.dir.clone(),
            max_bytes: i.max,
            total_bytes: i.total,
            blocks: i.blocks.len(),
            protected_bytes: i
                .blocks
                .iter()
                .filter(|(h, r)| r.dir || i.pinned.contains(*h))
                .map(|(_, r)| r.size)
                .sum(),
        }
    }

    /// Écrit l'index (dernières lectures) sur le disque.
    pub fn flush(&self) {
        self.inner.lock().unwrap().flush();
    }
}

impl Drop for BlockCache {
    fn drop(&mut self) {
        if let Ok(mut i) = self.inner.lock() {
            if i.dirty > 0 {
                i.flush();
            }
        }
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

impl Inner {
    fn forget(&mut self, h: &BlockHash) -> u64 {
        match self.blocks.remove(h) {
            Some(r) => {
                self.total -= r.size;
                r.size
            }
            None => 0,
        }
    }

    fn touch(&mut self) {
        self.dirty += 1;
        if self.dirty >= FLUSH_EVERY {
            self.flush();
        }
    }

    /// Au-delà de la taille maximale : blocs de contenu non épinglés, les
    /// moins récemment lus d'abord, jusqu'à 90 % de la taille maximale.
    fn evict(&mut self) {
        if self.total <= self.max {
            return;
        }
        let target = (u128::from(self.max) * u128::from(EVICT_TO_PERCENT) / 100) as u64;
        let mut victims: Vec<(u64, BlockHash)> = self
            .blocks
            .iter()
            .filter(|(h, r)| !r.dir && !self.pinned.contains(*h))
            .map(|(h, r)| (r.used, *h))
            .collect();
        victims.sort_unstable();
        for (_, h) in victims {
            if self.total <= target {
                break;
            }
            if std::fs::remove_file(self.dir.join(hex::encode(h))).is_ok() {
                self.forget(&h);
            }
        }
        self.dirty += 1;
    }

    fn flush(&mut self) {
        let index: HashMap<String, Rec> = self.blocks.iter().map(|(h, r)| (hex::encode(h), *r)).collect();
        let tmp = self.dir.join(format!("{INDEX_FILE}.tmp"));
        if std::fs::write(&tmp, serde_json::to_vec(&index).expect("sérialisable")).is_ok() {
            let _ = std::fs::rename(tmp, self.dir.join(INDEX_FILE));
        }
        self.dirty = 0;
    }
}
