//! Mode dossier sous Windows (`protocols.acces-applicatif#mode-dossier`) :
//! dossier synchronisé Cloud Files (cldapi, Windows 10 1709 et plus), sans
//! pilote à installer ni droit d'administration. Les fantômes sont créés à
//! l'ouverture d'un dossier, le contenu fourni à la lecture ; les
//! modifications locales sont relues après un temps de calme
//! ([`crate::folder_sync`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::c_void;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, NTSTATUS, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
use windows::Win32::Storage::CloudFilters::*;
use windows::Win32::Storage::FileSystem::{
    ReadDirectoryChangesW, FILE_BASIC_INFO, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
};

use crate::access::AccessError;
use crate::drive::{Drive, DriveError, Meta};
use crate::folder_sync::{
    apply_local_file, plan_refresh, remove_unchanged, while_closed, Debounce, Known, LocalEntry, WhileClosed,
};

/// Signalement d'une écriture : `(chemin, taille)` (écriture différée).
pub type WriteHook = Arc<dyn Fn(&str, u64) + Send + Sync>;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_SHARE_ALL: u32 = 0x7;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Suppression annoncée mais élément toujours là (recréé sous le même nom) :
/// surveillance abandonnée après ce délai.
const STILL_HERE: Duration = Duration::from_secs(10);
/// Suppression autorisée dont la fin n'est jamais annoncée (Windows y a
/// renoncé) : oubliée après ce délai.
const ASKED: Duration = Duration::from_secs(60);
/// Morceau transmis par lecture (multiple de 4 Kio).
const CHUNK: u64 = 1 << 20;

/// Dossier synchronisé connecté.
pub struct Folder {
    root: PathBuf,
    /// Chemin de la racine sans lecteur, en minuscules (`\users\x\s3m`), pour
    /// relier les chemins des rappels.
    norm_root: String,
    drive: Arc<Mutex<Drive>>,
    on_write: WriteHook,
    /// Dossiers dont les fantômes ont été fournis (chemins du lecteur).
    populated: Mutex<BTreeSet<String>>,
    /// Sorties pas encore constatées sur le disque : déplacement autorisé
    /// (`None`), ou suppression annoncée par Windows (depuis quand).
    leaving: Mutex<BTreeMap<String, Option<Instant>>>,
    /// Suppressions autorisées, fin pas encore annoncée : jamais recréées par
    /// [`Folder::refresh`].
    asked: Mutex<HashMap<String, Instant>>,
    pending: Mutex<Debounce>,
    /// Éléments montrés par l'appareil, gardés d'un lancement à l'autre.
    known: Mutex<BTreeMap<String, Known>>,
    known_dirty: std::sync::atomic::AtomicBool,
    /// Dossiers dont le relevé est à refaire (chemins du lecteur).
    stale: Mutex<BTreeSet<String>>,
    /// Changements faits pendant que le Connecteur était fermé, pas encore
    /// repris.
    closed: Mutex<Closed>,
    /// Changements locaux que le Nœud injoignable empêche d'enregistrer.
    postponed: Mutex<Postponed>,
    started: Instant,
    /// Arrêt demandé (identité arrêtée sans quitter S3m).
    stopped: std::sync::atomic::AtomicBool,
    /// Dernier téléchargement de chaque fichier (chemin du lecteur → instant
    /// Unix) : les dates du fichier sont celles de son auteur.
    hydrated: Mutex<HashMap<String, u64>>,
    hydrated_dirty: std::sync::atomic::AtomicBool,
    options: FolderOptions,
}

/// Filtre des fichiers libérables (chemin du lecteur).
pub type MayFree = Arc<dyn Fn(&str) -> bool + Send + Sync>;

/// Réglages du dossier synchronisé.
#[derive(Clone, Default)]
pub struct FolderOptions {
    /// Où conserver les instants de téléchargement (données de l'identité) ;
    /// le relevé du dossier ([`KNOWN_FILE`]) est gardé à côté.
    pub state_file: Option<PathBuf>,
    /// Libération automatique : fichiers ni ouverts ni téléchargés depuis ce
    /// délai (secondes) ; 0 : jamais. Modifiable à chaud.
    pub free_after_s: Arc<std::sync::atomic::AtomicU64>,
    /// Dernière libération automatique : `(instant, bilan)`.
    pub last_free: Arc<Mutex<Option<(u64, Freed)>>>,
    /// Gardés sur cet appareil (chemins du lecteur) : jamais libérés,
    /// téléchargés d'office, y compris ce qui s'y ajoute.
    pub keep: Arc<Mutex<Vec<String>>>,
    /// Nœud injoignable : un fichier absent de l'appareil est refusé
    /// aussitôt (l'Explorateur Windows ne reste pas bloqué).
    pub offline: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    /// Fichier libérable (chemin du lecteur) : « Libérer l'espace
    /// seulement si le fichier existe en deux copies ». Absent : tous.
    pub may_free: Option<MayFree>,
}

/// `chemin` est `racine` ou se trouve dessous (chemins du lecteur).
pub fn under(path: &str, root: &str) -> bool {
    let root = root.trim_end_matches('/');
    root.is_empty()
        || path.eq_ignore_ascii_case(root)
        || (path.len() > root.len()
            && path.as_bytes()[root.len()] == b'/'
            && path[..root.len()].eq_ignore_ascii_case(root))
}

/// `FILE_ATTRIBUTE_PINNED` : « toujours conserver sur cet appareil ».
const ATTR_PINNED: u32 = 0x0008_0000;
/// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` : contenu absent du disque.
const ATTR_RECALL: u32 = 0x0040_0000;

/// Ouverture pour changer l'état d'épinglage (fichier ou dossier).
fn open_attrs(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        // FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES
        .access_mode(0x80 | 0x100)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Garde `target` (fichier ou dossier du dossier synchronisé) sur cet
/// appareil : épinglé (icône « toujours disponible » de l'Explorateur) et
/// téléchargé ; `false` : rendu libérable. Rend le nombre de fichiers
/// téléchargés.
pub fn set_keep(target: &Path, keep: bool) -> Result<u64, String> {
    let f = open_attrs(target).map_err(|e| format!("{} : {e}", target.display()))?;
    let state = if keep {
        CF_PIN_STATE_PINNED
    } else {
        CF_PIN_STATE_UNSPECIFIED
    };
    unsafe { CfSetPinState(handle(&f), state, CF_SET_PIN_FLAG_RECURSE, None) }
        .map_err(|e| format!("épinglage refusé par Windows : {e}"))?;
    Ok(if keep { hydrate_all(target) } else { 0 })
}

/// Télécharge tout ce qui manque sous `target` ; rend le nombre de fichiers.
fn hydrate_all(target: &Path) -> u64 {
    use std::os::windows::fs::MetadataExt;
    let mut n = 0;
    let mut stack = vec![target.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(m) = std::fs::metadata(&p) else {
            continue;
        };
        if m.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
            continue;
        }
        if m.file_attributes() & ATTR_RECALL == 0 {
            continue;
        }
        // Lecture complète : le contenu est fourni par le Connecteur.
        if let Ok(mut f) = std::fs::File::open(&p) {
            if std::io::copy(&mut f, &mut std::io::sink()).is_ok() {
                n += 1;
            }
        }
    }
    n
}

/// Instants de téléchargement conservés.
pub fn load_hydrated(file: &Path) -> HashMap<String, u64> {
    std::fs::read(file)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Arrête un dossier synchronisé connecté par [`start`].
pub type Stopper = Box<dyn FnOnce() + Send>;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

fn filetime(unix_s: u64) -> i64 {
    ((unix_s + 11_644_473_600) * 10_000_000) as i64
}

fn metadata(m: &Meta) -> CF_FS_METADATA {
    let t = filetime(m.modified_at);
    CF_FS_METADATA {
        BasicInfo: FILE_BASIC_INFO {
            CreationTime: filetime(m.created_at),
            LastAccessTime: t,
            LastWriteTime: t,
            ChangeTime: t,
            FileAttributes: if m.is_dir {
                FILE_ATTRIBUTE_DIRECTORY
            } else {
                FILE_ATTRIBUTE_ARCHIVE
            },
        },
        FileSize: if m.is_dir { 0 } else { m.size as i64 },
    }
}

/// Chemin du lecteur (`/a/b`) d'un chemin local sous la racine.
fn drive_path(root: &Path, full: &Path) -> Option<String> {
    let rel = full.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(format!("/{}", parts.join("/")))
}

/// Nom que Windows peut donner à un élément d'un dossier : ni séparateur, ni
/// lecteur ou flux (`:`), ni caractère interdit, ni nom fait de points et
/// d'espaces. Aucun fichier local ne peut en porter un autre.
fn local_name(name: &str) -> bool {
    crate::fs::is_plain_name(name)
        && !name.contains(|c: char| c < ' ' || "<>:\"|?*".contains(c))
        && !name.trim_end_matches(['.', ' ']).is_empty()
}

/// Éléments de `dir` à montrer. Un seul nom impossible ferait refuser par
/// Windows le dossier entier.
fn shown<T>(dir: &str, list: Vec<(String, T)>) -> Vec<(String, T)> {
    let mut l = crate::keychain::shown(dir, list);
    l.retain(|(n, _)| local_name(n));
    l
}

/// Chemin local d'un chemin du lecteur, toujours sous `root` ; `None` si l'un
/// de ses noms n'est pas possible sous Windows.
fn local_path(root: &Path, path: &str) -> Option<PathBuf> {
    let mut p = root.to_path_buf();
    for part in path.split('/').filter(|s| !s.is_empty()) {
        if !local_name(part) {
            return None;
        }
        p.push(part);
    }
    Some(p)
}

fn open(path: &Path, write: bool) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    if write {
        o.read(true).write(true);
    } else {
        // FILE_READ_ATTRIBUTES seul : n'hydrate pas le fichier.
        o.access_mode(0x80);
    }
    o.share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Relevé du dossier synchronisé, dans les données de l'identité.
pub const KNOWN_FILE: &str = "dossier.json";
/// Intervalle entre deux relevés (il y en a aussi un à l'arrêt) : chacun
/// ouvre tous les fichiers des dossiers changés.
const KNOWN_EVERY: Duration = Duration::from_secs(30);

#[derive(serde::Serialize, serde::Deserialize)]
struct KnownFile {
    root: PathBuf,
    items: BTreeMap<String, Known>,
}

/// Changements faits pendant que le Connecteur était fermé.
#[derive(Default)]
struct Closed {
    moves: WhileClosed,
    /// Éléments nouveaux ou modifiés.
    changed: Vec<String>,
}

impl Closed {
    fn is_empty(&self) -> bool {
        self.moves.renamed.is_empty() && self.moves.deleted.is_empty() && self.changed.is_empty()
    }
}

/// Le dossier est-il inscrit auprès de Windows (lancement précédent) ? Un
/// dossier retiré, recréé ou déplacé ne l'est plus.
fn registered(root: &Path) -> bool {
    let w = wide(root.as_os_str());
    let mut buf = [0u8; 1024];
    unsafe {
        CfGetSyncRootInfoByPath(
            PCWSTR(w.as_ptr()),
            CF_SYNC_ROOT_INFO_BASIC,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            None,
        )
    }
    .is_ok()
}

/// Changements locaux à reprendre (chemins du lecteur). L'attente double
/// tant que les reprises échouent : chacune occupe le lecteur.
struct Postponed {
    paths: BTreeSet<String>,
    since: Instant,
    wait: Duration,
}

impl Postponed {
    const FIRST: Duration = Duration::from_secs(5);
    const LONGEST: Duration = Duration::from_secs(300);

    fn new() -> Self {
        Self { paths: BTreeSet::new(), since: Instant::now(), wait: Self::FIRST / 2 }
    }

    fn add(&mut self, path: &str, now: Instant) {
        if self.paths.is_empty() {
            // Échec peu après la reprise précédente : même panne.
            let same = now.duration_since(self.since) < self.wait * 2 + Duration::from_secs(10);
            self.wait = if same { (self.wait * 2).min(Self::LONGEST) } else { Self::FIRST };
            self.since = now;
        }
        self.paths.insert(path.to_string());
    }

    fn due(&mut self, now: Instant) -> BTreeSet<String> {
        if now.duration_since(self.since) < self.wait {
            return BTreeSet::new();
        }
        std::mem::take(&mut self.paths)
    }
}

/// Lecture impossible pour l'instant (Nœud injoignable) : à reprendre.
fn unavailable(e: &DriveError) -> bool {
    matches!(e, DriveError::Node(_) | DriveError::Access(AccessError::Fs(_)))
}

/// Présence d'un élément sur le disque.
enum Seen {
    Here,
    Gone,
    /// Suppression en cours (un programme le tient encore ouvert), accès
    /// refusé, ou Nœud injoignable : à revoir.
    Unknown,
}

/// Demandé à Windows par une ouverture : `std::fs::metadata` se rabat sur le
/// listage du dossier, où un élément en cours de suppression figure encore.
fn seen(path: &Path) -> Seen {
    let r = std::fs::OpenOptions::new()
        .access_mode(0x80)
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path);
    match r {
        Ok(_) => Seen::Here,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Seen::Gone,
        Err(_) => Seen::Unknown,
    }
}

fn handle(f: &std::fs::File) -> HANDLE {
    HANDLE(f.as_raw_handle())
}

/// `Some(synchronisé)` pour un fantôme, `None` pour un fichier ordinaire.
fn placeholder_state(f: &std::fs::File) -> Option<bool> {
    placeholder_info(f).map(|(in_sync, _)| in_sync)
}

/// `(synchronisé, numéro sur le disque)` d'un fantôme.
fn placeholder_info(f: &std::fs::File) -> Option<(bool, i64)> {
    let mut buf = [0u8; 512];
    unsafe {
        CfGetPlaceholderInfo(
            handle(f),
            CF_PLACEHOLDER_INFO_BASIC,
            buf.as_mut_ptr() as *mut c_void,
            buf.len() as u32,
            None,
        )
        .ok()?;
        let info = &*(buf.as_ptr() as *const CF_PLACEHOLDER_BASIC_INFO);
        Some((info.InSyncState == CF_IN_SYNC_STATE_IN_SYNC, info.FileId))
    }
}

fn mtime_s(m: &std::fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Folder {
    fn save_hydrated(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        let Some(f) = &self.options.state_file else {
            return;
        };
        if !self.hydrated_dirty.swap(false, Relaxed) {
            return;
        }
        let map = self.hydrated.lock().unwrap().clone();
        let tmp = f.with_extension("json.tmp");
        if std::fs::write(&tmp, serde_json::to_vec(&map).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(&tmp, f);
        }
    }

    fn known_file(&self) -> Option<PathBuf> {
        self.options.state_file.as_ref().map(|f| f.with_file_name(KNOWN_FILE))
    }

    fn save_known(&self) {
        let Some(f) = self.known_file() else {
            return;
        };
        if !self.known_dirty.swap(false, std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let k = KnownFile { root: self.root.clone(), items: self.known.lock().unwrap().clone() };
        let tmp = f.with_extension("json.tmp");
        if std::fs::write(&tmp, serde_json::to_vec(&k).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(&tmp, f);
        }
    }

    /// Le contenu de `dir` a pu changer sur le disque.
    fn stale(&self, dir: &str) {
        self.stale.lock().unwrap().insert(dir.to_string());
    }

    /// Refait le relevé des dossiers changés.
    fn take_stock(&self) {
        loop {
            // Verrou relâché avant le relevé, qui peut en ajouter.
            let next = self.stale.lock().unwrap().pop_first();
            let Some(dir) = next else {
                return;
            };
            self.take_stock_of(&dir);
        }
    }

    fn take_stock_of(&self, dir: &str) {
        if under(dir, crate::drive::SHARED_DIR) || crate::keychain::hidden(dir) {
            return;
        }
        let Some(rd) = local_path(&self.root, dir).and_then(|p| std::fs::read_dir(p).ok()) else {
            return;
        };
        // En train de partir : gardé jusqu'à ce que l'espace le sache.
        let going = self.going(dir);
        // Renommé pendant la fermeture, pas encore repris : l'ancien nom fait
        // foi jusque-là.
        let moving: Vec<String> = self.closed.lock().unwrap().moves.renamed.iter().map(|(_, to)| to.clone()).collect();
        let populated = self.populated.lock().unwrap().clone();
        let mut here = BTreeMap::new();
        for e in rd.flatten() {
            let path = join(dir, &e.file_name().to_string_lossy());
            let (Ok(m), Ok(f)) = (e.metadata(), open(&e.path(), false)) else {
                // Tenu ou en cours de suppression : relevé précédent gardé.
                here.insert(path, None);
                continue;
            };
            here.insert(path, Some((m.is_dir(), m.len(), mtime_s(&m), placeholder_info(&f))));
        }
        let mut known = self.known.lock().unwrap();
        let mut dirty = false;
        let inside: Vec<String> = known.keys().filter(|p| parent(p) == dir).cloned().collect();
        for p in inside {
            if !here.contains_key(&p) && !going.contains(&p) {
                known.retain(|k, _| !under_exact(k, &p));
                dirty = true;
            }
        }
        for (path, seen) in here {
            let Some((is_dir, size, modified_at, Some((in_sync, id)))) = seen else {
                continue;
            };
            if under(&path, crate::drive::SHARED_DIR)
                || crate::keychain::hidden(&path)
                || moving.iter().any(|to| under_exact(&path, to))
            {
                continue;
            }
            let old = known.get(&path);
            let new = if in_sync || is_dir {
                Known {
                    id,
                    is_dir,
                    size,
                    modified_at,
                    open: is_dir && (populated.contains(&path) || old.is_some_and(|o| o.open)),
                }
            } else {
                // Modifié ici, pas encore enregistré : la version de départ
                // reste celle du relevé précédent.
                match old {
                    Some(o) => Known { id, ..o.clone() },
                    None => continue,
                }
            };
            if old != Some(&new) {
                if is_dir && old.is_none() {
                    self.stale(&path);
                }
                known.insert(path, new);
                dirty = true;
            }
        }
        if dirty {
            self.known_dirty.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Reprend les changements faits pendant que le Connecteur était fermé.
    /// Nœud injoignable : la suite est reprise plus tard.
    fn catch_up(&self) {
        if self.postponed.lock().unwrap().paths.contains("/") {
            return;
        }
        let mut c = std::mem::take(&mut *self.closed.lock().unwrap());
        if c.is_empty() {
            return;
        }
        // Un élément qui échoue (Nœud injoignable) reste pour la suite, et
        // n'empêche pas les autres.
        let mut later = Closed::default();
        for (from, to) in std::mem::take(&mut c.moves.renamed) {
            match self.renamed_while_closed(&from, &to) {
                Err(e) if unavailable(&e) => later.moves.renamed.push((from, to)),
                _ => {}
            }
        }
        for p in std::mem::take(&mut c.moves.deleted) {
            let r = {
                let mut d = self.drive.lock().unwrap();
                remove_unchanged(&mut d, &self.known.lock().unwrap(), &p)
            };
            match r {
                Err(e) if unavailable(&e) => later.moves.deleted.push(p),
                r => {
                    if r.unwrap_or(false) {
                        (self.on_write)(&p, 0);
                    }
                    self.forget(&p);
                    self.stale(parent(&p));
                }
            }
        }
        for p in std::mem::take(&mut c.changed) {
            match self.changed_while_closed(&p) {
                Err(e) if unavailable(&e) => later.changed.push(p),
                _ => {}
            }
        }
        if !later.is_empty() {
            *self.closed.lock().unwrap() = later;
            self.postpone("/");
        }
    }

    fn renamed_while_closed(&self, from: &str, to: &str) -> Result<(), DriveError> {
        {
            let mut d = self.drive.lock().unwrap();
            let mut known = self.known.lock().unwrap();
            if d.stat(from)?.is_none() {
                return Ok(());
            }
            // Place prise : remplacée seulement par la version que
            // l'appareil montrait ; sinon l'espace fait foi.
            if let Some(m) = d.stat(to)? {
                if m.is_dir || !known.get(to).is_some_and(|k| k.is(&m)) {
                    return Ok(());
                }
            }
            // Rangé dans un dossier créé en même temps.
            for (i, _) in to.match_indices('/').skip(1) {
                if d.stat(&to[..i])?.is_none() {
                    d.create(&to[..i], true)?;
                }
            }
            d.rename_keeping(from, to, true)?;
            known.retain(|k, _| !under_exact(k, to));
            move_keys(&mut known, from, to);
        }
        (self.on_write)(to, 0);
        self.stale(parent(from));
        self.stale(parent(to));
        Ok(())
    }

    /// Fichier créé ou modifié pendant que le Connecteur était fermé. Modifié
    /// aussi ailleurs entre-temps : le plus récent garde le nom, l'autre est
    /// gardé à côté (`protocols.write-queue#resolution-de-conflit`).
    fn changed_while_closed(&self, path: &str) -> Result<(), DriveError> {
        let Some(full) = local_path(&self.root, path) else {
            return Ok(());
        };
        let Ok(meta) = std::fs::metadata(&full) else {
            return Ok(());
        };
        let now = self.now_ms();
        let touch = |p: &Path| self.pending.lock().unwrap().touch(&p.to_string_lossy(), now);
        let remote = self.drive.lock().unwrap().stat(path)?;
        let base = self.known.lock().unwrap().get(path).cloned();
        let mine = mtime_s(&meta);
        let conflict = !meta.is_dir()
            && remote.is_some_and(|m| !m.is_dir && base.map_or(m.modified_at > mine, |k| !k.is(&m)))
            && !self.same_content(path, &full)?;
        if !conflict {
            touch(&full);
            return Ok(());
        }
        let theirs = remote.map_or(0, |m| m.modified_at);
        let mut taken = Vec::new();
        let name = loop {
            let n = crate::drive::conflict_name(path, unix_now(), &taken);
            let free = local_path(&self.root, &n).is_none_or(|p| matches!(seen(&p), Seen::Gone))
                && self.drive.lock().unwrap().stat(&n)?.is_none();
            if free {
                break n;
            }
            taken.push(n);
        };
        if theirs <= mine {
            self.drive.lock().unwrap().rename_keeping(path, &name, false)?;
            (self.on_write)(&name, 0);
            touch(&full);
        } else if let Some(p) = local_path(&self.root, &name) {
            match std::fs::rename(&full, &p) {
                Ok(()) => touch(&p),
                // Fichier tenu par une application : nouvel essai plus tard.
                Err(e) => return Err(DriveError::Node(e.to_string())),
            }
        }
        Ok(())
    }

    fn same_content(&self, path: &str, full: &Path) -> Result<bool, DriveError> {
        let Ok(mine) = std::fs::read(full) else {
            return Ok(false);
        };
        let mut d = self.drive.lock().unwrap();
        if d.stat(path)?.is_none_or(|m| m.size != mine.len() as u64) {
            return Ok(false);
        }
        for (i, c) in mine.chunks(CHUNK as usize).enumerate() {
            if d.read(path, i as u64 * CHUNK, c.len())? != c {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Libération automatique, au plus une fois par heure.
    fn auto_free(&self) {
        let age = self
            .options
            .free_after_s
            .load(std::sync::atomic::Ordering::Relaxed);
        if age == 0 {
            return;
        }
        let now = unix_now();
        let due = self
            .options
            .last_free
            .lock()
            .unwrap()
            .is_none_or(|(t, _)| now >= t + 3600);
        if !due {
            return;
        }
        let map = self.hydrated.lock().unwrap().clone();
        let keep = self.options.keep.lock().unwrap().clone();
        let all = |_: &str| true;
        let gate: &dyn Fn(&str) -> bool = self.options.may_free.as_deref().unwrap_or(&all);
        let r = free_space_if(&self.root, &self.root, Some(age), now, &map, &keep, gate);
        *self.options.last_free.lock().unwrap() = Some((now, r));
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    /// Chemin du lecteur d'un chemin normalisé de rappel (`\Users\…`).
    fn callback_path(&self, p: PCWSTR) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let s = unsafe { p.to_string() }.ok()?;
        let low = s.to_lowercase();
        let rest = low.strip_prefix(&self.norm_root)?;
        if !(rest.is_empty() || rest.starts_with('\\')) {
            return None;
        }
        let rest = &s[s.len() - rest.len()..];
        let parts: Vec<&str> = rest.split('\\').filter(|x| !x.is_empty()).collect();
        Some(format!("/{}", parts.join("/")))
    }

    fn op(info: &CF_CALLBACK_INFO, ty: CF_OPERATION_TYPE) -> CF_OPERATION_INFO {
        CF_OPERATION_INFO {
            StructSize: std::mem::size_of::<CF_OPERATION_INFO>() as u32,
            Type: ty,
            ConnectionKey: info.ConnectionKey,
            TransferKey: info.TransferKey,
            CorrelationVector: info.CorrelationVector,
            SyncStatus: std::ptr::null(),
            RequestKey: info.RequestKey,
        }
    }

    fn transfer(info: &CF_CALLBACK_INFO, off: u64, data: &[u8], status: NTSTATUS, len: u64) {
        let op = Self::op(info, CF_OPERATION_TYPE_TRANSFER_DATA);
        let mut p = CF_OPERATION_PARAMETERS {
            ParamSize: std::mem::size_of::<CF_OPERATION_PARAMETERS>() as u32,
            Anonymous: CF_OPERATION_PARAMETERS_0 {
                TransferData: CF_OPERATION_PARAMETERS_0_0 {
                    Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                    CompletionStatus: status,
                    Buffer: data.as_ptr() as *const c_void,
                    Offset: off as i64,
                    Length: len as i64,
                },
            },
        };
        let _ = unsafe { CfExecute(&op, &mut p) };
    }

    fn fetch_data(&self, info: &CF_CALLBACK_INFO, p: &CF_CALLBACK_PARAMETERS_0_1) {
        let size = info.FileSize.max(0) as u64;
        let start = (p.RequiredFileOffset.max(0) as u64) & !4095;
        let end = (p.RequiredFileOffset.max(0) as u64 + p.RequiredLength.max(0) as u64)
            .div_ceil(4096)
            .saturating_mul(4096)
            .min(size);
        let Some(path) = self.callback_path(info.NormalizedPath) else {
            Self::transfer(info, start, &[], STATUS_UNSUCCESSFUL, end - start);
            return;
        };
        self.hydrated
            .lock()
            .unwrap()
            .insert(path.clone(), unix_now());
        self.hydrated_dirty
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let offline = self.options.offline.as_ref().is_some_and(|f| f());
        if offline && !self.drive.lock().unwrap().is_local(&path) {
            Self::transfer(info, start, &[], STATUS_UNSUCCESSFUL, end - start);
            return;
        }
        let mut off = start;
        while off < end {
            let len = CHUNK.min(end - off);
            let r = self.drive.lock().unwrap().read(&path, off, len as usize);
            match r {
                Ok(data) if data.len() as u64 == len => {
                    Self::transfer(info, off, &data, STATUS_SUCCESS, len)
                }
                _ => {
                    Self::transfer(info, off, &[], STATUS_UNSUCCESSFUL, end - off);
                    return;
                }
            }
            off += len;
        }
    }

    fn fetch_placeholders(&self, info: &CF_CALLBACK_INFO) {
        let path = self.callback_path(info.NormalizedPath);
        let list = path
            .as_ref()
            .map(|p| self.drive.lock().unwrap().list(p).map(|l| shown(p, l)).map_err(|_| ()))
            .unwrap_or(Err(()));
        let op = Self::op(info, CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS);
        let (status, entries) = match list {
            Ok(l) => (STATUS_SUCCESS, l),
            Err(()) => (STATUS_UNSUCCESSFUL, Vec::new()),
        };
        let dir = path.unwrap_or_default();
        let names: Vec<Vec<u16>> = entries
            .iter()
            .map(|(n, _)| wide(std::ffi::OsStr::new(n)))
            .collect();
        let ids: Vec<Vec<u8>> = entries
            .iter()
            .map(|(n, _)| join(&dir, n).into_bytes())
            .collect();
        let mut infos: Vec<CF_PLACEHOLDER_CREATE_INFO> = entries
            .iter()
            .enumerate()
            .map(|(i, (_, m))| placeholder(&names[i], &ids[i], m))
            .collect();
        let mut p = CF_OPERATION_PARAMETERS {
            ParamSize: std::mem::size_of::<CF_OPERATION_PARAMETERS>() as u32,
            Anonymous: CF_OPERATION_PARAMETERS_0 {
                TransferPlaceholders: CF_OPERATION_PARAMETERS_0_4 {
                    Flags: CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION,
                    CompletionStatus: status,
                    PlaceholderTotalCount: infos.len() as i64,
                    PlaceholderArray: if infos.is_empty() {
                        std::ptr::null_mut()
                    } else {
                        infos.as_mut_ptr()
                    },
                    PlaceholderCount: infos.len() as u32,
                    EntriesProcessed: 0,
                },
            },
        };
        if unsafe { CfExecute(&op, &mut p) }.is_ok() && status == STATUS_SUCCESS {
            self.stale(parent(&dir));
            self.stale(&dir);
            self.populated.lock().unwrap().insert(dir);
        }
    }

    fn ack(info: &CF_CALLBACK_INFO, rename: bool, ok: bool) {
        let status = if ok {
            STATUS_SUCCESS
        } else {
            STATUS_UNSUCCESSFUL
        };
        let ty = if rename {
            CF_OPERATION_TYPE_ACK_RENAME
        } else {
            CF_OPERATION_TYPE_ACK_DELETE
        };
        let op = Self::op(info, ty);
        let mut p = CF_OPERATION_PARAMETERS {
            ParamSize: std::mem::size_of::<CF_OPERATION_PARAMETERS>() as u32,
            Anonymous: if rename {
                CF_OPERATION_PARAMETERS_0 {
                    AckRename: CF_OPERATION_PARAMETERS_0_6 {
                        Flags: CF_OPERATION_ACK_RENAME_FLAG_NONE,
                        CompletionStatus: status,
                    },
                }
            } else {
                CF_OPERATION_PARAMETERS_0 {
                    AckDelete: CF_OPERATION_PARAMETERS_0_7 {
                        Flags: CF_OPERATION_ACK_DELETE_FLAG_NONE,
                        CompletionStatus: status,
                    },
                }
            },
        };
        let _ = unsafe { CfExecute(&op, &mut p) };
    }

    /// Demande de suppression : seulement autorisée. Windows la pose aussi
    /// sur chaque élément d'un dossier mis à la corbeille, avant de le
    /// déplacer, et peut y renoncer : rien n'est retiré du lecteur avant la
    /// fin de l'opération ([`Folder::gone`]).
    fn delete(&self, info: &CF_CALLBACK_INFO) {
        let path = self
            .callback_path(info.NormalizedPath)
            .filter(|p| !self.drive.lock().unwrap().read_only(p));
        let ok = path.is_some();
        if let Some(p) = path {
            self.asked.lock().unwrap().insert(p, Instant::now());
        }
        Self::ack(info, false, ok);
    }

    /// Fin d'une suppression. L'élément peut rester un moment sur le disque,
    /// tant qu'un autre programme (antivirus, indexation) le tient ouvert :
    /// sa disparition est alors constatée par [`Folder::left`].
    fn deleted(&self, path: String) {
        if !matches!(self.gone(&path), Seen::Gone) {
            self.leaving.lock().unwrap().entry(path).or_insert(Some(Instant::now()));
        }
    }

    /// Éléments dont la sortie du dossier est autorisée ou annoncée, mais pas
    /// encore constatée sur le disque.
    fn left(&self) {
        self.asked.lock().unwrap().retain(|_, t| t.elapsed() < ASKED);
        let out: Vec<_> = self.leaving.lock().unwrap().clone().into_iter().collect();
        for (p, since) in out {
            if self.postponed.lock().unwrap().paths.contains(&p) {
                continue;
            }
            let here = matches!(self.gone(&p), Seen::Here);
            if here && since.is_some_and(|t| t.elapsed() > STILL_HERE) {
                self.leaving.lock().unwrap().remove(&p);
            }
        }
    }

    fn postpone(&self, path: &str) {
        self.postponed.lock().unwrap().add(path, Instant::now());
    }

    /// Changements laissés de côté : repris une fois le Nœud joignable.
    fn resume(&self) {
        if self.options.offline.as_ref().is_some_and(|f| f()) {
            return;
        }
        let due = self.postponed.lock().unwrap().due(Instant::now());
        let now = self.now_ms();
        for p in due.iter().filter_map(|p| local_path(&self.root, p)) {
            self.pending.lock().unwrap().touch(&p.to_string_lossy(), now);
        }
    }

    /// Plus rien à attendre sur `path` ni dessous.
    fn settle(&self, path: &str) {
        self.asked.lock().unwrap().retain(|p, _| !under(p, path));
        self.leaving.lock().unwrap().retain(|p, _| !under(p, path));
    }

    /// Éléments de `dir` en train de partir (chemins du lecteur).
    fn going(&self, dir: &str) -> BTreeSet<String> {
        let inside = |p: &&String| p.rfind('/').is_some_and(|i| &p[..i] == dir.trim_end_matches('/'));
        let mut out: BTreeSet<String> = self.asked.lock().unwrap().keys().filter(inside).cloned().collect();
        out.extend(self.leaving.lock().unwrap().keys().filter(inside).cloned());
        let closed = self.closed.lock().unwrap();
        out.extend(closed.moves.deleted.iter().filter(inside).cloned());
        out.extend(closed.moves.renamed.iter().map(|(from, _)| from).filter(inside).cloned());
        out
    }

    /// Élément supprimé ou sorti du dossier : retiré du lecteur avec son
    /// contenu, seulement s'il n'est plus sur le disque (et que le dossier
    /// synchronisé, lui, y est toujours).
    fn gone(&self, path: &str) -> Seen {
        let Some(local) = local_path(&self.root, path).filter(|_| path != "/") else {
            return Seen::Here;
        };
        match seen(&local) {
            Seen::Gone if self.root.is_dir() => {}
            Seen::Gone => return Seen::Unknown,
            s => return s,
        }
        if !crate::keychain::hidden(path) {
            let r = self.drive.lock().unwrap().remove_tree(path);
            match r {
                Ok(()) => (self.on_write)(path, 0),
                Err(e) if unavailable(&e) => {
                    self.postpone(path);
                    return Seen::Unknown;
                }
                Err(_) => {}
            }
        }
        self.forget(path);
        self.settle(path);
        self.stale(parent(path));
        Seen::Gone
    }

    fn rename(&self, info: &CF_CALLBACK_INFO, p: &CF_CALLBACK_PARAMETERS_0_10) {
        let from = self.callback_path(info.NormalizedPath);
        let to = if (p.Flags.0 & CF_CALLBACK_RENAME_FLAG_TARGET_IN_SCOPE.0) != 0 {
            self.callback_path(p.TargetPath)
        } else {
            None
        };
        let ok = match (from, to) {
            (Some(from), Some(to)) if crate::keychain::hidden(&from) || crate::keychain::hidden(&to) => false,
            (Some(from), Some(to)) => {
                let r = self.drive.lock().unwrap().rename_keeping(&from, &to, true);
                match r {
                    Ok(()) => {
                        (self.on_write)(&to, 0);
                        let mut pop = self.populated.lock().unwrap();
                        let moved: Vec<String> = pop
                            .iter()
                            .filter(|d| *d == &from || d.starts_with(&format!("{from}/")))
                            .cloned()
                            .collect();
                        for d in moved {
                            pop.remove(&d);
                            pop.insert(format!("{to}{}", &d[from.len()..]));
                        }
                        drop(pop);
                        let mut known = self.known.lock().unwrap();
                        known.retain(|k, _| !under_exact(k, &to));
                        move_keys(&mut known, &from, &to);
                        drop(known);
                        self.stale(parent(&from));
                        self.stale(parent(&to));
                        true
                    }
                    // Pas encore dans le lecteur (fichier local récent) : la
                    // surveillance l'enregistrera sous son nouveau nom.
                    Err(crate::drive::DriveError::NotFound) => true,
                    Err(_) => false,
                }
            }
            // Sortie du dossier, corbeille comprise : autorisée, retirée du
            // lecteur une fois faite ([`Folder::gone`]). Windows relit
            // d'abord les fichiers libérés pour les déplacer.
            (Some(from), None) => {
                let ok = !self.drive.lock().unwrap().read_only(&from);
                if ok {
                    self.leaving.lock().unwrap().insert(from, None);
                }
                ok
            }
            _ => false,
        };
        Self::ack(info, true, ok);
    }

    fn forget(&self, path: &str) {
        self.populated
            .lock()
            .unwrap()
            .retain(|d| d != path && !d.starts_with(&format!("{path}/")));
    }

    /// Enregistre un élément créé ou modifié localement.
    fn process_local(&self, full: &Path) {
        let Some(path) = drive_path(&self.root, full) else {
            return;
        };
        if path == "/" || crate::keychain::hidden(&path) {
            return;
        }
        self.stale(parent(&path));
        let Ok(meta) = std::fs::metadata(full) else {
            return;
        };
        let Ok(f) = open(full, !meta.is_dir()) else {
            // Fichier tenu par une application : nouvel essai plus tard.
            let now = self.now_ms();
            self.pending
                .lock()
                .unwrap()
                .touch(&full.to_string_lossy(), now);
            return;
        };
        let state = placeholder_state(&f);
        if state == Some(true) {
            return;
        }
        if meta.is_dir() {
            let r = {
                let mut d = self.drive.lock().unwrap();
                match d.stat(&path) {
                    Ok(None) => d.create(&path, true).map(|()| true),
                    r => r.map(|_| false),
                }
            };
            // Pas marqué synchronisé : il passerait pour supprimé ailleurs.
            if r.as_ref().is_err_and(unavailable) {
                self.postpone(&path);
                return;
            }
            let created = r.unwrap_or(false);
            if created {
                (self.on_write)(&path, 0);
                // Dossier arrivé d'un bloc (déplacé, restauré de la
                // corbeille) : Windows ne signale que lui, pas son contenu.
                let now = self.now_ms();
                let mut pending = self.pending.lock().unwrap();
                for e in std::fs::read_dir(full).into_iter().flatten().flatten() {
                    pending.touch(&e.path().to_string_lossy(), now);
                }
            }
            if state.is_none() {
                let id = path.as_bytes();
                let _ = unsafe {
                    CfConvertToPlaceholder(
                        handle(&f),
                        Some(id.as_ptr() as *const c_void),
                        id.len() as u32,
                        CF_CONVERT_FLAG_MARK_IN_SYNC,
                        None,
                        None,
                    )
                };
            }
            self.populated.lock().unwrap().insert(path);
            return;
        }
        let mut content = Vec::new();
        let mut reader = &f;
        if reader.read_to_end(&mut content).is_err() {
            return;
        }
        let before = mtime_s(&meta);
        let r = {
            let mut d = self.drive.lock().unwrap();
            apply_local_file(&mut d, &path, &content).and_then(|c| Ok((c, d.stat(&path)?)))
        };
        let (changed, stored) = match r {
            Ok((changed, Some(stored))) => (changed, stored),
            Err(e) if unavailable(&e) => {
                self.postpone(&path);
                return;
            }
            _ => return,
        };
        if changed {
            (self.on_write)(&path, content.len() as u64);
        }
        let id = path.as_bytes();
        unsafe {
            if state.is_none() {
                let _ = CfConvertToPlaceholder(
                    handle(&f),
                    Some(id.as_ptr() as *const c_void),
                    id.len() as u32,
                    CF_CONVERT_FLAG_MARK_IN_SYNC,
                    None,
                    None,
                );
            }
            // Dates du lecteur, pour que la comparaison distante reste juste.
            let md = metadata(&stored);
            let _ = CfUpdatePlaceholder(
                handle(&f),
                Some(&md),
                None,
                0,
                None,
                CF_UPDATE_FLAG_MARK_IN_SYNC,
                None,
                None,
            );
        }
        // Écrit pendant l'enregistrement : à refaire.
        let after = std::fs::metadata(full).map(|m| m.len()).unwrap_or(0);
        let rewritten = std::fs::metadata(full).map(|m| mtime_s(&m)).unwrap_or(0) > before;
        if after != content.len() as u64 || rewritten {
            unsafe {
                let _ = CfSetInSyncState(
                    handle(&f),
                    CF_IN_SYNC_STATE_NOT_IN_SYNC,
                    CF_SET_IN_SYNC_FLAG_NONE,
                    None,
                );
            }
            let now = self.now_ms();
            self.pending
                .lock()
                .unwrap()
                .touch(&full.to_string_lossy(), now);
        }
    }

    /// Met à jour les fantômes des dossiers ouverts après un changement
    /// distant.
    fn refresh(&self) {
        let mut dirs: Vec<String> = self.populated.lock().unwrap().iter().cloned().collect();
        // « .shared » est toujours suivi : ouvert vide avant
        // l'arrivée d'un partage, Windows ne redemanderait pas son contenu.
        if self.drive.lock().unwrap().shared.is_some()
            && !dirs.iter().any(|d| d == crate::drive::SHARED_DIR)
        {
            dirs.push(crate::drive::SHARED_DIR.to_string());
        }
        for dir in dirs {
            // « .shared » est en lecture seule : rien de local à
            // préserver, une entrée disparue (partage retiré, renommé) part.
            let read_only = dir == crate::drive::SHARED_DIR
                || dir.starts_with(&format!("{}/", crate::drive::SHARED_DIR));
            let Some(local_dir) = local_path(&self.root, &dir) else {
                continue;
            };
            let Ok(rd) = std::fs::read_dir(&local_dir) else {
                continue;
            };
            let local: Vec<LocalEntry> = rd
                .flatten()
                .filter_map(|e| {
                    let m = e.metadata().ok()?;
                    let in_sync = read_only
                        || open(&e.path(), false)
                            .ok()
                            .and_then(|f| placeholder_state(&f))
                            .unwrap_or(false);
                    Some(LocalEntry {
                        name: e.file_name().to_string_lossy().into_owned(),
                        is_dir: m.is_dir(),
                        in_sync,
                        size: m.len(),
                        modified_at: mtime_s(&m),
                    })
                })
                .collect();
            // Dans cet ordre : le disque, les suppressions en cours, puis le
            // lecteur. Un élément que l'utilisateur supprime en même temps est
            // alors absent du lecteur, ou en train de partir : pas recréé.
            let going = self.going(&dir);
            // Trousseau montré par une version antérieure : retiré du disque,
            // gardé dans l'espace ([`Folder::gone`]).
            let remote = match self.drive.lock().unwrap().list(&dir) {
                Ok(l) => shown(&dir, l),
                Err(_) => continue,
            };
            let mut plan = plan_refresh(&remote, &local);
            plan.create.retain(|n| !going.contains(&join(&dir, n)));
            // Renommé pendant que le Connecteur était fermé, pas encore repris.
            {
                let closed = self.closed.lock().unwrap();
                plan.remove.retain(|n| {
                    let p = join(&dir, n);
                    !closed.moves.renamed.iter().any(|(_, to)| under_exact(to, &p))
                });
            }
            if plan != Default::default() {
                self.stale(&dir);
            }
            let meta_of = |n: &str| remote.iter().find(|(x, _)| x == n).map(|(_, m)| *m);
            if !plan.create.is_empty() {
                let names: Vec<Vec<u16>> = plan
                    .create
                    .iter()
                    .map(|n| wide(std::ffi::OsStr::new(n)))
                    .collect();
                let ids: Vec<Vec<u8>> = plan
                    .create
                    .iter()
                    .map(|n| join(&dir, n).into_bytes())
                    .collect();
                let metas: Vec<Meta> = plan.create.iter().filter_map(|n| meta_of(n)).collect();
                if metas.len() == names.len() {
                    let mut infos: Vec<CF_PLACEHOLDER_CREATE_INFO> = (0..names.len())
                        .map(|i| placeholder(&names[i], &ids[i], &metas[i]))
                        .collect();
                    let base = wide(local_dir.as_os_str());
                    let _ = unsafe {
                        CfCreatePlaceholders(
                            PCWSTR(base.as_ptr()),
                            &mut infos,
                            CF_CREATE_FLAG_NONE,
                            None,
                        )
                    };
                }
            }
            for n in &plan.remove {
                let p = local_dir.join(n);
                self.settle(&join(&dir, n));
                let _ = if p.is_dir() {
                    std::fs::remove_dir_all(&p)
                } else {
                    std::fs::remove_file(&p)
                };
            }
            for n in &plan.update {
                let (Some(m), Ok(f)) = (meta_of(n), open(&local_dir.join(n), true)) else {
                    continue;
                };
                let md = metadata(&m);
                let size = std::fs::metadata(local_dir.join(n))
                    .map(|x| x.len())
                    .unwrap_or(0);
                let range = [CF_FILE_RANGE {
                    StartingOffset: 0,
                    Length: size.max(m.size) as i64,
                }];
                let _ = unsafe {
                    CfUpdatePlaceholder(
                        handle(&f),
                        Some(&md),
                        None,
                        0,
                        Some(&range),
                        CF_UPDATE_FLAG_MARK_IN_SYNC | CF_UPDATE_FLAG_DEHYDRATE,
                        None,
                        None,
                    )
                };
            }
        }
    }
}

/// Dossier parent d'un chemin du lecteur.
fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(i) => &path[..i],
    }
}

/// `path` est `top` ou se trouve dessous, à la casse près.
fn under_exact(path: &str, top: &str) -> bool {
    path.strip_prefix(top).is_some_and(|r| r.is_empty() || r.starts_with('/'))
}

/// Suit le renommage de `from` en `to`, contenu compris.
fn move_keys(known: &mut BTreeMap<String, Known>, from: &str, to: &str) {
    let moved: Vec<String> = known.keys().filter(|k| under_exact(k, from)).cloned().collect();
    for k in moved {
        if let Some(v) = known.remove(&k) {
            known.insert(format!("{to}{}", &k[from.len()..]), v);
        }
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir == "/" || dir.is_empty() {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn placeholder(name: &[u16], id: &[u8], m: &Meta) -> CF_PLACEHOLDER_CREATE_INFO {
    CF_PLACEHOLDER_CREATE_INFO {
        RelativeFileName: PCWSTR(name.as_ptr()),
        FsMetadata: metadata(m),
        FileIdentity: id.as_ptr() as *const c_void,
        FileIdentityLength: id.len() as u32,
        Flags: CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
        Result: windows::core::HRESULT(0),
        CreateUsn: 0,
    }
}

// ------------------------------------------------------------- rappels

unsafe fn folder<'a>(info: *const CF_CALLBACK_INFO) -> Option<(&'a Folder, &'a CF_CALLBACK_INFO)> {
    let info = info.as_ref()?;
    let f = (info.CallbackContext as *const Folder).as_ref()?;
    Some((f, info))
}

unsafe extern "system" fn on_fetch_data(
    info: *const CF_CALLBACK_INFO,
    p: *const CF_CALLBACK_PARAMETERS,
) {
    if let (Some((f, info)), Some(p)) = (folder(info), p.as_ref()) {
        f.fetch_data(info, &p.Anonymous.FetchData);
    }
}

unsafe extern "system" fn on_fetch_placeholders(
    info: *const CF_CALLBACK_INFO,
    _: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some((f, info)) = folder(info) {
        f.fetch_placeholders(info);
    }
}

unsafe extern "system" fn on_delete(
    info: *const CF_CALLBACK_INFO,
    _: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some((f, info)) = folder(info) {
        f.delete(info);
    }
}

unsafe extern "system" fn on_rename(
    info: *const CF_CALLBACK_INFO,
    p: *const CF_CALLBACK_PARAMETERS,
) {
    if let (Some((f, info)), Some(p)) = (folder(info), p.as_ref()) {
        f.rename(info, &p.Anonymous.Rename);
    }
}

unsafe extern "system" fn on_deleted(
    info: *const CF_CALLBACK_INFO,
    _: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some((f, info)) = folder(info) {
        if let Some(p) = f.callback_path(info.NormalizedPath) {
            f.deleted(p);
        }
    }
}

// ------------------------------------------------------------ libération d'espace

pub use crate::folder_sync::Freed;

/// Libère la place des fichiers téléchargés et à jour sous `dir` (dossier
/// synchronisé, l'un de ses sous-dossiers, ou un seul fichier) sans les supprimer : ils
/// restent visibles et reviennent à l'ouverture. `older_than_s` : seulement
/// ceux ni ouverts ni modifiés depuis ce délai. Un fichier pas encore
/// envoyé au Nœud n'est jamais touché.
pub fn free_space(
    root: &Path,
    dir: &Path,
    older_than_s: Option<u64>,
    now: u64,
    hydrated: &HashMap<String, u64>,
    keep: &[String],
) -> Freed {
    free_space_if(root, dir, older_than_s, now, hydrated, keep, &|_| true)
}

/// [`free_space`], seulement pour les fichiers que `may_free` accepte
/// (chemin du lecteur) ; les autres sont comptés dans `kept`.
pub fn free_space_if(
    root: &Path,
    dir: &Path,
    older_than_s: Option<u64>,
    now: u64,
    hydrated: &HashMap<String, u64>,
    keep: &[String],
    may_free: &dyn Fn(&str) -> bool,
) -> Freed {
    use std::os::windows::fs::MetadataExt;
    let mut out = Freed::default();
    // Un seul fichier : traité comme le contenu d'un dossier à une entrée.
    let single = dir.is_file().then(|| dir.to_path_buf());
    let mut stack = if single.is_some() { vec![] } else { vec![dir.to_path_buf()] };
    let mut first = single.into_iter();
    loop {
        let batch: Vec<PathBuf> = match first.next() {
            Some(f) => vec![f],
            None => {
                let Some(d) = stack.pop() else { break };
                let Ok(rd) = std::fs::read_dir(&d) else {
                    continue;
                };
                rd.flatten().map(|e| e.path()).collect()
            }
        };
        for p in batch {
            let Ok(m) = std::fs::metadata(&p) else { continue };
            if m.is_dir() {
                stack.push(p);
                continue;
            }
            if m.len() == 0 || m.file_attributes() & (ATTR_RECALL | ATTR_PINNED) != 0 {
                continue;
            }
            // Gardé sur cet appareil : jamais libéré.
            if drive_path(root, &p).is_some_and(|dp| keep.iter().any(|k| under(&dp, k))) {
                continue;
            }
            if let Some(age) = older_than_s {
                let seen = drive_path(root, &p).and_then(|dp| hydrated.get(&dp).copied());
                let last = [m.accessed().ok(), m.modified().ok()]
                    .into_iter()
                    .flatten()
                    .filter_map(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .chain(seen)
                    .max()
                    .unwrap_or(0);
                if now.saturating_sub(last) < age {
                    continue;
                }
            }
            // Seulement un fantôme à jour (contenu déjà chez le Nœud).
            let Ok(f) = open(&p, true) else { continue };
            if placeholder_state(&f) != Some(true) {
                continue;
            }
            // Pas encore dispersé : gardé.
            if !drive_path(root, &p).is_none_or(|dp| may_free(&dp)) {
                out.kept += 1;
                continue;
            }
            let ok =
                unsafe { CfDehydratePlaceholder(handle(&f), 0, -1, CF_DEHYDRATE_FLAG_NONE, None) }
                    .is_ok();
            if ok {
                out.files += 1;
                out.bytes += m.len();
            }
        }
    }
    out
}

// ------------------------------------------------------------ retrait

/// Retire un ancien dossier synchronisé : fantômes à jour supprimés (leur
/// contenu est dans S3m), fichiers non synchronisés rendus ordinaires et
/// conservés, puis dossier désinscrit de Windows. `Ok(false)` : ce n'était
/// pas un dossier synchronisé.
pub fn retire(root: &Path) -> Result<bool, String> {
    let w = wide(root.as_os_str());
    if !registered(root) {
        return Ok(false);
    }
    fn clean(dir: &Path) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                clean(&p);
            }
            let state = open(&p, false).ok().and_then(|f| placeholder_state(&f));
            let gone = match (state, is_dir) {
                (Some(true), false) => std::fs::remove_file(&p).is_ok(),
                (_, true) => std::fs::remove_dir(&p).is_ok(),
                _ => false,
            };
            if !gone && state.is_some() {
                if let Ok(f) = open(&p, true).or_else(|_| open(&p, false)) {
                    let _ = unsafe { CfRevertPlaceholder(handle(&f), CF_REVERT_FLAG_NONE, None) };
                }
            }
        }
    }
    clean(root);
    unsafe { CfUnregisterSyncRoot(PCWSTR(w.as_ptr())) }
        .map_err(|e| format!("désinscription refusée par Windows : {e}"))?;
    let _ = std::fs::remove_dir(root);
    Ok(true)
}

// ------------------------------------------------------------ démarrage

/// Enregistre et connecte le dossier `root`, puis lance la surveillance des
/// modifications locales et distantes. Le dossier reste connecté jusqu'à la
/// fin du processus.
pub fn start(
    root: &Path,
    drive: Arc<Mutex<Drive>>,
    on_write: WriteHook,
) -> Result<Stopper, String> {
    start_with(root, drive, on_write, FolderOptions::default())
}

/// [`start`] avec ses réglages (libération automatique d'espace).
pub fn start_with(
    root: &Path,
    drive: Arc<Mutex<Drive>>,
    on_write: WriteHook,
    options: FolderOptions,
) -> Result<Stopper, String> {
    std::fs::create_dir_all(root).map_err(|e| format!("dossier {} : {e}", root.display()))?;
    let root = std::fs::canonicalize(root).map_err(|e| e.to_string())?;
    // `\\?\C:\…` → `C:\…`.
    let root = PathBuf::from(
        root.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string(),
    );
    let s = root.to_string_lossy().to_string();
    let norm_root = s
        .get(2..)
        .filter(|_| s.as_bytes().get(1) == Some(&b':'))
        .ok_or("le dossier doit être sur un disque local (C:, D:…)")?
        .trim_end_matches('\\')
        .to_lowercase();
    // Relevé du lancement précédent, seulement si c'est bien le même dossier :
    // effacé, déplacé ou recréé, il ne dit rien de ce que l'utilisateur a
    // supprimé.
    let same_folder = registered(&root);
    let known = options
        .state_file
        .as_ref()
        .filter(|_| same_folder)
        .and_then(|f| std::fs::read(f.with_file_name(KNOWN_FILE)).ok())
        .and_then(|b| serde_json::from_slice::<KnownFile>(&b).ok())
        .filter(|k| k.root == root)
        .map(|k| k.items)
        .unwrap_or_default();
    let wroot = wide(root.as_os_str());
    let provider = wide(std::ffi::OsStr::new("S3m"));
    let version = wide(std::ffi::OsStr::new("1"));
    let identity = b"s3m";
    let reg = CF_SYNC_REGISTRATION {
        StructSize: std::mem::size_of::<CF_SYNC_REGISTRATION>() as u32,
        ProviderName: PCWSTR(provider.as_ptr()),
        ProviderVersion: PCWSTR(version.as_ptr()),
        SyncRootIdentity: identity.as_ptr() as *const c_void,
        SyncRootIdentityLength: identity.len() as u32,
        FileIdentity: std::ptr::null(),
        FileIdentityLength: 0,
        ProviderId: windows::core::GUID::from_u128(0x5f3a_6d2e_9b41_4c7a_8e15_3c0d_7a92_b4e1),
    };
    let policies = CF_SYNC_POLICIES {
        StructSize: std::mem::size_of::<CF_SYNC_POLICIES>() as u32,
        Hydration: CF_HYDRATION_POLICY {
            Primary: CF_HYDRATION_POLICY_FULL,
            Modifier: CF_HYDRATION_POLICY_MODIFIER_NONE,
        },
        Population: CF_POPULATION_POLICY {
            Primary: CF_POPULATION_POLICY_FULL,
            Modifier: CF_POPULATION_POLICY_MODIFIER_NONE,
        },
        InSync: CF_INSYNC_POLICY_TRACK_ALL,
        HardLink: CF_HARDLINK_POLICY_NONE,
        PlaceholderManagement: CF_PLACEHOLDER_MANAGEMENT_POLICY_DEFAULT,
    };
    unsafe {
        CfRegisterSyncRoot(
            PCWSTR(wroot.as_ptr()),
            &reg,
            &policies,
            CF_REGISTER_FLAG_UPDATE,
        )
    }
    .map_err(|e| format!("dossier synchronisé refusé par Windows : {e}"))?;

    // Dossiers déjà présents localement (lancement précédent) : ouverts.
    let mut populated = BTreeSet::from(["/".to_string()]);
    let mut stack = vec![root.clone()];
    let mut disk = BTreeMap::new();
    let mut closed = Closed::default();
    // Un dossier illisible n'est pas un dossier vidé.
    let mut readable = true;
    while let Some(d) = stack.pop() {
        let rd = std::fs::read_dir(&d);
        readable &= rd.is_ok();
        if let Ok(rd) = rd {
            for e in rd.flatten() {
                let path = drive_path(&root, &e.path())
                    .filter(|p| !crate::keychain::hidden(p) && !under(p, crate::drive::SHARED_DIR));
                if let Some(p) = path {
                    let f = open(&e.path(), false);
                    readable &= f.is_ok();
                    let info = f.ok().and_then(|f| placeholder_info(&f));
                    disk.insert(p.clone(), info.map_or(0, |(_, id)| id));
                    if !info.is_some_and(|(in_sync, _)| in_sync) {
                        closed.changed.push(p);
                    }
                }
                if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    let p = e.path();
                    if std::fs::read_dir(&p)
                        .map(|mut r| r.next().is_some())
                        .unwrap_or(false)
                    {
                        if let Some(dp) = drive_path(&root, &p) {
                            populated.insert(dp);
                        }
                    }
                    stack.push(p);
                }
            }
        }
    }
    if readable {
        closed.moves = while_closed(&known, &disk);
    }
    // Un dossier avant son contenu.
    closed.changed.sort();
    let populated_dirs = populated.clone();
    let folder: &'static Folder = Box::leak(Box::new(Folder {
        root: root.clone(),
        norm_root,
        drive,
        on_write,
        populated: Mutex::new(populated),
        leaving: Default::default(),
        asked: Default::default(),
        pending: Mutex::new(Debounce::default()),
        postponed: Mutex::new(Postponed::new()),
        stale: Mutex::new(populated_dirs),
        known: Mutex::new(known),
        known_dirty: true.into(),
        closed: Mutex::new(closed),
        started: Instant::now(),
        stopped: Default::default(),
        hydrated: Mutex::new(
            options
                .state_file
                .as_deref()
                .map(load_hydrated)
                .unwrap_or_default(),
        ),
        hydrated_dirty: Default::default(),
        options,
    }));
    let table = [
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_FETCH_DATA,
            Callback: Some(on_fetch_data),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
            Callback: Some(on_fetch_placeholders),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_DELETE,
            Callback: Some(on_delete),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_RENAME,
            Callback: Some(on_rename),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NOTIFY_DELETE_COMPLETION,
            Callback: Some(on_deleted),
        },
        CF_CALLBACK_REGISTRATION {
            Type: CF_CALLBACK_TYPE_NONE,
            Callback: None,
        },
    ];
    let key = unsafe {
        CfConnectSyncRoot(
            PCWSTR(wroot.as_ptr()),
            table.as_ptr(),
            Some(folder as *const Folder as *const c_void),
            CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH,
        )
    }
    .map_err(|e| {
        // ERROR_CLOUD_FILE_… 0x17A : racine déjà connectée par un autre programme.
        if e.code().0 as u32 == 0x8007_017A {
            "ce dossier est déjà utilisé par une autre identité de S3m ou par un autre service de synchronisation : choisissez-en un autre dans « Accès aux fichiers »".to_string()
        } else {
            format!("connexion du dossier synchronisé : {e}")
        }
    })?;

    // La racine n'est pas un fantôme : ses entrées sont fournies ici, puis
    // celles des dossiers ouverts lors d'un lancement précédent.
    // Avant cela, ce qui a changé pendant que le Connecteur était fermé.
    folder.catch_up();
    folder.refresh();
    // Surveillance des modifications locales.
    let watcher = std::thread::spawn(move || watch(folder));
    // Traitement après le temps de calme, et changements distants.
    let worker = std::thread::spawn(move || {
        let mut last_root = folder.drive.lock().unwrap().root_hash();
        let mut last_shared = folder.drive.lock().unwrap().shared_version();
        // Modification faite hors du dossier (Explorateur de S3m, annulation)
        // et pas encore envoyée : dossiers mis à jour une fois le calme
        // revenu, pas à chaque étape d'un import.
        let mut last_revision = folder.drive.lock().unwrap().revision();
        let mut moving: Option<(u64, Instant)> = None;
        let mut last_upkeep = Instant::now();
        let mut last_known = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(500));
            if folder.stopped.load(std::sync::atomic::Ordering::SeqCst) {
                folder.save_hydrated();
                folder.take_stock();
                folder.save_known();
                return;
            }
            // Chaque minute : instants de téléchargement conservés ; chaque
            // heure : libération automatique si elle est réglée.
            if last_upkeep.elapsed() >= Duration::from_secs(60) {
                last_upkeep = Instant::now();
                folder.save_hydrated();
                folder.auto_free();
                // Gardés sur cet appareil : ce qui s'y ajoute est téléchargé.
                let keep = folder.options.keep.lock().unwrap().clone();
                for k in keep {
                    if let Some(p) = local_path(&folder.root, &k) {
                        hydrate_all(&p);
                    }
                }
            }
            folder.resume();
            folder.catch_up();
            folder.left();
            if last_known.elapsed() >= KNOWN_EVERY {
                last_known = Instant::now();
                folder.take_stock();
                folder.save_known();
            }
            let now = folder.now_ms();
            let due = folder.pending.lock().unwrap().due(now);
            for p in due {
                folder.process_local(Path::new(&p));
            }
            let (r, v, rev) = {
                let d = folder.drive.lock().unwrap();
                (d.root_hash(), d.shared_version(), d.revision())
            };
            let settled = if rev == last_revision {
                moving = None;
                false
            } else if moving.is_some_and(|(m, at)| m == rev && at.elapsed() >= Duration::from_secs(2)) {
                true
            } else {
                if moving.is_none_or(|(m, _)| m != rev) {
                    moving = Some((rev, Instant::now()));
                }
                false
            };
            // Nouvelle racine, ou partages reçus changés : dossiers ouverts
            // mis à jour.
            if r != last_root || v != last_shared || settled {
                last_root = r;
                last_shared = v;
                last_revision = rev;
                moving = None;
                folder.refresh();
            }
        }
    });
    let stop: Stopper = Box::new(move || {
        use std::os::windows::io::AsRawHandle;
        folder
            .stopped
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // La surveillance attend un changement : lecture annulée jusqu'à
        // ce que le fil s'arrête.
        while !watcher.is_finished() {
            let _ = unsafe {
                windows::Win32::System::IO::CancelSynchronousIo(HANDLE(watcher.as_raw_handle()))
            };
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = worker.join();
        let _ = unsafe { CfDisconnectSyncRoot(key) };
        // Plus aucun rappel ni fil : la structure (et son lecteur) est libérée.
        drop(unsafe { Box::from_raw(folder as *const Folder as *mut Folder) });
    });
    Ok(stop)
}

fn watch(folder: &'static Folder) {
    let Ok(dir) = std::fs::OpenOptions::new()
        .access_mode(0x1) // FILE_LIST_DIRECTORY
        .share_mode(FILE_SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&folder.root)
    else {
        return;
    };
    let mut buf = vec![0u32; 16_384];
    loop {
        let mut n = 0u32;
        let r = unsafe {
            ReadDirectoryChangesW(
                handle(&dir),
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 4) as u32,
                true,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE,
                Some(&mut n),
                None,
                None,
            )
        };
        if folder.stopped.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        if r.is_err() {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let now = folder.now_ms();
        if n == 0 {
            // Trop de changements à la fois : relevé à refaire partout.
            let all = folder.populated.lock().unwrap().clone();
            folder.stale.lock().unwrap().extend(all);
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, n as usize) };
        let mut off = 0usize;
        while off + 12 <= bytes.len() {
            let next = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
            let len = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap()) as usize;
            let name: Vec<u16> = bytes[off + 12..(off + 12 + len).min(bytes.len())]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let rel = String::from_utf16_lossy(&name);
            let full = folder.root.join(rel);
            if let Some(p) = drive_path(&folder.root, &full) {
                folder.stale(parent(&p));
            }
            folder
                .pending
                .lock()
                .unwrap()
                .touch(&full.to_string_lossy(), now);
            if next == 0 {
                break;
            }
            off += next;
        }
    }
}

/// Retire l'enregistrement du dossier synchronisé `root` (changement
/// d'emplacement, tests). Les fichiers locaux restent en place.
pub fn unregister(root: &Path) -> Result<(), String> {
    let w = wide(root.as_os_str());
    unsafe { CfUnregisterSyncRoot(PCWSTR(w.as_ptr())) }.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reprises de plus en plus espacées pendant une panne, puis de nouveau
    /// rapides.
    #[test]
    fn postponed_changes_are_retried_less_and_less_often() {
        let s = Duration::from_secs;
        let t = Instant::now();
        let mut p = Postponed { since: t, ..Postponed::new() };
        let mut at = t;
        for wait in [5, 10, 20, 40, 80, 160, 300, 300] {
            p.add("/a", at);
            p.add("/b", at + s(1));
            assert!(p.due(at + s(wait - 1)).is_empty());
            assert_eq!(p.due(at + s(wait)).len(), 2);
            at += s(wait + 3);
        }
        p.add("/a", at + s(3_600));
        assert_eq!(p.due(at + s(3_605)).len(), 1);
    }

    #[test]
    fn local_paths_never_leave_the_synced_folder() {
        let root = Path::new(r"D:\S3m");
        assert_eq!(local_path(root, "/a/b.txt"), Some(root.join("a").join("b.txt")));
        assert_eq!(local_path(root, "/"), Some(root.to_path_buf()));
        for p in ["/..", "/a/../b", "/a/..\\b", "/C:b", "/C:", "/a:flux", "/... ", "/.. ", "/quoi ?"] {
            assert_eq!(local_path(root, p), None, "{p}");
        }
        for n in ["..a", "a..b", ".bashrc", "fin.", "con.txt", "été (1).md"] {
            assert!(local_name(n), "{n}");
        }
    }
}
