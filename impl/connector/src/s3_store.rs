//! Objets S3 rangés dans l'espace — id `protocols.api-s3`.
//! Réf. spec : docs/04-protocols/api-s3.md. Correspondance clé ↔ fichier,
//! listage, métadonnées gardées sur l'appareil, envois en plusieurs parties.
//! Rien ici ne connaît HTTP ni les signatures ([`crate::s3_api`]).

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::drive::{Drive, DriveError, Meta};

/// Dossier de l'espace que l'API présente.
pub const ROOT: &str = "/S3";
/// Longueur maximale d'un nom de fichier (octets).
const NAME_MAX: usize = 255;
/// Taille minimale d'une partie, sauf la dernière (règle S3).
pub const PART_MIN: u64 = 5 << 20;
/// Envoi en plusieurs parties abandonné : effacé après ce délai.
pub const UPLOAD_TTL_S: u64 = 7 * 86_400;
const LOG: &str = "objets.jsonl";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("no such bucket")]
    NoBucket,
    #[error("no such key")]
    NoKey,
    #[error("no such multipart upload")]
    NoUpload,
    #[error("this bucket already exists")]
    BucketExists,
    #[error("this bucket points to a folder of S3m: remove it from the S3 API page")]
    Linked,
    #[error("the bucket is not empty")]
    BucketNotEmpty,
    #[error("key refused: {0}")]
    BadKey(&'static str),
    #[error("precondition failed")]
    Precondition,
    #[error("part missing or different")]
    BadPart,
    #[error("parts out of order")]
    PartOrder,
    #[error("part smaller than 5 MiB")]
    PartTooSmall,
    /// Le détail reste sur l'appareil : le logiciel réessaiera.
    #[error("content not readable right now, retry later")]
    Unavailable(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl From<DriveError> for StoreError {
    fn from(e: DriveError) -> Self {
        match e {
            DriveError::NotFound => StoreError::NoKey,
            DriveError::NotADirectory | DriveError::IsADirectory => {
                StoreError::BadKey("an object and a folder cannot have the same name")
            }
            DriveError::Io(e) => StoreError::Io(e),
            e => StoreError::Unavailable(e.to_string()),
        }
    }
}

type R<T> = Result<T, StoreError>;

/// Ce que l'espace ne garde pas : ETag, type, métadonnées.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attrs {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub etag: String,
    /// En-têtes rendus tels quels (`content-type`, `cache-control`…).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// `x-amz-meta-*`, sans le préfixe.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub meta: BTreeMap<String, String>,
}

impl Attrs {
    /// Date imposée par le logiciel (`x-amz-meta-mtime`, secondes).
    fn mtime(&self) -> Option<u64> {
        let t: f64 = self.meta.get("mtime")?.parse().ok()?;
        (t.is_finite() && (0.0..253_402_300_800.0).contains(&t)).then_some(t as u64)
    }
}

/// Objet présenté.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    pub key: String,
    pub size: u64,
    pub modified: u64,
    pub attrs: Attrs,
}

/// Condition d'écriture (`If-Match`, `If-None-Match`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    Absent,
    Present,
    Etag(String),
}

// ------------------------------------------------------------ métadonnées

#[derive(Serialize, Deserialize)]
struct Line {
    p: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s: Option<u64>,
    #[serde(default)]
    m: u64,
    #[serde(default)]
    a: Attrs,
}

/// Journal des attributs : une ligne par changement, réécrit quand les lignes
/// périmées dominent.
struct AttrLog {
    path: PathBuf,
    map: HashMap<String, (u64, u64, Attrs)>,
    lines: usize,
}

impl AttrLog {
    fn load(path: PathBuf) -> Self {
        let mut l = AttrLog { path, map: HashMap::new(), lines: 0 };
        for t in std::fs::read_to_string(&l.path).unwrap_or_default().lines() {
            l.lines += 1;
            // Dernière ligne coupée par un arrêt brutal : ignorée.
            let Ok(x) = serde_json::from_str::<Line>(t) else { continue };
            match x.s {
                Some(s) => l.map.insert(x.p, (s, x.m, x.a)),
                None => l.map.remove(&x.p),
            };
        }
        l
    }

    fn append(&mut self, l: &Line) -> std::io::Result<()> {
        let mut t = serde_json::to_vec(l).expect("sérialisable");
        // Saut de ligne devant : sépare d'une éventuelle ligne coupée.
        t.insert(0, b'\n');
        std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?.write_all(&t)?;
        self.lines += 1;
        if self.lines > 2 * self.map.len() + 1000 {
            self.compact()?;
        }
        Ok(())
    }

    fn compact(&mut self) -> std::io::Result<()> {
        let mut out = Vec::new();
        for (p, (s, m, a)) in &self.map {
            out.extend(serde_json::to_vec(&Line { p: p.clone(), s: Some(*s), m: *m, a: a.clone() }).expect("sérialisable"));
            out.push(b'\n');
        }
        s3m_protocol::vault::write_private(&self.path, &out)?;
        self.lines = self.map.len();
        Ok(())
    }

    fn set(&mut self, path: &str, m: &Meta, a: Attrs) -> std::io::Result<()> {
        self.map.insert(path.into(), (m.size, m.modified_at, a.clone()));
        self.append(&Line { p: path.into(), s: Some(m.size), m: m.modified_at, a })
    }

    fn forget(&mut self, path: &str) -> std::io::Result<()> {
        if self.map.remove(path).is_none() {
            return Ok(());
        }
        self.append(&Line { p: path.into(), s: None, m: 0, a: Attrs::default() })
    }

    /// Attributs gardés s'ils décrivent bien le fichier actuel, sinon déduits.
    fn of(&self, path: &str, m: &Meta) -> Attrs {
        if let Some((_, _, a)) = self.map.get(path).filter(|(s, t, _)| (*s, *t) == (m.size, m.modified_at)) {
            return a.clone();
        }
        let h = s3m_core::symmetric_suite::hash_sha256(format!("s3-etag\0{path}\0{}\0{}", m.size, m.modified_at).as_bytes());
        Attrs {
            etag: format!("{}-1", hex::encode(&h[..16])),
            headers: BTreeMap::new(),
            meta: BTreeMap::from([("mtime".to_string(), m.modified_at.to_string())]),
        }
    }
}

// ----------------------------------------------------------------- listage

#[derive(Debug, Clone, Default)]
pub struct Query {
    pub prefix: String,
    pub delimiter: Option<String>,
    /// Reprend après cette clé (ou ce préfixe commun).
    pub after: String,
    pub max: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    pub objects: Vec<Object>,
    pub prefixes: Vec<String>,
    /// Dernier élément rendu, s'il en reste d'autres.
    pub next: Option<String>,
}

struct Walk<'a> {
    d: &'a mut Drive,
    log: &'a AttrLog,
    bucket: String,
    q: &'a Query,
    page: Page,
    last: String,
}

impl Walk<'_> {
    fn full(&self) -> bool {
        self.page.objects.len() + self.page.prefixes.len() >= self.q.max
    }

    /// Propose un objet ; rend `false` si la page est pleine.
    fn offer(&mut self, key: String, m: &Meta) -> bool {
        let q = self.q;
        if !key.starts_with(&q.prefix) || key <= q.after {
            return true;
        }
        let group = q.delimiter.as_deref().filter(|x| !x.is_empty()).and_then(|x| {
            let at = key[q.prefix.len()..].find(x)?;
            Some(key[..q.prefix.len() + at + x.len()].to_string())
        });
        if let Some(g) = &group {
            if *g <= q.after || self.page.prefixes.last() == Some(g) {
                return true;
            }
        }
        if self.full() {
            self.page.next = Some(self.last.clone());
            return false;
        }
        match group {
            Some(g) => {
                self.last.clone_from(&g);
                self.page.prefixes.push(g);
            }
            None => {
                let attrs = self.log.of(&format!("{}/{key}", self.bucket), m);
                self.last.clone_from(&key);
                self.page.objects.push(Object { key, size: m.size, modified: m.modified_at, attrs });
            }
        }
        true
    }

    /// Parcourt `at` (clé d'un dossier, terminée par `/`, ou vide).
    fn dir(&mut self, at: &str, meta: Option<&Meta>) -> R<bool> {
        let mut list: Vec<(String, Meta)> = self
            .d
            .list(&format!("{}/{at}", self.bucket))?
            .into_iter()
            .map(|(n, m)| (if m.is_dir { format!("{at}{n}/") } else { format!("{at}{n}") }, m))
            .collect();
        // Ordre des octets de la clé entière : un dossier se compare avec
        // sa barre finale (`a-b` avant `a/x`).
        list.sort_by(|a, b| a.0.cmp(&b.0));
        if let (true, Some(m)) = (list.is_empty(), meta) {
            // Dossier vide : objet `at`.
            return Ok(self.offer(at.to_string(), &Meta { size: 0, ..*m }));
        }
        for (key, m) in list {
            if !m.is_dir {
                if !self.offer(key, &m) {
                    return Ok(false);
                }
                continue;
            }
            let q = self.q;
            // Rien d'utile dessous : hors du préfixe, ou déjà rendu.
            if !(key.starts_with(&q.prefix) || q.prefix.starts_with(&key)) || (key < q.after && !q.after.starts_with(&key)) {
                continue;
            }
            // Regroupé par `/` : inutile de descendre.
            if q.delimiter.as_deref() == Some("/") && key.len() > q.prefix.len() {
                if !self.offer(key, &m) {
                    return Ok(false);
                }
                continue;
            }
            if !self.dir(&key, Some(&m))? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

// ---------------------------------------------------------------- stockage

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Upload {
    pub bucket: String,
    pub key: String,
    pub attrs: Attrs,
    pub created: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub number: u32,
    pub size: u64,
    pub etag: String,
}

/// Modification à signaler à la synchronisation : `(chemin, taille)`.
pub type Noted = Box<dyn Fn(&str, u64) + Send + Sync>;

/// Bucket posé sur un dossier de l'espace, où qu'il soit.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub bucket: String,
    pub dossier: String,
    /// Création du dossier : un autre dossier mis à sa place n'est pas servi.
    pub cree: u64,
}

/// Bucket, ou dossier de `/S3` qui ne peut pas en être un.
#[derive(Clone, Debug, PartialEq)]
pub struct Folder {
    pub name: String,
    pub path: String,
    pub linked: bool,
    pub state: FolderState,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum FolderState {
    Usable,
    BadName,
    /// Dossier de `/S3` du même nom qu'un bucket relié, qui l'emporte.
    Hidden,
    Missing,
}

pub struct Store {
    links: std::sync::RwLock<Vec<Link>>,
    drive: Arc<Mutex<Drive>>,
    dir: PathBuf,
    log: Mutex<AttrLog>,
    noted: Noted,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// Nom de fichier admis pour un segment de clé.
fn segment(s: &str) -> R<()> {
    match s {
        "" => Err(StoreError::BadKey("empty segment")),
        "." | ".." => Err(StoreError::BadKey("\".\" and \"..\" are not allowed")),
        _ if s.len() > NAME_MAX => Err(StoreError::BadKey("a segment is longer than 255 bytes")),
        _ if s.contains('\0') => Err(StoreError::BadKey("null character")),
        _ => Ok(()),
    }
}

/// Chemin d'une clé sous le dossier `base` ; `true` si elle désigne un dossier.
fn path_of(base: &str, key: &str) -> R<(String, bool)> {
    let (k, dir) = key.strip_suffix('/').map_or((key, false), |k| (k, true));
    k.split('/').try_for_each(segment)?;
    Ok((format!("{base}/{k}"), dir))
}

/// Nom de bucket présenté (règles S3).
pub fn bucket_name(n: &str) -> bool {
    (3..=63).contains(&n.len())
        && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && n.starts_with(|c: char| c.is_ascii_alphanumeric())
        && n.ends_with(|c: char| c.is_ascii_alphanumeric())
        && !n.contains("..")
        && n.parse::<std::net::Ipv4Addr>().is_err()
}

fn is_dir(d: &mut Drive, p: &str) -> R<bool> {
    Ok(d.stat(p)?.is_some_and(|m| m.is_dir))
}

/// Le dossier relié est-il toujours celui choisi par l'utilisateur ?
fn alive(d: &mut Drive, l: &Link) -> R<bool> {
    Ok(d.stat(&l.dossier)?.is_some_and(|m| m.is_dir && m.created_at == l.cree))
}

/// Crée les dossiers manquants jusqu'à `p` compris.
fn make_dirs(d: &mut Drive, p: &str) -> R<()> {
    let mut at = String::new();
    for s in p.split('/').filter(|s| !s.is_empty()) {
        at = format!("{at}/{s}");
        match d.stat(&at)? {
            Some(m) if m.is_dir => {}
            Some(_) => return Err(DriveError::NotADirectory.into()),
            None => d.create(&at, true)?,
        }
    }
    Ok(())
}

/// Retire les dossiers vides au-dessus de `p`, sans toucher au bucket.
fn prune(d: &mut Drive, top: &str, p: &str) -> R<()> {
    let mut at = p;
    while let Some((up, _)) = at.rsplit_once('/') {
        if up.len() <= top.len() || !d.list(up)?.is_empty() {
            break;
        }
        d.remove(up)?;
        at = up;
    }
    Ok(())
}

fn hold(cond: &[Condition], now: Option<&str>) -> R<()> {
    let ok = cond.iter().all(|c| match c {
        Condition::Absent => now.is_none(),
        Condition::Present => now.is_some(),
        Condition::Etag(e) => now == Some(e.as_str()),
    });
    if ok { Ok(()) } else { Err(StoreError::Precondition) }
}

fn random_name() -> R<String> {
    let mut b = [0u8; 16];
    getrandom::getrandom(&mut b).map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    Ok(hex::encode(b))
}

impl Store {
    /// `dir` : dossier de travail de l'API, sur l'appareil.
    pub fn open(drive: Arc<Mutex<Drive>>, dir: PathBuf, noted: Noted, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> std::io::Result<Self> {
        s3m_protocol::vault::private_dir(&dir)?;
        s3m_protocol::vault::private_dir(&dir.join("envois"))?;
        // Corps reçus à moitié lors du dernier arrêt.
        let recv = dir.join("recus");
        let _ = std::fs::remove_dir_all(&recv);
        s3m_protocol::vault::private_dir(&recv)?;
        let log = Mutex::new(AttrLog::load(dir.join(LOG)));
        let s = Store { links: Default::default(), drive, dir, log, noted, clock };
        s.expire();
        Ok(s)
    }

    /// Fichier d'attente neuf pour un corps en cours de réception.
    pub fn staging(&self) -> R<PathBuf> {
        Ok(self.dir.join("recus").join(random_name()?))
    }

    /// Octets qui attendent d'être envoyés au Nœud.
    pub fn pending(&self) -> u64 {
        self.drive.lock().unwrap().pending_bytes()
    }

    pub fn set_links(&self, l: Vec<Link>) {
        *self.links.write().unwrap() = l;
    }

    fn link(&self, bucket: &str) -> Option<Link> {
        self.links.read().unwrap().iter().find(|l| l.bucket == bucket).cloned()
    }

    /// Dossier d'un bucket existant.
    fn base(&self, d: &mut Drive, bucket: &str) -> R<String> {
        segment(bucket)?;
        let (p, ok) = match self.link(bucket) {
            Some(l) => (l.dossier.clone(), alive(d, &l)?),
            None => {
                let p = format!("{ROOT}/{bucket}");
                let ok = is_dir(d, &p)?;
                (p, ok)
            }
        };
        if ok { Ok(p) } else { Err(StoreError::NoBucket) }
    }

    pub fn buckets(&self) -> R<Vec<(String, u64)>> {
        let l = self.folders()?;
        let mut d = self.drive.lock().unwrap();
        l.into_iter()
            .filter(|f| f.state == FolderState::Usable)
            .map(|f| Ok((f.name, d.stat(&f.path)?.map_or(0, |m| m.created_at))))
            .collect()
    }

    /// Buckets, reliés ou non, et dossiers de `/S3` ignorés.
    pub fn folders(&self) -> R<Vec<Folder>> {
        let links = self.links.read().unwrap().clone();
        let mut d = self.drive.lock().unwrap();
        let mut out = Vec::new();
        for l in &links {
            let state = if alive(&mut d, l)? { FolderState::Usable } else { FolderState::Missing };
            out.push(Folder { name: l.bucket.clone(), path: l.dossier.clone(), linked: true, state });
        }
        if is_dir(&mut d, ROOT)? {
            for (n, _) in d.list(ROOT)?.into_iter().filter(|(_, m)| m.is_dir) {
                let state = if !bucket_name(&n) {
                    FolderState::BadName
                } else if links.iter().any(|l| l.bucket == n) {
                    FolderState::Hidden
                } else {
                    FolderState::Usable
                };
                out.push(Folder { path: format!("{ROOT}/{n}"), name: n, linked: false, state });
            }
        }
        out.sort_by(|a, b| (&a.name, !a.linked).cmp(&(&b.name, !b.linked)));
        Ok(out)
    }

    pub fn bucket_exists(&self, bucket: &str) -> R<()> {
        self.base(&mut self.drive.lock().unwrap(), bucket).map(|_| ())
    }

    pub fn create_bucket(&self, bucket: &str) -> R<()> {
        if !bucket_name(bucket) {
            return Err(StoreError::BadKey("invalid bucket name"));
        }
        let p = format!("{ROOT}/{bucket}");
        let mut d = self.drive.lock().unwrap();
        if self.link(bucket).is_some() || d.stat(&p)?.is_some() {
            return Err(StoreError::BucketExists);
        }
        make_dirs(&mut d, &p)?;
        drop(d);
        (self.noted)(&p, 0);
        Ok(())
    }

    pub fn delete_bucket(&self, bucket: &str) -> R<()> {
        if self.link(bucket).is_some() {
            return Err(StoreError::Linked);
        }
        let mut d = self.drive.lock().unwrap();
        let p = self.base(&mut d, bucket)?;
        if !d.list(&p)?.is_empty() {
            return Err(StoreError::BucketNotEmpty);
        }
        d.remove(&p)?;
        drop(d);
        (self.noted)(&p, 0);
        Ok(())
    }

    fn find(&self, d: &mut Drive, bucket: &str, key: &str) -> R<(String, Object)> {
        let (p, dir) = path_of(&self.base(d, bucket)?, key)?;
        let m = match d.stat(&p) {
            Ok(Some(m)) if m.is_dir == dir => m,
            Ok(_) | Err(DriveError::NotADirectory) => return Err(StoreError::NoKey),
            Err(e) => return Err(e.into()),
        };
        let m = if dir { Meta { size: 0, ..m } } else { m };
        let attrs = self.log.lock().unwrap().of(&p, &m);
        Ok((p, Object { key: key.into(), size: m.size, modified: m.modified_at, attrs }))
    }

    pub fn head(&self, bucket: &str, key: &str) -> R<Object> {
        Ok(self.find(&mut self.drive.lock().unwrap(), bucket, key)?.1)
    }

    /// Lit `len` octets de l'objet `was` ; remplacé entre-temps : erreur,
    /// jamais un mélange de deux contenus.
    pub fn read(&self, bucket: &str, was: &Object, offset: u64, len: usize) -> R<Vec<u8>> {
        let mut d = self.drive.lock().unwrap();
        let (p, o) = self.find(&mut d, bucket, &was.key)?;
        if o != *was {
            return Err(StoreError::Unavailable("object replaced while being read".into()));
        }
        let b = d.read(&p, offset, len).map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if b.len() != len {
            return Err(StoreError::Unavailable("short read".into()));
        }
        Ok(b)
    }

    /// Donne au fichier reçu `src` la place de l'objet, d'un coup.
    pub fn place(&self, bucket: &str, key: &str, src: &Path, attrs: Attrs, cond: &[Condition]) -> R<Object> {
        let mut d = self.drive.lock().unwrap();
        let (p, dir) = path_of(&self.base(&mut d, bucket)?, key)?;
        let old = match self.find(&mut d, bucket, key) {
            Ok((_, o)) => Some(o),
            Err(StoreError::NoKey) => None,
            Err(e) => return Err(e),
        };
        hold(cond, old.as_ref().map(|o| o.attrs.etag.as_str()))?;
        if dir {
            if std::fs::metadata(src)?.len() > 0 {
                return Err(StoreError::BadKey("a key ending with \"/\" is a folder and has no content"));
            }
            make_dirs(&mut d, &p)?;
            let _ = std::fs::remove_file(src);
        } else {
            make_dirs(&mut d, p.rsplit_once('/').map_or("", |x| x.0))?;
            d.place_file(&p, src, attrs.mtime())?;
        }
        let m = d.stat(&p)?.ok_or(StoreError::NoKey)?;
        let m = if dir { Meta { size: 0, ..m } } else { m };
        self.log.lock().unwrap().set(&p, &m, attrs.clone())?;
        drop(d);
        (self.noted)(&p, m.size);
        Ok(Object { key: key.into(), size: m.size, modified: m.modified_at, attrs })
    }

    /// Remplace les seuls attributs d'un objet (copie sur lui-même).
    pub fn set_attrs(&self, bucket: &str, key: &str, mut attrs: Attrs) -> R<Object> {
        let mut d = self.drive.lock().unwrap();
        let (p, old) = self.find(&mut d, bucket, key)?;
        attrs.etag = old.attrs.etag;
        if let Some(t) = attrs.mtime().filter(|_| !key.ends_with('/')) {
            d.set_attributes(&p, None, Some(t))?;
        }
        let modified = d.stat(&p)?.ok_or(StoreError::NoKey)?.modified_at;
        let m = Meta { is_dir: false, size: old.size, created_at: 0, modified_at: modified };
        self.log.lock().unwrap().set(&p, &m, attrs.clone())?;
        drop(d);
        (self.noted)(&p, 0);
        Ok(Object { key: key.into(), size: old.size, modified, attrs })
    }

    /// Supprime l'objet ; absent : rien à faire.
    pub fn delete(&self, bucket: &str, key: &str) -> R<()> {
        let mut d = self.drive.lock().unwrap();
        let p = match self.find(&mut d, bucket, key) {
            Ok((p, _)) => p,
            Err(StoreError::NoKey | StoreError::BadKey(_)) => return Ok(()),
            Err(e) => return Err(e),
        };
        // Dossier non vide : `a/` n'est pas un objet, ses fichiers restent.
        if key.ends_with('/') && !d.list(&p)?.is_empty() {
            return Ok(());
        }
        d.remove(&p)?;
        let top = self.base(&mut d, bucket)?;
        prune(&mut d, &top, &p)?;
        self.log.lock().unwrap().forget(&p)?;
        drop(d);
        (self.noted)(&p, 0);
        Ok(())
    }

    pub fn list(&self, bucket: &str, q: &Query) -> R<Page> {
        let mut d = self.drive.lock().unwrap();
        let base = self.base(&mut d, bucket)?;
        if q.max == 0 {
            return Ok(Page::default());
        }
        let log = self.log.lock().unwrap();
        let mut w = Walk { d: &mut d, log: &log, bucket: base, q, page: Page::default(), last: String::new() };
        w.dir("", None)?;
        Ok(w.page)
    }

    // ------------------------------------------------ plusieurs parties

    fn upload_dir(&self, id: &str) -> R<PathBuf> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(StoreError::NoUpload);
        }
        Ok(self.dir.join("envois").join(id))
    }

    pub fn upload(&self, bucket: &str, key: &str, id: &str) -> R<Upload> {
        let b = std::fs::read(self.upload_dir(id)?.join("envoi.json")).map_err(|_| StoreError::NoUpload)?;
        let u: Upload = serde_json::from_slice(&b).map_err(|_| StoreError::NoUpload)?;
        if u.bucket == bucket && u.key == key { Ok(u) } else { Err(StoreError::NoUpload) }
    }

    pub fn start_upload(&self, bucket: &str, key: &str, attrs: Attrs) -> R<String> {
        self.bucket_exists(bucket)?;
        if path_of(bucket, key)?.1 {
            return Err(StoreError::BadKey("a key ending with \"/\" is a folder and has no content"));
        }
        self.expire();
        let id = random_name()?;
        let dir = self.upload_dir(&id)?;
        s3m_protocol::vault::private_dir(&dir)?;
        let u = Upload { bucket: bucket.into(), key: key.into(), attrs, created: (self.clock)() };
        std::fs::write(dir.join("envoi.json"), serde_json::to_vec(&u).expect("sérialisable"))?;
        Ok(id)
    }

    /// Range la partie `n` ; renvoyée, elle remplace la précédente. Son ETag
    /// est dans son nom : contenu et ETag changent ensemble.
    pub fn put_part(&self, bucket: &str, key: &str, id: &str, n: u32, src: &Path, etag: &str) -> R<()> {
        self.upload(bucket, key, id)?;
        let dir = self.upload_dir(id)?;
        let to = dir.join(format!("{n:05}-{etag}"));
        std::fs::rename(src, &to)?;
        for (x, p) in part_files(&dir)? {
            if x.number == n && p != to {
                let _ = std::fs::remove_file(p);
            }
        }
        Ok(())
    }

    pub fn parts(&self, bucket: &str, key: &str, id: &str) -> R<Vec<Part>> {
        self.upload(bucket, key, id)?;
        Ok(part_files(&self.upload_dir(id)?)?.into_iter().map(|(p, _)| p).collect())
    }

    /// Assemble les parties `(numéro, ETag)` puis place l'objet.
    pub fn finish_upload(&self, bucket: &str, key: &str, id: &str, wanted: &[(u32, String)], cond: &[Condition]) -> R<Object> {
        let u = self.upload(bucket, key, id)?;
        let dir = self.upload_dir(id)?;
        let have = part_files(&dir)?;
        if wanted.is_empty() {
            return Err(StoreError::BadPart);
        }
        if wanted.windows(2).any(|w| w[0].0 >= w[1].0) {
            return Err(StoreError::PartOrder);
        }
        let mut files = Vec::new();
        let mut sums = Vec::new();
        for (i, (n, etag)) in wanted.iter().enumerate() {
            let (p, f) = have.iter().find(|(p, _)| p.number == *n && p.etag == *etag).ok_or(StoreError::BadPart)?;
            if i + 1 < wanted.len() && p.size < PART_MIN {
                return Err(StoreError::PartTooSmall);
            }
            sums.extend(hex::decode(&p.etag).map_err(|_| StoreError::BadPart)?);
            files.push(f);
        }
        let all = self.staging()?;
        let joined = (|| {
            let mut out = std::fs::File::create(&all)?;
            for f in files {
                std::io::copy(&mut std::fs::File::open(f)?, &mut out)?;
            }
            out.sync_all()
        })();
        let etag = format!("{}-{}", md5_hex(&sums), wanted.len());
        let r = joined.map_err(StoreError::from).and_then(|()| self.place(bucket, key, &all, Attrs { etag, ..u.attrs }, cond));
        let _ = std::fs::remove_file(&all);
        if r.is_ok() {
            let _ = std::fs::remove_dir_all(dir);
        }
        r
    }

    pub fn abort_upload(&self, bucket: &str, key: &str, id: &str) -> R<()> {
        self.upload(bucket, key, id)?;
        std::fs::remove_dir_all(self.upload_dir(id)?)?;
        Ok(())
    }

    /// Envois en cours du bucket : `(identifiant, envoi)`.
    pub fn uploads(&self, bucket: &str) -> R<Vec<(String, Upload)>> {
        self.bucket_exists(bucket)?;
        let mut l: Vec<_> = self.all_uploads().into_iter().filter(|(_, u)| u.bucket == bucket).collect();
        l.sort_by(|a, b| (&a.1.key, &a.0).cmp(&(&b.1.key, &b.0)));
        Ok(l)
    }

    fn all_uploads(&self) -> Vec<(String, Upload)> {
        let Ok(l) = std::fs::read_dir(self.dir.join("envois")) else { return vec![] };
        l.flatten()
            .filter_map(|e| {
                let u = serde_json::from_slice(&std::fs::read(e.path().join("envoi.json")).ok()?).ok()?;
                Some((e.file_name().into_string().ok()?, u))
            })
            .collect()
    }

    /// Efface les envois abandonnés ([`UPLOAD_TTL_S`]).
    pub fn expire(&self) {
        let now = (self.clock)();
        for (id, u) in self.all_uploads() {
            if u.created.saturating_add(UPLOAD_TTL_S) < now {
                let _ = std::fs::remove_dir_all(self.dir.join("envois").join(id));
            }
        }
    }
}

fn part_files(dir: &Path) -> R<Vec<(Part, PathBuf)>> {
    let mut l = Vec::new();
    for e in std::fs::read_dir(dir)?.flatten() {
        let name = e.file_name().into_string().unwrap_or_default();
        let Some((n, etag)) = name.split_once('-') else { continue };
        let Ok(number) = n.parse() else { continue };
        l.push((Part { number, size: e.metadata()?.len(), etag: etag.into() }, e.path()));
    }
    l.sort_by_key(|(p, _)| p.number);
    Ok(l)
}

pub fn md5_hex(b: &[u8]) -> String {
    use s3s::crypto::Checksum;
    let mut h = s3s::crypto::Md5::new();
    h.update(b);
    hex::encode(h.finalize())
}
