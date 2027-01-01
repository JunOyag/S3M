//! API compatible S3 — id `protocols.api-s3`.
//! Réf. spec : docs/04-protocols/api-s3.md. Serveur HTTP sur la boucle
//! locale, HTTPS pour les autres machines si l'utilisateur l'autorise
//! ([`crate::s3_tls`]), clés d'accès, opérations S3 traduites vers
//! [`crate::s3_store`].
//! Protocole, XML et signatures : bibliothèque `s3s`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use futures::StreamExt;
use s3s::auth::{S3Auth, SecretKey};
use s3s::checksum::ChecksumHasher;
use s3s::crypto::Checksum as _;
use s3s::dto::*;
use s3s::service::S3ServiceBuilder;
use s3s::{s3_error, S3Error, S3ErrorCode, S3Request, S3Response, S3Result, S3};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

use crate::daemon::Shared;
use crate::s3_store::{bucket_name, md5_hex, Attrs, Condition, Folder, FolderState, Link, Object as Stored, Query, Store, StoreError};
use crate::s3_tls::{self, Accepted, Authority, Remote};

pub const DEFAULT_PORT: u16 = 8780;
/// Clés d'accès au plus.
pub const MAX_KEYS: usize = 10;
const DAY: u64 = 86_400;
/// Durée de validité au plus, en jours.
const MAX_DAYS: u32 = 3650;
/// Échéance signalée ce temps avant.
const SOON: u64 = 7 * DAY;
/// Une clé révoquée reste ce temps dans la liste.
const REVOKED_SHOWN: u64 = 30 * DAY;
/// Attente au plus quand la file d'écriture est pleine.
const FULL_WAIT: Duration = Duration::from_secs(45);
/// Morceau lu dans l'espace à la fois.
const CHUNK: usize = 1 << 20;
const PAGE: i32 = 1000;
/// Droits affichés par clé dans le tableau.
const RIGHTS_SHOWN: usize = 6;
/// Connexions ouvertes à la fois, accès distant autorisé.
const MAX_REMOTE: usize = 256;
/// Part d'un même appareil (en IPv6, d'un même réseau) : il n'occupe pas toute
/// la place.
pub const MAX_PER_PEER: usize = 64;
/// Accès distant : attente au plus d'une requête sur une connexion ouverte.
const IDLE: Duration = Duration::from_secs(60);
const PUBLIC: &str = "adresse publique";
const FILE: &str = "api-s3.json";
/// Section du tableau de bord.
pub const SECTION: &str = "api s3";
pub const BUCKETS: &str = "buckets s3";
pub const KEYS: &str = "clés d'accès s3";
const VALIDITY: &str = "durée de validité";
const DAYS: &str = "nombre de jours";
const NAME: &str = "nom de la clé";
const BUCKET_NAME: &str = "nom du bucket";
const BUCKET_REFUSED: &str = "nom de bucket refusé : 3 à 63 caractères, minuscules sans accent, chiffres, tirets et points";
const BUCKET_RULES: &str = "3 à 63 caractères : minuscules sans accent, chiffres, tirets et points. Exemple : sauvegarde";
pub const ACTIONS: [&str; 14] = ["s3_link_info", "s3_link", "s3_unlink", "s3_edit_key", "s3_edit_bucket", "s3_delete_bucket", "s3_add_bucket", "s3_enable", "s3_disable", "s3_scope", "s3_certificate", "s3_add_key", "s3_remove_key", "s3_forget_key"];

// ---------------------------------------------------------------- réglages

/// Droit d'une clé sur un bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Right {
    Aucun,
    Lecture,
    Ecriture,
}

impl Right {
    fn parse(s: &str) -> Result<Self, String> {
        serde_json::from_value(json!(s)).map_err(|_| "droit inconnu : aucun, lecture ou ecriture".into())
    }

    /// Droit de `who`, en une phrase ; aucun droit : rien à dire.
    fn of(self, who: &str) -> Option<String> {
        match self {
            Right::Aucun => None,
            Right::Lecture => Some(format!("{who} : lecture seule")),
            Right::Ecriture => Some(format!("{who} : lecture et écriture")),
        }
    }
}

/// Qui peut joindre l'API.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    #[default]
    Ordinateur,
    Reseau,
    Internet,
}

/// Portée enregistrée ; l'ancien interrupteur (`distant`) valait réseau local.
fn scope<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Scope, D::Error> {
    match Value::deserialize(d)? {
        Value::Bool(on) => Ok(if on { Scope::Reseau } else { Scope::Ordinateur }),
        v => serde_json::from_value(v).map_err(serde::de::Error::custom),
    }
}

/// Adresse IP publique ou nom de domaine, sans port ni chemin.
pub fn public_address(s: &str) -> Result<String, String> {
    let s = s.trim();
    let s = s.strip_prefix("https://").unwrap_or(s).trim_end_matches('/').to_ascii_lowercase();
    if let Ok(ip) = s.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
        return if s3m_protocol::network::is_public_ip(&ip) { Ok(ip.to_string()) } else { Err("cette adresse n'est pas publique : elle n'est pas joignable depuis Internet".into()) };
    }
    let label = |l: &str| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    let top = s.rsplit('.').next().unwrap_or("");
    if s.len() > 253 || !s.contains('.') || !s.split('.').all(label) || top.bytes().all(|b| b.is_ascii_digit()) {
        return Err("adresse publique attendue : adresse IP ou nom de domaine, sans port ni chemin".into());
    }
    Ok(s)
}

fn full() -> Right {
    Right::Ecriture
}

/// Durée de validité, comptée depuis un instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Validity {
    pub jours: u32,
    pub depuis: u64,
}

impl Validity {
    fn end(self) -> u64 {
        self.depuis.saturating_add(u64::from(self.jours) * DAY)
    }

    /// Choix de l'utilisateur ; `None` : illimitée.
    fn parse(v: &Value, now: u64) -> Result<Option<Self>, String> {
        let text = |k: &str| match v.get(k) {
            Some(Value::String(s)) => s.trim().to_string(),
            Some(Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        let days = match text(VALIDITY).as_str() {
            "" | "illimitee" => return Ok(None),
            "autre" => text(DAYS),
            n => n.to_string(),
        };
        let jours = days.parse().ok().filter(|n| (1..=MAX_DAYS).contains(n)).ok_or_else(|| format!("durée de validité : de 1 à {MAX_DAYS} jours"))?;
        Ok(Some(Validity { jours, depuis: now }))
    }
}

/// Clé révoquée, montrée un temps dans la liste ; son secret est effacé.
#[derive(Clone, Serialize, Deserialize)]
pub struct Revoked {
    pub nom: String,
    pub id: String,
    pub le: u64,
    pub revoquee: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AccessKey {
    /// Droit sur les buckets de `/S3` qui n'ont pas de droit propre.
    #[serde(default = "full")]
    pub defaut: Right,
    /// Droits propres à un bucket. Un bucket relié n'en a pas d'autre.
    #[serde(default)]
    pub droits: BTreeMap<String, Right>,
    pub nom: String,
    pub id: String,
    pub secret: String,
    pub le: u64,
    /// Absente : illimitée.
    #[serde(default)]
    pub validite: Option<Validity>,
}

impl AccessKey {
    fn expired(&self, now: u64) -> bool {
        self.validite.is_some_and(|v| v.end() <= now)
    }
}

impl Revoked {
    fn shown(&self, now: u64) -> bool {
        now < self.revoquee.saturating_add(REVOKED_SHOWN)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Settings {
    #[serde(default)]
    pub active: bool,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Autres machines admises, en HTTPS.
    #[serde(default, alias = "distant", deserialize_with = "scope")]
    pub portee: Scope,
    /// Adresse publique de la box, ou nom de domaine.
    #[serde(default)]
    pub adresse: Option<String>,
    #[serde(default)]
    pub cles: Vec<AccessKey>,
    /// Buckets posés sur un dossier hors de `/S3`.
    #[serde(default)]
    pub liens: Vec<Link>,
    #[serde(default)]
    pub revoquees: Vec<Revoked>,
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

impl Default for Settings {
    fn default() -> Self {
        Settings { active: false, port: DEFAULT_PORT, portee: Scope::Ordinateur, adresse: None, cles: vec![], liens: vec![], revoquees: vec![] }
    }
}

impl Settings {
    fn linked(&self, bucket: &str) -> bool {
        self.liens.iter().any(|l| l.bucket == bucket)
    }

    pub fn right(&self, key: &AccessKey, bucket: &str) -> Right {
        let rest = if self.linked(bucket) { Right::Aucun } else { key.defaut };
        key.droits.get(bucket).copied().unwrap_or(rest)
    }

    /// Droit de la clé `id` ; inconnue : aucun.
    fn right_of(&self, id: &str, bucket: &str) -> Right {
        self.cles.iter().find(|k| k.id == id).map_or(Right::Aucun, |k| self.right(k, bucket))
    }

    /// Oublie un bucket retiré : un autre du même nom repart sans droit.
    fn forget(&mut self, bucket: &str) {
        self.liens.retain(|l| l.bucket != bucket);
        self.cles.iter_mut().for_each(|k| _ = k.droits.remove(bucket));
    }

    /// Bucket relié qui change de nom : ses droits le suivent.
    fn relabel(&mut self, from: &str, to: &str) {
        self.liens.iter_mut().filter(|l| l.bucket == from).for_each(|l| l.bucket = to.into());
        for k in &mut self.cles {
            // Droit laissé par un ancien bucket du même nom.
            k.droits.remove(to);
            let r = k.droits.remove(from);
            k.droits.extend(r.map(|r| (to.to_string(), r)));
        }
    }

    /// Bucket de `/S3` renommé (`to`), ou disparu : ses droits propres suivent.
    fn renamed(&mut self, from: Option<&str>, to: Option<&str>) {
        let from = from.filter(|b| !self.linked(b));
        let to = to.filter(|b| !self.linked(b));
        for k in &mut self.cles {
            let r = from.and_then(|b| k.droits.remove(b));
            if let Some(b) = to {
                // Droit laissé par un ancien bucket du même nom.
                k.droits.remove(b);
                k.droits.extend(r.map(|r| (b.to_string(), r)));
            }
        }
    }

    fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(&self, dir: &Path) -> Result<(), String> {
        s3m_protocol::vault::write_private(&dir.join(FILE), &serde_json::to_vec_pretty(self).expect("sérialisable"))
            .map_err(|e| e.to_string())
    }
}

/// `n` caractères tirés au hasard parmi 32 (5 bits chacun).
fn random_text(n: usize) -> Result<String, String> {
    const SET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).map_err(|e| e.to_string())?;
    Ok(b.into_iter().map(|x| SET[usize::from(x & 31)] as char).collect())
}

/// État de l'API d'une identité.
#[derive(Default)]
pub struct S3Api {
    pub settings: Arc<RwLock<Settings>>,
    running: Mutex<Option<Running>>,
    error: Mutex<Option<String>>,
}

/// Serveur en marche ; lâché, il s'arrête et ferme ses connexions.
pub struct Running {
    pub port: u16,
    folders: Arc<Folders>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// Dossiers de `/S3` affichés, relus à part : la lecture peut attendre le
/// Nœud, jamais l'affichage.
struct Folders {
    store: Arc<Store>,
    seen: Mutex<Vec<Folder>>,
    next: Mutex<std::time::Instant>,
    /// Une relecture à la fois : la dernière commencée a le dernier mot.
    reading: Mutex<()>,
}

impl Folders {
    fn refresh(&self) {
        let _one = self.reading.lock();
        if let Ok(l) = self.store.folders() {
            *self.seen.lock().unwrap() = l;
        }
    }

    fn get(self: &Arc<Self>) -> Vec<Folder> {
        // Relecture en cours : pas de seconde.
        if let Ok(mut next) = self.next.try_lock() {
            if *next <= std::time::Instant::now() {
                *next = std::time::Instant::now() + Duration::from_secs(5);
                let me = self.clone();
                std::thread::spawn(move || {
                    let _one = me.next.lock();
                    me.refresh();
                });
            }
        }
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|t| t.abort());
    }
}

impl S3Api {
    pub fn load(dir: &Path) -> Self {
        S3Api { settings: Arc::new(RwLock::new(Settings::load(dir))), ..Default::default() }
    }
}

// ------------------------------------------------------------ signatures

struct Auth(Arc<RwLock<Settings>>);

#[async_trait::async_trait]
impl S3Auth for Auth {
    async fn get_secret_key(&self, access_key: &str) -> S3Result<SecretKey> {
        let s = self.0.read().unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        match s.cles.iter().find(|k| k.id == access_key) {
            Some(k) if k.expired(now) => Err(s3_error!(InvalidAccessKeyId, "expired access key: renew its validity on the S3 API page of S3m")),
            Some(k) => Ok(SecretKey::from(k.secret.as_str())),
            None => Err(s3_error!(InvalidAccessKeyId, "unknown or revoked access key")),
        }
    }
}

struct Access(Arc<RwLock<Settings>>);

/// Opérations permises par le droit de lecture ; toute autre écrit.
const READS: [&str; 7] = ["GetObject", "HeadObject", "ListObjects", "ListObjectsV2", "ListObjectVersions", "HeadBucket", "GetBucketLocation"];

fn denied() -> S3Error {
    s3_error!(AccessDenied, "this access key does not have this right on the bucket: see the S3 API page of S3m")
}

#[async_trait::async_trait]
impl s3s::access::S3Access for Access {
    async fn check(&self, cx: &mut s3s::access::S3AccessContext<'_>) -> S3Result<()> {
        let Some(id) = cx.credentials().map(|c| c.access_key.as_str()) else {
            return Err(s3_error!(AccessDenied, "signed requests only"));
        };
        let s = self.0.read().unwrap();
        let op = cx.s3_op().name();
        let ok = match cx.s3_path().get_bucket_name() {
            // Liste filtrée ensuite selon les droits.
            None => op == "ListBuckets",
            // Un nouveau bucket suit la règle des buckets de `/S3`.
            Some(_) if op == "CreateBucket" => s.cles.iter().any(|k| k.id == id && k.defaut == Right::Ecriture),
            Some(b) => s.right_of(id, b) >= if READS.contains(&op) { Right::Lecture } else { Right::Ecriture },
        };
        if ok { Ok(()) } else { Err(denied()) }
    }
}

// ------------------------------------------------------------- opérations

fn fail(e: StoreError) -> S3Error {
    let code = match &e {
        StoreError::NoBucket => S3ErrorCode::NoSuchBucket,
        StoreError::NoKey => S3ErrorCode::NoSuchKey,
        StoreError::NoUpload => S3ErrorCode::NoSuchUpload,
        StoreError::BucketExists => S3ErrorCode::BucketAlreadyOwnedByYou,
        StoreError::Linked => S3ErrorCode::AccessDenied,
        StoreError::BucketNotEmpty => S3ErrorCode::BucketNotEmpty,
        StoreError::BadKey(_) => S3ErrorCode::InvalidArgument,
        StoreError::Precondition => S3ErrorCode::PreconditionFailed,
        StoreError::BadPart => S3ErrorCode::InvalidPart,
        StoreError::PartOrder => S3ErrorCode::InvalidPartOrder,
        StoreError::PartTooSmall => S3ErrorCode::EntityTooSmall,
        StoreError::Unavailable(_) => S3ErrorCode::ServiceUnavailable,
        StoreError::Io(_) => S3ErrorCode::InternalError,
    };
    S3Error::with_message(code, e.to_string())
}

fn stamp(t: u64) -> Timestamp {
    Timestamp::from(std::time::UNIX_EPOCH + Duration::from_secs(t.min(253_402_300_799)))
}

fn etag(s: &str) -> ETag {
    ETag::Strong(s.to_string())
}

/// Clé, préfixe… sous la forme demandée (`encoding-type=url`).
fn enc(url: bool, s: String) -> String {
    if !url {
        return s;
    }
    s.bytes().fold(String::new(), |mut o, b| {
        if b.is_ascii_alphanumeric() || b"-_.~/*".contains(&b) {
            o.push(b as char);
        } else {
            o += &format!("%{b:02X}");
        }
        o
    })
}

fn matches(c: &ETagCondition, now: &str) -> bool {
    match c {
        ETagCondition::Any => true,
        ETagCondition::ETag(e) => e.value() == now,
    }
}

/// `If-Match` / `If-None-Match` d'une écriture.
fn conditions(m: Option<&IfMatch>, n: Option<&IfNoneMatch>) -> S3Result<Vec<Condition>> {
    let mut c = Vec::new();
    match m {
        Some(ETagCondition::Any) => c.push(Condition::Present),
        Some(ETagCondition::ETag(e)) => c.push(Condition::Etag(e.value().into())),
        None => {}
    }
    match n {
        Some(ETagCondition::Any) => c.push(Condition::Absent),
        Some(_) => return Err(s3_error!(NotImplemented, "If-None-Match only accepts * for writes")),
        None => {}
    }
    Ok(c)
}

/// Conditions d'une lecture (RFC 9110, §13.2.2).
fn read_conditions(
    o: &Stored,
    m: Option<&IfMatch>,
    n: Option<&IfNoneMatch>,
    since: Option<&Timestamp>,
    until: Option<&Timestamp>,
) -> S3Result<()> {
    let at = stamp(o.modified);
    let failed = match m {
        Some(c) => !matches(c, &o.attrs.etag),
        None => until.is_some_and(|t| at > *t),
    };
    if failed {
        return Err(s3_error!(PreconditionFailed));
    }
    let same = match n {
        Some(c) => matches(c, &o.attrs.etag),
        None => since.is_some_and(|t| at <= *t),
    };
    if same { Err(s3_error!(NotModified)) } else { Ok(()) }
}

macro_rules! headers {
    ($i:expr) => {{
        let mut h = BTreeMap::new();
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                h.insert(k.to_string(), v);
            }
        };
        put("content-type", $i.content_type.as_ref().map(ToString::to_string));
        put("cache-control", $i.cache_control.as_ref().map(ToString::to_string));
        put("content-disposition", $i.content_disposition.as_ref().map(ToString::to_string));
        put("content-encoding", $i.content_encoding.as_ref().map(ToString::to_string));
        put("content-language", $i.content_language.as_ref().map(ToString::to_string));
        Attrs {
            etag: String::new(),
            headers: h,
            meta: $i.metadata.iter().flatten().map(|(k, v)| (k.to_lowercase(), v.clone())).collect(),
        }
    }};
}

/// Attributs trop volumineux refusés (S3 : 2 Kio de métadonnées).
fn check_attrs(a: &Attrs) -> S3Result<()> {
    let size: usize = a.meta.iter().chain(&a.headers).map(|(k, v)| k.len() + v.len()).sum();
    if size > 8 << 10 { Err(s3_error!(MetadataTooLarge)) } else { Ok(()) }
}

struct Received {
    path: PathBuf,
    size: u64,
    md5: String,
}

impl Drop for Received {
    fn drop(&mut self) {
        // Placé ou assemblé : déjà déplacé.
        let _ = std::fs::remove_file(&self.path);
    }
}

const SUM: &str = "x-amz-checksum-";

/// Sommes de contrôle demandées par les en-têtes, y compris celles
/// annoncées en fin de corps.
fn asked_sums(h: &http::HeaderMap) -> Vec<String> {
    let trailers = h.get_all("x-amz-trailer").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(','));
    let mut l: Vec<String> = h
        .keys()
        .map(|k| k.as_str())
        .chain(trailers)
        .filter_map(|k| k.trim().to_ascii_lowercase().strip_prefix(SUM).map(str::to_string))
        .filter(|a| a != "algorithm" && a != "type" && a != "mode")
        .collect();
    l.sort();
    l.dedup();
    l
}

fn hasher(sums: &[String]) -> S3Result<ChecksumHasher> {
    let mut h = ChecksumHasher::default();
    for s in sums {
        match s.as_str() {
            "crc32" => h.crc32 = Some(s3s::crypto::Crc32::new()),
            "crc32c" => h.crc32c = Some(s3s::crypto::Crc32c::new()),
            "crc64nvme" => h.crc64nvme = Some(s3s::crypto::Crc64Nvme::new()),
            "sha1" => h.sha1 = Some(s3s::crypto::Sha1::new()),
            "sha256" => h.sha256 = Some(s3s::crypto::Sha256::new()),
            "sha512" => h.sha512 = Some(s3s::crypto::Sha512::new()),
            "md5" => h.md5 = Some(s3s::crypto::Md5::new()),
            "xxhash64" => h.xxhash64 = Some(s3s::crypto::XxHash64::new()),
            "xxhash3" => h.xxhash3 = Some(s3s::crypto::XxHash3::new()),
            "xxhash128" => h.xxhash128 = Some(s3s::crypto::XxHash128::new()),
            // Jamais accepté sans vérification.
            _ => return Err(s3_error!(NotImplemented, "unknown checksum algorithm")),
        }
    }
    Ok(h)
}

fn sum_of(c: &Checksum, name: &str) -> Option<String> {
    match name {
        "crc32" => c.checksum_crc32.clone(),
        "crc32c" => c.checksum_crc32c.clone(),
        "crc64nvme" => c.checksum_crc64nvme.clone(),
        "sha1" => c.checksum_sha1.clone(),
        "sha256" => c.checksum_sha256.clone(),
        "sha512" => c.checksum_sha512.clone(),
        "md5" => c.checksum_md5.clone(),
        "xxhash64" => c.checksum_xxhash64.clone(),
        "xxhash3" => c.checksum_xxhash3.clone(),
        "xxhash128" => c.checksum_xxhash128.clone(),
        _ => None,
    }
}

/// Façade S3 de l'espace.
#[derive(Clone)]
pub struct Facade {
    store: Arc<Store>,
    /// Budget de la file d'écriture (octets).
    budget: u64,
    full_wait: Duration,
    settings: Arc<RwLock<Settings>>,
    /// Dossier des réglages, réécrits quand un client supprime un bucket.
    dir: Option<std::path::PathBuf>,
}

impl Facade {
    pub fn new(store: Arc<Store>, budget: u64, full_wait: Duration) -> Self {
        Facade { store, budget, full_wait, settings: Arc::default(), dir: None }
    }

    fn right<T>(&self, req: &S3Request<T>, bucket: &str) -> Right {
        req.credentials.as_ref().map_or(Right::Aucun, |c| self.settings.read().unwrap().right_of(&c.access_key, bucket))
    }

    async fn run<T: Send + 'static>(&self, f: impl FnOnce(&Store) -> Result<T, StoreError> + Send + 'static) -> S3Result<T> {
        let s = self.store.clone();
        tokio::task::spawn_blocking(move || f(&s)).await.map_err(S3Error::internal_error)?.map_err(fail)
    }

    /// File d'écriture pleine : attend, puis « réessayez plus tard ».
    async fn room(&self, size: u64) -> S3Result<()> {
        let end = tokio::time::Instant::now() + self.full_wait;
        loop {
            let pending = self.run(|s| Ok(s.pending())).await?;
            if pending == 0 || pending.saturating_add(size) <= self.budget {
                return Ok(());
            }
            if tokio::time::Instant::now() >= end {
                return Err(s3_error!(SlowDown, "write queue full, upload to the Node in progress: retry later"));
            }
            tokio::time::sleep(Duration::from_secs(1).min(self.full_wait)).await;
        }
    }

    /// Reçoit un corps dans un fichier d'attente et vérifie ses sommes.
    async fn receive<T>(&self, req: &mut S3Request<T>, body: Option<StreamingBlob>, length: Option<i64>) -> S3Result<Received> {
        self.room(length.and_then(|n| u64::try_from(n).ok()).unwrap_or(0)).await?;
        let mut r = Received { path: self.store.staging().map_err(fail)?, size: 0, md5: String::new() };
        let sums = asked_sums(&req.headers);
        let (mut h, mut md5) = (hasher(&sums)?, s3s::crypto::Md5::new());
        let mut f = tokio::fs::File::create(&r.path).await.map_err(S3Error::internal_error)?;
        if let Some(mut b) = body {
            while let Some(x) = b.next().await {
                let x = x.map_err(|e| S3Error::with_source(S3ErrorCode::IncompleteBody, e))?;
                h.update(&x);
                md5.update(&x);
                r.size += x.len() as u64;
                f.write_all(&x).await.map_err(S3Error::internal_error)?;
            }
        }
        f.flush().await.map_err(S3Error::internal_error)?;
        f.sync_all().await.map_err(S3Error::internal_error)?;
        if length.is_some_and(|n| u64::try_from(n).ok() != Some(r.size)) {
            return Err(s3_error!(IncompleteBody));
        }
        r.md5 = hex::encode(md5.finalize());
        let trailers = req.trailing_headers.take().and_then(|t| t.take()).unwrap_or_default();
        let got = h.finalize();
        for s in &sums {
            let name = format!("{SUM}{s}");
            let want = trailers.get(&name).or_else(|| req.headers.get(&name)).and_then(|v| v.to_str().ok());
            if want.is_none() || want != sum_of(&got, s).as_deref() {
                return Err(s3_error!(BadDigest, "checksum does not match the received content"));
            }
        }
        if let Some(v) = req.headers.get("content-md5") {
            let want = v.to_str().ok().and_then(b64_to_hex).ok_or_else(|| s3_error!(InvalidDigest))?;
            if want != r.md5 {
                return Err(s3_error!(BadDigest, "Content-MD5 does not match the received content"));
            }
        }
        Ok(r)
    }

    async fn page(&self, bucket: String, q: Query) -> S3Result<crate::s3_store::Page> {
        self.run(move |s| s.list(&bucket, &q)).await
    }
}

fn b64_to_hex(s: &str) -> Option<String> {
    const SET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut acc, mut bits, mut out) = (0u32, 0, Vec::new());
    for c in s.trim_end_matches('=').bytes() {
        acc = (acc << 6) | u32::try_from(SET.iter().position(|x| *x == c)?).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (out.len() == 16).then(|| hex::encode(out))
}

fn listed(o: Stored, url: bool) -> s3s::dto::Object {
    s3s::dto::Object {
        e_tag: Some(etag(&o.attrs.etag)),
        key: Some(enc(url, o.key)),
        last_modified: Some(stamp(o.modified)),
        size: Some(o.size as i64),
        storage_class: Some(ObjectStorageClass::from_static(ObjectStorageClass::STANDARD)),
        ..Default::default()
    }
}

fn max_keys(m: Option<i32>) -> S3Result<i32> {
    match m.unwrap_or(PAGE) {
        n if n < 0 => Err(s3_error!(InvalidArgument, "negative max-keys")),
        n => Ok(n.min(PAGE)),
    }
}

fn mime(a: &Attrs, k: &str) -> Option<String> {
    a.headers.get(k).cloned()
}

macro_rules! described {
    ($t:ident, $o:expr, $len:expr) => {{
        let a = &$o.attrs;
        $t {
            accept_ranges: Some("bytes".into()),
            content_length: Some($len as i64),
            content_type: Some(mime(a, "content-type").and_then(|t| t.parse().ok()).unwrap_or_else(|| "binary/octet-stream".parse().expect("type valide"))),
            cache_control: mime(a, "cache-control").and_then(|v| v.parse().ok()),
            content_disposition: mime(a, "content-disposition").and_then(|v| v.parse().ok()),
            content_encoding: mime(a, "content-encoding").and_then(|v| v.parse().ok()),
            content_language: mime(a, "content-language").and_then(|v| v.parse().ok()),
            e_tag: Some(etag(&a.etag)),
            last_modified: Some(stamp($o.modified)),
            metadata: (!a.meta.is_empty()).then(|| a.meta.clone().into_iter().collect()),
            ..Default::default()
        }
    }};
}

type Out<T> = S3Result<S3Response<T>>;

fn done<T>(t: T) -> Out<T> {
    Ok(S3Response::new(t))
}

#[async_trait::async_trait]
impl S3 for Facade {
    async fn list_buckets(&self, req: S3Request<ListBucketsInput>) -> Out<ListBucketsOutput> {
        let mut l = self.run(Store::buckets).await?;
        l.retain(|(b, _)| self.right(&req, b) >= Right::Lecture);
        done(ListBucketsOutput {
            buckets: Some(l.into_iter().map(|(n, t)| Bucket { name: Some(n), creation_date: Some(stamp(t)), ..Default::default() }).collect()),
            ..Default::default()
        })
    }

    async fn create_bucket(&self, req: S3Request<CreateBucketInput>) -> Out<CreateBucketOutput> {
        let b = req.input.bucket;
        let location = Some(format!("/{b}"));
        self.run(move |s| s.create_bucket(&b)).await?;
        done(CreateBucketOutput { location, ..Default::default() })
    }

    async fn head_bucket(&self, req: S3Request<HeadBucketInput>) -> Out<HeadBucketOutput> {
        self.run(move |s| s.bucket_exists(&req.input.bucket)).await?;
        done(HeadBucketOutput::default())
    }

    async fn delete_bucket(&self, req: S3Request<DeleteBucketInput>) -> Out<DeleteBucketOutput> {
        let bucket = req.input.bucket.clone();
        self.run(move |s| s.delete_bucket(&req.input.bucket)).await?;
        let mut s = self.settings.write().unwrap();
        s.renamed(Some(&bucket), None);
        if let Some(Err(e)) = self.dir.as_ref().map(|d| s.save(d)) {
            return Err(S3Error::with_message(S3ErrorCode::InternalError, e));
        }
        drop(s);
        done(DeleteBucketOutput::default())
    }

    async fn get_bucket_location(&self, req: S3Request<GetBucketLocationInput>) -> Out<GetBucketLocationOutput> {
        self.run(move |s| s.bucket_exists(&req.input.bucket)).await?;
        done(GetBucketLocationOutput::default())
    }

    async fn head_object(&self, req: S3Request<HeadObjectInput>) -> Out<HeadObjectOutput> {
        let i = req.input;
        let (b, k) = (i.bucket, i.key);
        let o = self.run(move |s| s.head(&b, &k)).await?;
        read_conditions(&o, i.if_match.as_ref(), i.if_none_match.as_ref(), i.if_modified_since.as_ref(), i.if_unmodified_since.as_ref())?;
        done(described!(HeadObjectOutput, o, o.size))
    }

    async fn get_object(&self, req: S3Request<GetObjectInput>) -> Out<GetObjectOutput> {
        let i = req.input;
        let (b, k) = (i.bucket.clone(), i.key);
        let o = self.run(move |s| s.head(&b, &k)).await?;
        read_conditions(&o, i.if_match.as_ref(), i.if_none_match.as_ref(), i.if_modified_since.as_ref(), i.if_unmodified_since.as_ref())?;
        let range = match i.range {
            Some(r) => Some(r.check(o.size).map_err(|_| s3_error!(InvalidRange))?),
            None => None,
        };
        let (start, end) = range.as_ref().map_or((0, o.size), |r| (r.start, r.end));
        let mut out = described!(GetObjectOutput, o, end - start);
        out.content_range = range.map(|r| format!("bytes {}-{}/{}", r.start, r.end - 1, o.size));
        // Premier morceau lu avant de répondre : un échec donne un vrai code
        // d'erreur, pas une réponse coupée.
        let read = move |f: Facade, o: Stored, b: String, at: u64| async move {
            let n = (end - at).min(CHUNK as u64) as usize;
            f.run(move |s| s.read(&b, &o, at, n)).await
        };
        if start < end {
            let first = read(self.clone(), o.clone(), i.bucket.clone(), start).await?;
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(2);
            let f = self.clone();
            tokio::spawn(async move {
                let mut at = start + first.len() as u64;
                if tx.send(Ok(first.into())).await.is_err() {
                    return;
                }
                while at < end {
                    let r = read(f.clone(), o.clone(), i.bucket.clone(), at).await;
                    at += r.as_ref().map_or(0, |b| b.len() as u64);
                    let failed = r.is_err();
                    // Client parti, ou lecture impossible : fin.
                    if tx.send(r.map(Into::into).map_err(std::io::Error::other)).await.is_err() || failed {
                        return;
                    }
                }
            });
            out.body = Some(StreamingBlob::wrap(futures::stream::poll_fn(move |cx| rx.poll_recv(cx))));
        } else {
            out.body = Some(StreamingBlob::from_bytes(bytes::Bytes::new()));
        }
        done(out)
    }

    async fn put_object(&self, mut req: S3Request<PutObjectInput>) -> Out<PutObjectOutput> {
        let body = req.input.body.take();
        let cond = conditions(req.input.if_match.as_ref(), req.input.if_none_match.as_ref())?;
        let mut attrs = headers!(req.input);
        check_attrs(&attrs)?;
        let (b, k, n) = (req.input.bucket.clone(), req.input.key.clone(), req.input.content_length);
        let bucket = b.clone();
        self.run(move |s| s.bucket_exists(&bucket)).await?;
        let r = self.receive(&mut req, body, n).await?;
        attrs.etag.clone_from(&r.md5);
        let o = self.run(move |s| s.place(&b, &k, &r.path, attrs, &cond)).await?;
        done(PutObjectOutput { e_tag: Some(etag(&o.attrs.etag)), ..Default::default() })
    }

    async fn copy_object(&self, req: S3Request<CopyObjectInput>) -> Out<CopyObjectOutput> {
        // La destination est vérifiée par `Access` ; la source, ici.
        if let CopySource::Bucket { bucket, .. } = &req.input.copy_source {
            if self.right(&req, bucket) < Right::Lecture {
                return Err(denied());
            }
        }
        let i = req.input;
        let CopySource::Bucket { bucket: sb, key: sk, version_id: None } = &i.copy_source else {
            return Err(s3_error!(NotImplemented));
        };
        let (sb, sk) = (sb.to_string(), sk.to_string());
        let replace = i.metadata_directive.as_ref().is_some_and(|d| d.as_str() == MetadataDirective::REPLACE);
        let (b, k) = (sb.clone(), sk.clone());
        let src = self.run(move |s| s.head(&b, &k)).await?;
        let failed = i.copy_source_if_match.as_ref().is_some_and(|c| !matches(c, &src.attrs.etag))
            || i.copy_source_if_none_match.as_ref().is_some_and(|c| matches(c, &src.attrs.etag))
            || i.copy_source_if_modified_since.as_ref().is_some_and(|t| stamp(src.modified) <= *t)
            || i.copy_source_if_unmodified_since.as_ref().is_some_and(|t| stamp(src.modified) > *t);
        if failed {
            return Err(s3_error!(PreconditionFailed));
        }
        let mut attrs = if replace { headers!(i) } else { src.attrs.clone() };
        check_attrs(&attrs)?;
        let cond = conditions(i.if_match.as_ref(), i.if_none_match.as_ref())?;
        let (b, k) = (i.bucket, i.key);
        let o = if (&sb, &sk) == (&b, &k) {
            if !replace {
                return Err(s3_error!(InvalidRequest, "object copied onto itself without any change"));
            }
            self.run(move |s| s.set_attrs(&b, &k, attrs)).await?
        } else {
            self.room(src.size).await?;
            let mut r = Received { path: self.store.staging().map_err(fail)?, size: 0, md5: String::new() };
            self.run(move |s| {
                use std::io::Write;
                let mut f = std::fs::File::create(&r.path)?;
                let mut h = s3s::crypto::Md5::new();
                while r.size < src.size {
                    let x = s.read(&sb, &src, r.size, (src.size - r.size).min(CHUNK as u64) as usize)?;
                    h.update(&x);
                    f.write_all(&x)?;
                    r.size += x.len() as u64;
                }
                f.sync_all()?;
                drop(f);
                attrs.etag = hex::encode(h.finalize());
                s.place(&b, &k, &r.path, attrs, &cond)
            })
            .await?
        };
        done(CopyObjectOutput {
            copy_object_result: Some(CopyObjectResult { e_tag: Some(etag(&o.attrs.etag)), last_modified: Some(stamp(o.modified)), ..Default::default() }),
            ..Default::default()
        })
    }

    async fn delete_object(&self, req: S3Request<DeleteObjectInput>) -> Out<DeleteObjectOutput> {
        if req.input.if_match.is_some() {
            return Err(s3_error!(NotImplemented));
        }
        self.run(move |s| s.delete(&req.input.bucket, &req.input.key)).await?;
        done(DeleteObjectOutput::default())
    }

    async fn delete_objects(&self, req: S3Request<DeleteObjectsInput>) -> Out<DeleteObjectsOutput> {
        let (b, d) = (req.input.bucket, req.input.delete);
        if d.objects.len() > 1000 {
            return Err(s3_error!(MalformedXML));
        }
        let quiet = d.quiet.unwrap_or(false);
        let (deleted, errors) = self
            .run(move |s| {
                s.bucket_exists(&b)?;
                let (mut ok, mut ko) = (Vec::new(), Vec::new());
                for o in d.objects {
                    match s.delete(&b, &o.key) {
                        Ok(()) => ok.push(DeletedObject { key: Some(o.key), ..Default::default() }),
                        Err(e) => {
                            let e = fail(e);
                            ko.push(Error {
                                key: Some(o.key),
                                code: Some(e.code().as_str().to_string()),
                                message: e.message().map(str::to_string),
                                ..Default::default()
                            });
                        }
                    }
                }
                Ok((ok, ko))
            })
            .await?;
        done(DeleteObjectsOutput {
            deleted: (!quiet).then_some(deleted),
            errors: (!errors.is_empty()).then_some(errors),
            ..Default::default()
        })
    }

    async fn list_objects(&self, req: S3Request<ListObjectsInput>) -> Out<ListObjectsOutput> {
        let i = req.input;
        let max = max_keys(i.max_keys)?;
        let url = i.encoding_type.as_ref().is_some_and(|e| e.as_str() == EncodingType::URL);
        let q = Query {
            prefix: i.prefix.clone().unwrap_or_default(),
            delimiter: i.delimiter.clone(),
            after: i.marker.clone().unwrap_or_default(),
            max: max as usize,
        };
        let p = self.page(i.bucket.clone(), q).await?;
        done(ListObjectsOutput {
            name: Some(i.bucket),
            prefix: Some(enc(url, i.prefix.unwrap_or_default())),
            marker: Some(enc(url, i.marker.unwrap_or_default())),
            max_keys: Some(max),
            is_truncated: Some(p.next.is_some()),
            next_marker: p.next.map(|n| enc(url, n)),
            delimiter: i.delimiter.map(|d| enc(url, d)),
            encoding_type: i.encoding_type,
            contents: Some(p.objects.into_iter().map(|o| listed(o, url)).collect()),
            common_prefixes: Some(p.prefixes.into_iter().map(|x| CommonPrefix { prefix: Some(enc(url, x)) }).collect()),
            ..Default::default()
        })
    }

    async fn list_objects_v2(&self, req: S3Request<ListObjectsV2Input>) -> Out<ListObjectsV2Output> {
        let i = req.input;
        let max = max_keys(i.max_keys)?;
        let url = i.encoding_type.as_ref().is_some_and(|e| e.as_str() == EncodingType::URL);
        let after = match &i.continuation_token {
            Some(t) => hex::decode(t)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .ok_or_else(|| s3_error!(InvalidArgument, "invalid continuation-token"))?,
            None => i.start_after.clone().unwrap_or_default(),
        };
        let q = Query { prefix: i.prefix.clone().unwrap_or_default(), delimiter: i.delimiter.clone(), after, max: max as usize };
        let p = self.page(i.bucket.clone(), q).await?;
        done(ListObjectsV2Output {
            name: Some(i.bucket),
            prefix: Some(enc(url, i.prefix.unwrap_or_default())),
            max_keys: Some(max),
            key_count: Some((p.objects.len() + p.prefixes.len()) as i32),
            continuation_token: i.continuation_token,
            is_truncated: Some(p.next.is_some()),
            next_continuation_token: p.next.map(hex::encode),
            start_after: i.start_after.map(|s| enc(url, s)),
            delimiter: i.delimiter.map(|d| enc(url, d)),
            encoding_type: i.encoding_type,
            contents: Some(p.objects.into_iter().map(|o| listed(o, url)).collect()),
            common_prefixes: Some(p.prefixes.into_iter().map(|x| CommonPrefix { prefix: Some(enc(url, x)) }).collect()),
            ..Default::default()
        })
    }

    async fn create_multipart_upload(&self, req: S3Request<CreateMultipartUploadInput>) -> Out<CreateMultipartUploadOutput> {
        let i = req.input;
        let attrs = headers!(i);
        check_attrs(&attrs)?;
        let (b, k) = (i.bucket.clone(), i.key.clone());
        let id = self.run(move |s| s.start_upload(&b, &k, attrs)).await?;
        done(CreateMultipartUploadOutput { bucket: Some(i.bucket), key: Some(i.key), upload_id: Some(id), ..Default::default() })
    }

    async fn upload_part(&self, mut req: S3Request<UploadPartInput>) -> Out<UploadPartOutput> {
        let body = req.input.body.take();
        let i = &req.input;
        let n = u32::try_from(i.part_number).ok().filter(|n| (1..=10_000).contains(n)).ok_or_else(|| s3_error!(InvalidArgument, "invalid part number"))?;
        let (b, k, id, len) = (i.bucket.clone(), i.key.clone(), i.upload_id.clone(), i.content_length);
        let (b2, k2, id2) = (b.clone(), k.clone(), id.clone());
        self.run(move |s| s.upload(&b2, &k2, &id2).map(|_| ())).await?;
        let r = self.receive(&mut req, body, len).await?;
        let md5 = r.md5.clone();
        self.run(move |s| s.put_part(&b, &k, &id, n, &r.path, &r.md5)).await?;
        done(UploadPartOutput { e_tag: Some(etag(&md5)), ..Default::default() })
    }

    async fn list_parts(&self, req: S3Request<ListPartsInput>) -> Out<ListPartsOutput> {
        let i = req.input;
        let (b, k, id) = (i.bucket.clone(), i.key.clone(), i.upload_id.clone());
        let after = i.part_number_marker.as_ref().and_then(|m| m.to_string().parse::<u32>().ok()).unwrap_or(0);
        let max = max_keys(i.max_parts)? as usize;
        let mut l = self.run(move |s| s.parts(&b, &k, &id)).await?;
        l.retain(|p| p.number > after);
        let more = l.len() > max;
        l.truncate(max);
        done(ListPartsOutput {
            bucket: Some(i.bucket),
            key: Some(i.key),
            upload_id: Some(i.upload_id),
            is_truncated: Some(more),
            max_parts: Some(max as i32),
            next_part_number_marker: l.last().filter(|_| more).and_then(|p| p.number.to_string().parse().ok()),
            parts: Some(
                l.into_iter()
                    .map(|p| Part { e_tag: Some(etag(&p.etag)), part_number: Some(p.number as i32), size: Some(p.size as i64), ..Default::default() })
                    .collect(),
            ),
            ..Default::default()
        })
    }

    async fn list_multipart_uploads(&self, req: S3Request<ListMultipartUploadsInput>) -> Out<ListMultipartUploadsOutput> {
        let i = req.input;
        let (b, prefix) = (i.bucket.clone(), i.prefix.clone().unwrap_or_default());
        let l = self.run(move |s| s.uploads(&b)).await?;
        done(ListMultipartUploadsOutput {
            bucket: Some(i.bucket),
            prefix: i.prefix,
            is_truncated: Some(false),
            uploads: Some(
                l.into_iter()
                    .filter(|(_, u)| u.key.starts_with(&prefix))
                    .map(|(id, u)| MultipartUpload { key: Some(u.key), upload_id: Some(id), initiated: Some(stamp(u.created)), ..Default::default() })
                    .collect(),
            ),
            ..Default::default()
        })
    }

    async fn complete_multipart_upload(&self, req: S3Request<CompleteMultipartUploadInput>) -> Out<CompleteMultipartUploadOutput> {
        let i = req.input;
        let cond = conditions(i.if_match.as_ref(), i.if_none_match.as_ref())?;
        let wanted = i
            .multipart_upload
            .and_then(|m| m.parts)
            .unwrap_or_default()
            .into_iter()
            .map(|p| Some((u32::try_from(p.part_number?).ok()?, p.e_tag?.into_value())))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| s3_error!(MalformedXML))?;
        let (b, k, id) = (i.bucket.clone(), i.key.clone(), i.upload_id);
        let o = self.run(move |s| s.finish_upload(&b, &k, &id, &wanted, &cond)).await?;
        done(CompleteMultipartUploadOutput {
            location: Some(format!("/{}/{}", i.bucket, i.key)),
            bucket: Some(i.bucket),
            key: Some(i.key),
            e_tag: Some(etag(&o.attrs.etag)),
            ..Default::default()
        })
    }

    async fn abort_multipart_upload(&self, req: S3Request<AbortMultipartUploadInput>) -> Out<AbortMultipartUploadOutput> {
        let i = req.input;
        self.run(move |s| s.abort_upload(&i.bucket, &i.key, &i.upload_id)).await?;
        done(AbortMultipartUploadOutput::default())
    }
}

// ---------------------------------------------------------------- serveur

type Service = s3s::service::S3Service;

fn failure(code: &str, text: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>{code}</Code><Message>{text}</Message></Error>")
}

/// Envoi par formulaire de page web, que S3m n'accepte pas. Refusé ici : la
/// bibliothèque en garderait le contenu en mémoire avant de contrôler la clé.
fn is_form(req: &s3s::HttpRequest) -> bool {
    req.headers().get_all(http::header::CONTENT_TYPE).iter().any(|v| v.as_bytes().to_ascii_lowercase().windows(19).any(|w| w == b"multipart/form-data"))
}

/// Fichier déposé à la racine : pour S3, la création d'un bucket au corps
/// illisible. L'erreur est remplacée par une explication.
async fn explained(service: Service, req: s3s::HttpRequest) -> Result<s3s::HttpResponse, s3s::HttpError> {
    if req.method() == http::Method::POST && is_form(&req) {
        let mut r = s3s::HttpResponse::new(s3s::Body::from(failure("NotImplemented", "Form uploads are not supported: use PUT.")));
        *r.status_mut() = http::StatusCode::NOT_IMPLEMENTED;
        return Ok(r);
    }
    let name = req.uri().path().trim_matches('/').to_string();
    let creation = req.method() == http::Method::PUT
        && !name.is_empty()
        && !name.contains('/')
        && req.uri().query().is_none_or(|q| q.starts_with("x-id="));
    let mut r = service.call(req).await?;
    if !creation || r.status() != http::StatusCode::BAD_REQUEST {
        return Ok(r);
    }
    let Ok(was) = r.body_mut().store_all_limited(64 << 10).await else { return Ok(r) };
    let was = String::from_utf8_lossy(&was);
    let (code, text) = if was.contains("<Code>InvalidBucketName<") {
        ("InvalidBucketName", "Invalid bucket name: use 3 to 63 lowercase letters, digits, hyphens and dots. To upload a file, open a bucket first: files cannot be stored at the root.")
    } else if was.contains("<Code>MalformedXML<") {
        ("InvalidRequest", "Files cannot be stored at the root: create a bucket first, then upload into it. In S3m, a bucket is a folder of /S3.")
    } else {
        return Ok(r);
    };
    r.headers_mut().remove(http::header::CONTENT_LENGTH);
    *r.body_mut() = s3s::Body::from(failure(code, text));
    Ok(r)
}

async fn answer<S>(s: S, service: Service, remote: bool)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut b = hyper::server::conn::http1::Builder::new();
    if remote {
        b.timer(hyper_util::rt::TokioTimer::new()).header_read_timeout(IDLE);
    }
    let service = hyper::service::service_fn(move |r: http::Request<hyper::body::Incoming>| Box::pin(explained(service.clone(), r.map(s3s::Body::from))));
    let mut c = b.serve_connection(hyper_util::rt::TokioIo::new(s), service);
    // Une requête illisible reçoit aussi une réponse avant l'erreur.
    let _ = std::future::poll_fn(|cx| c.poll_without_shutdown(cx)).await;
    s3_tls::close(c.into_parts().io.into_inner()).await;
}

/// Connexions ouvertes par appareil distant.
#[derive(Clone, Default)]
struct Peers(Arc<Mutex<std::collections::HashMap<String, usize>>>);

/// Place prise par une connexion, rendue à sa fermeture.
struct Seat(Peers, String);

impl Peers {
    fn enter(&self, ip: &std::net::IpAddr) -> Option<Seat> {
        let who = s3m_protocol::network::home_of(ip);
        let mut m = self.0.lock().unwrap();
        let n = m.entry(who.clone()).or_default();
        if *n >= MAX_PER_PEER {
            return None;
        }
        *n += 1;
        Some(Seat(self.clone(), who))
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut m = self.0 .0.lock().unwrap();
        if let Some(n) = m.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.1);
            }
        }
    }
}

/// Sert l'API (`port` 0 : au choix du système) sur la boucle locale, ou sur
/// toutes les adresses de la machine si une autorité est donnée.
pub fn serve(port: u16, mut facade: Facade, settings: Arc<RwLock<Settings>>, remote: Option<Arc<Remote>>) -> std::io::Result<Running> {
    let listeners = if remote.is_some() { s3_tls::bind_all(port)? } else { s3m_protocol::local_api::bind_loopback(port)? };
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_REMOTE));
    let peers = Peers::default();
    let port = listeners[0].local_addr()?.port();
    facade.settings = settings.clone();
    facade.store.set_links(settings.read().unwrap().liens.clone());
    let folders = Arc::new(Folders { store: facade.store.clone(), seen: Mutex::default(), next: Mutex::new(std::time::Instant::now()), reading: Mutex::default() });
    let mut b = S3ServiceBuilder::new(facade);
    b.set_access(Access(settings.clone()));
    b.set_auth(Auth(settings));
    let service = b.build();
    let mut tasks = Vec::new();
    for l in listeners {
        l.set_nonblocking(true)?;
        let l = tokio::net::TcpListener::from_std(l)?;
        let (service, remote, slots, peers) = (service.clone(), remote.clone(), slots.clone(), peers.clone());
        tasks.push(tokio::spawn(async move {
            // Lâché avec la tâche : ferme les connexions ouvertes.
            let mut open = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    c = l.accept() => match c {
                        Ok((s, peer)) => {
                            let service = service.clone();
                            let Some(remote) = remote.clone() else {
                                open.spawn(answer(s, service, false));
                                continue;
                            };
                            // Trop de connexions : fermée aussitôt.
                            let Some(seat) = peers.enter(&peer.ip().to_canonical()) else { continue };
                            let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
                            open.spawn(async move {
                                let _held = (slot, seat);
                                match s3_tls::receive(&remote, s, peer).await {
                                    Some(Accepted::Plain(s)) => answer(s, service, true).await,
                                    Some(Accepted::Tls(s)) => answer(*s, service, true).await,
                                    None => {}
                                }
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                    },
                    Some(_) = open.join_next() => {}
                }
            }
        }));
    }
    Ok(Running { port, folders, tasks })
}

/// Démarre l'API si elle est activée ; l'erreur est gardée pour l'affichage.
pub fn start(sh: &Arc<Shared>) {
    let set = sh.s3.settings.read().unwrap().clone();
    *sh.s3.running.lock().unwrap() = None;
    *sh.s3.error.lock().unwrap() = None;
    if !set.active {
        return;
    }
    let mut r = open(sh, &set);
    // Port encore tenu par le serveur précédent, en cours d'arrêt.
    for _ in 0..10 {
        if r.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        r = open(sh, &set);
    }
    match r {
        Ok(r) => *sh.s3.running.lock().unwrap() = Some(r),
        Err(e) => *sh.s3.error.lock().unwrap() = Some(e),
    }
}

fn open(sh: &Arc<Shared>, set: &Settings) -> Result<Running, String> {
    let drive = sh.drive.clone().ok_or("choisissez d'abord l'accès à vos fichiers, page Synchronisation")?;
    // Référence faible : l'API ne retient pas une identité arrêtée.
    let weak: Weak<Shared> = Arc::downgrade(sh);
    let noted = Box::new(move |p: &str, size: u64| {
        if let Some(sh) = weak.upgrade() {
            sh.scheduler.lock().unwrap().on_write(p, size, (sh.clock)());
        }
    });
    let store = Store::open(drive, sh.config.data_dir.join("api-s3"), noted, sh.clock.clone()).map_err(|e| e.to_string())?;
    let remote = match set.portee {
        Scope::Ordinateur => None,
        p => Some(Arc::new(Remote {
            authority: Authority::open(&sh.config.data_dir)?,
            local_only: p == Scope::Reseau,
            public: set.adresse.clone().filter(|_| p == Scope::Internet),
        })),
    };
    let port = set.port;
    let mut f = Facade::new(Arc::new(store), sh.config.q_max_bytes, FULL_WAIT);
    f.dir = Some(sh.config.data_dir.clone());
    serve(port, f, sh.s3.settings.clone(), remote).map_err(|e| match e.kind() {
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied => format!("le port {port} est déjà pris : choisissez-en un autre"),
        _ => e.to_string(),
    })
}

/// Adresse à donner aux machines d'Internet.
fn public_url(set: &Settings) -> Option<String> {
    let host = set.adresse.as_ref().filter(|_| set.portee == Scope::Internet)?;
    Some(if host.contains(':') { format!("https://[{host}]:{}", set.port) } else { format!("https://{host}:{}", set.port) })
}

/// Adresse à donner aux machines du réseau local.
fn remote_address(port: u16) -> String {
    let host = crate::discovery::lan_ipv4().map_or_else(|| "<IP>".into(), |ip| ip.to_string());
    format!("https://{host}:{port}")
}

/// Arrête l'API (identité arrêtée).
pub fn stop(sh: &Shared) {
    *sh.s3.running.lock().unwrap() = None;
}

// ----------------------------------------------------------- tableau de bord

const DEFAULT_RIGHT: &str = "buckets de /S3";
const DEFAULT_HELP: &str = "Vaut pour les buckets de /S3, présents et à venir ; réglable ensuite bucket par bucket. Un bucket relié à un autre dossier n'est ouvert qu'aux clés choisies pour lui.";

fn choices() -> Vec<[&'static str; 2]> {
    vec![["ecriture", "Lecture et écriture"], ["lecture", "Lecture seule"], ["aucun", "Aucun accès"]]
}

const VALIDITY_HELP: &str = "Passé ce délai, la clé est refusée jusqu'à ce que vous renouveliez sa durée.";
const NAME_HELP: &str = "Exemple : restic sur ce PC";
/// Durée laissée telle quelle.
const KEEP: &str = "garder";
const DAYS_HELP: &str = "De 1 à 3650 jours";

fn validities() -> Vec<[&'static str; 2]> {
    vec![["illimitee", "Illimitée"], ["30", "30 jours"], ["60", "60 jours"], ["90", "90 jours"], ["autre", "Autre…"]]
}

fn key_state(k: &AccessKey, now: u64) -> String {
    match k.validite.map(Validity::end) {
        Some(end) if end <= now => "🔴 Expirée".into(),
        Some(end) if end - now <= SOON => match (end - now).div_ceil(DAY) {
            1 => "🟠 Expire dans 1 jour".into(),
            n => format!("🟠 Expire dans {n} jours"),
        },
        _ => "🟢 Active".into(),
    }
}

/// Champ d'un bucket ou d'une clé dans les panneaux de droits. Deux clés
/// peuvent porter le même nom : la fin de l'identifiant les distingue.
fn bucket_field(b: &str) -> String {
    format!("bucket « {b} »")
}

fn key_field(k: &AccessKey) -> String {
    format!("clé « {} » (…{})", k.nom, &k.id[k.id.len().saturating_sub(4)..])
}

/// Tableau de droits : une ligne `(champ, nom, détail, droit)` par bucket ou
/// par clé, une colonne par droit.
fn rights_grid(head: &str, rows: Vec<(String, String, String, Right)>) -> Value {
    // Champs et valeurs sous des noms que la traduction laisse intacts.
    let fields: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    let values: serde_json::Map<String, Value> = rows.iter().map(|r| (r.0.clone(), json!(r.3))).collect();
    json!({ "entête": head, "champs": fields, "valeurs": values, "texte": "L'écriture permet aussi de supprimer.",
        "options": [["aucun", "Aucun accès"], ["lecture", "Lecture seule"], ["ecriture", "Lecture et écriture"]],
        "lignes": rows.iter().map(|(_, name, detail, _)| json!({ "nom": name, "détail": detail })).collect::<Vec<_>>() })
}

/// Tout ce qui se règle sur une clé : nom, durée, droits.
fn key_form(set: &Settings, k: &AccessKey, folders: &[Folder]) -> Value {
    let mut rows = vec![(DEFAULT_RIGHT.to_string(), String::new(), "Nouveaux buckets de /S3".to_string(), k.defaut)];
    rows.extend(
        folders
            .iter()
            .filter(|f| f.linked || f.state == FolderState::Usable)
            .map(|f| (bucket_field(&f.name), f.name.clone(), f.path.clone(), set.right(k, &f.name))),
    );
    // Enregistrer un droit ne fait pas repartir la durée.
    let mut periods = validities();
    if k.validite.is_some() {
        periods.insert(0, [KEEP, "Garder l'échéance actuelle"]);
    }
    json!({ "nom": "s3_edit_key", "libellé": "Modifier", "infobulle": "Change le nom de la clé, sa durée de validité et ses droits.", "style": "secondary", "panneau": { "titre": format!("Modifier la clé « {} »", k.nom), "formulaires": [{
        "nom": "s3_edit_key", "libellé": "Enregistrer", "fixes": { "clé": k.id },
        "texte": "Une nouvelle durée part d'aujourd'hui. Une clé expirée redevient valable, avec le même secret.",
        "champs": [NAME, VALIDITY, DAYS], "types": { VALIDITY: "choix", DAYS: "number" },
        "valeurs": { NAME: k.nom, VALIDITY: periods[0][0] }, "options": { VALIDITY: periods },
        "visible_si": { DAYS: [VALIDITY, "autre"] },
        "aide": { NAME: NAME_HELP, VALIDITY: VALIDITY_HELP, DAYS: DAYS_HELP },
        "grille": rights_grid("bucket", rows) }] } })
}

/// Nom et droits d'un bucket. Dossier ignoré : son nom seulement.
fn bucket_form(set: &Settings, f: &Folder) -> Value {
    let note = if f.linked {
        "Nouveau nom : indiquez-le ensuite dans vos logiciels. Le dossier, lui, garde le sien."
    } else {
        "Nouveau nom : indiquez-le ensuite dans vos logiciels. Le dossier de /S3 est renommé aussi."
    };
    let mut form = json!({ "nom": "s3_edit_bucket", "libellé": "Enregistrer", "fixes": { "bucket": f.name, "dossier": f.path }, "texte": note, "annuler": true,
        "champs": [BUCKET_NAME], "valeurs": { BUCKET_NAME: f.name }, "aide": { BUCKET_NAME: BUCKET_RULES } });
    if (f.linked || f.state == FolderState::Usable) && !set.cles.is_empty() {
        form["grille"] = rights_grid("clé", set.cles.iter().map(|k| (key_field(k), k.nom.clone(), k.id.clone(), set.right(k, &f.name))).collect());
    }
    let tip = if form.get("grille").is_some() { "Change le nom du bucket et les droits des clés d'accès." } else { "Change le nom du bucket." };
    json!({ "nom": "s3_edit_bucket", "libellé": "Modifier", "infobulle": tip, "style": "secondary", "panneau": { "titre": format!("Modifier le bucket « {} »", f.name), "formulaires": [form] } })
}

/// Droits d'une clé, un par ligne ; `folders` vide : API éteinte.
fn rights_text(set: &Settings, k: &AccessKey, folders: &[Folder]) -> Vec<String> {
    let mut names: std::collections::BTreeSet<&str> = folders.iter().filter(|f| f.linked || f.state == FolderState::Usable).map(|f| f.name.as_str()).collect();
    if !folders.iter().any(|f| !f.linked) {
        names.extend(k.droits.keys().map(String::as_str));
    }
    let mut out: Vec<String> = names.iter().filter_map(|b| set.right(k, b).of(&bucket_field(b))).collect();
    out.extend(k.defaut.of("nouveaux buckets"));
    let more = out.len().saturating_sub(RIGHTS_SHOWN);
    if more > 1 {
        out.truncate(RIGHTS_SHOWN);
        out.push(format!("et {more} autres"));
    }
    out
}

/// Buckets présents dans `/S3`.
fn present(sh: &Shared) -> Result<Vec<String>, String> {
    let Some(d) = sh.drive.as_ref() else { return Ok(vec![]) };
    let mut d = d.lock().unwrap();
    let root = crate::s3_store::ROOT;
    if d.stat(root).map_err(|e| e.to_string())?.is_none() {
        return Ok(vec![]);
    }
    Ok(d.list(root).map_err(|e| e.to_string())?.into_iter().filter(|(n, m)| m.is_dir && bucket_name(n)).map(|(n, _)| n).collect())
}

/// Buckets posés sur ce dossier, pour l'explorateur.
pub fn buckets_of(sh: &Shared, path: &str) -> Vec<String> {
    sh.s3.settings.read().unwrap().liens.iter().filter(|l| l.dossier == path).map(|l| l.bucket.clone()).collect()
}

fn store_settings(sh: &Shared, f: impl FnOnce(&mut Settings) -> Result<(), String>) -> Result<(), String> {
    let mut s = sh.s3.settings.write().unwrap();
    let mut n = s.clone();
    f(&mut n)?;
    n.save(&sh.config.data_dir)?;
    if let Some(r) = sh.s3.running.lock().unwrap().as_ref() {
        r.folders.store.set_links(n.liens.clone());
        // Relus à part : le disque peut attendre le Nœud.
        let f = r.folders.clone();
        std::thread::spawn(move || f.refresh());
    }
    *s = n;
    Ok(())
}

/// Élément déplacé dans S3m : ses buckets le suivent. `to` vide : supprimé,
/// ses buckets sont retirés.
pub fn moved(sh: &Shared, from: &str, to: Option<&str>) -> Result<(), String> {
    let under = |p: &str| p == from || p.starts_with(&format!("{from}/"));
    let root = crate::s3_store::ROOT;
    let bucket = |p: &str| p.strip_prefix(root).and_then(|p| p.strip_prefix('/')).filter(|n| !n.contains('/')).map(String::from);
    let (old, new) = (bucket(from), to.and_then(bucket));
    if old.is_none() && new.is_none() && from != root && !sh.s3.settings.read().unwrap().liens.iter().any(|l| under(&l.dossier)) {
        return Ok(());
    }
    store_settings(sh, |s| {
        s.renamed(old.as_deref(), new.as_deref());
        if from == root {
            let links: Vec<String> = s.liens.iter().map(|l| l.bucket.clone()).collect();
            s.cles.iter_mut().for_each(|k| k.droits.retain(|b, _| links.contains(b)));
        }
        match to {
            Some(to) => s.liens.iter_mut().filter(|l| under(&l.dossier)).for_each(|l| l.dossier = format!("{to}{}", &l.dossier[from.len()..])),
            None => {
                let gone: Vec<String> = s.liens.iter().filter(|l| under(&l.dossier)).map(|l| l.bucket.clone()).collect();
                gone.iter().for_each(|b| s.forget(b));
            }
        }
        Ok(())
    })
}

/// Nom de bucket proposé d'après celui du dossier.
fn suggested(folder: &str) -> String {
    let flat = |c: char| match c.to_ascii_lowercase() {
        c if c.is_ascii_alphanumeric() => c,
        'à' | 'â' | 'ä' | 'á' | 'À' | 'Â' => 'a',
        'é' | 'è' | 'ê' | 'ë' | 'É' | 'È' | 'Ê' => 'e',
        'î' | 'ï' | 'í' | 'Î' => 'i',
        'ô' | 'ö' | 'ó' | 'Ô' => 'o',
        'ù' | 'û' | 'ü' | 'ú' | 'Û' => 'u',
        'ç' | 'Ç' => 'c',
        _ => '-',
    };
    let s: String = folder.chars().map(flat).collect();
    let s = s.split('-').filter(|x| !x.is_empty()).collect::<Vec<_>>().join("-");
    let s = s[..s.len().min(63)].trim_end_matches('-').to_string();
    if bucket_name(&s) { s } else { String::new() }
}

pub fn status(sh: &Shared, v: &mut Value) {
    let set = sh.s3.settings.read().unwrap().clone();
    let running = sh.s3.running.lock().unwrap().as_ref().map(|r| r.port);
    let error = sh.s3.error.lock().unwrap().clone();
    let port_form = |label: &str| {
        json!({ "nom": "s3_enable", "libellé": label, "champs": ["port"], "types": { "port": "number" },
                "valeurs": { "port": set.port },
                "aide": { "port": "Port de cet ordinateur" } })
    };
    let folders = sh.s3.running.lock().unwrap().as_ref().map(|r| r.folders.get()).unwrap_or_default();
    // Liens d'après les réglages, même API éteinte ou relecture en cours.
    let mut folders: Vec<Folder> = folders.into_iter().filter(|f| !f.linked || set.liens.iter().any(|l| l.bucket == f.name && l.dossier == f.path)).collect();
    for l in &set.liens {
        if !folders.iter().any(|f| f.linked && f.name == l.bucket) {
            folders.push(Folder { name: l.bucket.clone(), path: l.dossier.clone(), linked: true, state: FolderState::Usable });
        }
    }
    folders.sort_by(|a, b| a.name.cmp(&b.name));
    let (mut forms, mut bucket_forms, mut key_forms) = (vec![], vec![], vec![]);
    if set.active {
        bucket_forms.push(json!({ "nom": "s3_add_bucket", "libellé": "Créer un bucket",
            "panneau": { "titre": "Créer un bucket", "formulaires": [{ "nom": "s3_add_bucket", "libellé": "Créer",
                "texte": "Un bucket est un dossier de /S3. Les logiciels y déposent leurs fichiers ; à la racine, S3 n'accepte que des buckets.",
                "champs": [BUCKET_NAME],
                "aide": { BUCKET_NAME: BUCKET_RULES } }] } }));
        if set.cles.len() < MAX_KEYS {
            key_forms.push(json!({ "nom": "s3_add_key", "libellé": "Créer une clé d'accès",
                "panneau": { "titre": "Créer une clé d'accès", "formulaires": [{ "nom": "s3_add_key", "libellé": "Créer",
                    "texte": "Une clé par logiciel : vous pourrez la révoquer sans toucher aux autres. Son secret ne s'affiche qu'une fois.",
                    "champs": [NAME, DEFAULT_RIGHT, VALIDITY, DAYS],
                    "types": { DEFAULT_RIGHT: "choix", VALIDITY: "choix", DAYS: "number" },
                    "options": { DEFAULT_RIGHT: choices(), VALIDITY: validities() },
                    "valeurs": { DEFAULT_RIGHT: "ecriture", VALIDITY: "illimitee" },
                    "visible_si": { DAYS: [VALIDITY, "autre"] },
                    "aide": { NAME: NAME_HELP, DEFAULT_RIGHT: DEFAULT_HELP, VALIDITY: VALIDITY_HELP, DAYS: DAYS_HELP } }] } }));
        }
        forms.push(json!({ "nom": "s3_scope", "portée": {
            "valeurs": { "portée": set.portee, "adresse publique": set.adresse }, "port": set.port,
            "adresse locale": crate::discovery::lan_ipv4().map(|ip| ip.to_string()) } }));
        if set.portee != Scope::Ordinateur {
            forms.push(json!({ "nom": "s3_certificate", "libellé": "Afficher le certificat", "style": "secondary", "champs": [] }));
        }
        forms.push(port_form("Changer de port"));
        forms.push(json!({ "nom": "s3_disable", "libellé": "Désactiver", "style": "secondary", "champs": [],
            "confirmer": "Désactiver l'API S3 ? Les fichiers et les clés restent ; les logiciels n'y ont plus accès." }));
    } else {
        forms.push(port_form("Activer l'API S3"));
    }
    v[SECTION] = json!({
        "_contenu": {
            "état": match (set.active, running, &error) {
                (false, ..) => json!("désactivée"),
                (_, Some(_), _) => json!("active"),
                (_, _, Some(e)) => json!(format!("arrêtée : {e}")),
                _ => json!("démarrage…"),
            },
            "adresse (endpoint)": running.map(|p| format!("http://localhost:{p}")),
            "adresse sur le réseau local": running.filter(|_| set.portee != Scope::Ordinateur).map(remote_address),
            "adresse depuis internet": running.and_then(|_| public_url(&set)),
            "région": running.map(|_| "us-east-1"),
            "dossier présenté": crate::s3_store::ROOT,
        },
        "_note": "Pour les logiciels de sauvegarde (restic, rclone, Duplicati…). Chaque dossier de /S3 est un « bucket » : créez-en un avant d'envoyer des fichiers. Pour ouvrir un autre dossier : « Mes fichiers », menu ⋯ du dossier, « API S3 ». Une clé d'accès n'ouvre que les buckets permis par ses droits.",
        "_formulaires": forms,
    });
    let now = (sh.clock)();
    v[BUCKETS] = json!({ "_formulaires": bucket_forms, "_contenu": folders.iter().map(|f| {
        let bucket = f.state == FolderState::Usable || f.linked;
        let mut actions = vec![bucket_form(&set, f)];
        if f.linked {
            actions.push(json!({ "nom": "s3_unlink", "libellé": "Retirer", "style": "secondary", "champs": [], "fixes": { "bucket": f.name },
                "infobulle": "Coupe seulement l'accès des logiciels S3. Le dossier et ses fichiers restent en place.",
                "confirmer": "Retirer ce bucket ? Les logiciels n'y auront plus accès ; le dossier et ses fichiers restent en place." }));
        } else if bucket {
            actions.push(json!({ "nom": "s3_delete_bucket", "libellé": "Supprimer", "style": "danger", "champs": [], "fixes": { "bucket": f.name },
                "infobulle": "Supprime le bucket, son dossier et tous ses fichiers. Ils restent récupérables dans l'historique des versions.",
                "confirmer": format!("Supprimer le bucket « {} » et tous ses fichiers ? Les logiciels n'y auront plus accès. Les fichiers restent récupérables dans l'historique des versions.", f.name) }));
        }
        let keys: Vec<String> = set.cles.iter().filter(|k| bucket && !k.expired(now)).filter_map(|k| set.right(k, &f.name).of(&k.nom)).collect();
        json!({
            "bucket": f.name, "dossier": f.path,
            "état": match f.state {
                FolderState::Usable => "utilisable",
                FolderState::BadName => "ignoré : ce nom de dossier n'est pas admis par S3, renommez-le",
                FolderState::Hidden => "ignoré : un bucket relié à un autre dossier porte déjà ce nom",
                FolderState::Missing => "dossier introuvable : renommé, déplacé ou supprimé",
            },
            "clés autorisées": keys,
            "_actions": actions,
        })
    }).collect::<Vec<_>>() });
    let mut keys: Vec<Value> = set.cles.iter().map(|k| json!({
        "nom": k.nom, "identifiant de clé": k.id,
        "état": key_state(k, now),
        "fin de validité": k.validite.map_or(json!("illimitée"), |v| json!(v.end())),
        "créée le": k.le,
        "droits": rights_text(&set, k, &folders),
        "_actions": [key_form(&set, k, &folders), { "nom": "s3_remove_key", "libellé": "Révoquer", "style": "danger", "champs": [], "fixes": { "clé": k.id },
            "infobulle": "Bloque la clé définitivement : le logiciel qui l'utilise perd l'accès. Les fichiers restent en place.",
                       "confirmer": "Révoquer cette clé ? Le logiciel qui l'utilise ne pourra plus accéder à vos fichiers. C'est définitif." }],
    })).collect();
    keys.extend(set.revoquees.iter().rev().filter(|k| k.shown(now)).map(|k| json!({
        "nom": k.nom, "identifiant de clé": k.id,
        "état": "⚫ Révoquée", "fin de validité": k.revoquee, "créée le": k.le, "droits": [], "_gris": true,
        "_actions": [{ "nom": "s3_forget_key", "libellé": "Retirer de la liste",
            "infobulle": "Efface cette ligne de la liste. La clé reste révoquée.", "style": "secondary", "champs": [], "fixes": { "clé": k.id } }],
    })));
    v[KEYS] = json!({ "_contenu": keys, "_formulaires": key_forms });
}

/// Le dossier direct `name` de `/S3` existe-t-il ?
fn in_root(sh: &Shared, name: &str) -> Result<(), String> {
    let mut d = sh.drive.as_ref().ok_or("bucket inconnu")?.lock().unwrap();
    let direct = !matches!(name, "" | "." | "..") && !name.contains(['/', '\\']);
    let found = direct && d.stat(&format!("{}/{name}", crate::s3_store::ROOT)).map_err(|e| e.to_string())?.is_some_and(|m| m.is_dir);
    if found { Ok(()) } else { Err("bucket inconnu".into()) }
}

/// Même action que dans « Mes fichiers ».
fn explorer(sh: &Arc<Shared>, name: &str, v: Value) -> Result<(), String> {
    crate::explorer::action(sh, name, &v).unwrap_or_else(|| Err("bucket inconnu".into())).map(|_| ())
}

/// La liste affichée suit aussitôt.
fn refresh_folders(sh: &Shared) {
    let folders = sh.s3.running.lock().unwrap().as_ref().map(|r| r.folders.clone());
    if let Some(f) = folders {
        f.refresh();
    }
}

fn key_name(s: &str) -> Result<String, String> {
    if s.is_empty() { Err("donnez un nom à cette clé".into()) } else { Ok(s.chars().take(60).collect()) }
}

pub fn action(sh: &Arc<Shared>, name: &str, v: &Value) -> Result<Value, String> {
    let dir = &sh.config.data_dir;
    let text = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").trim().to_string();
    // Réglages enregistrés avant d'être appliqués.
    let change = |f: &dyn Fn(&mut Settings)| -> Result<(), String> {
        let mut s = sh.s3.settings.write().unwrap();
        let mut n = s.clone();
        f(&mut n);
        n.save(dir)?;
        *s = n;
        Ok(())
    };
    match name {
        "s3_enable" => {
            let port = v
                .get("port")
                .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.trim().parse().ok())))
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p >= 1024)
                .ok_or("port : nombre entre 1024 et 65535")?;
            change(&|s| (s.active, s.port) = (true, port))?;
            start(sh);
            match sh.s3.error.lock().unwrap().clone() {
                Some(e) => Err(format!("API S3 : {e}")),
                None => Ok(json!({ "ok": true, "message": format!("API S3 active sur http://localhost:{port}") })),
            }
        }
        "s3_disable" => {
            // Réactivée plus tard, l'API ne se rouvre pas d'elle-même au réseau.
            change(&|s| (s.active, s.portee) = (false, Scope::Ordinateur))?;
            start(sh);
            Ok(json!({ "ok": true, "message": "API S3 désactivée" }))
        }
        "s3_scope" => {
            let to: Scope = serde_json::from_value(json!(text("portée"))).map_err(|_| "portée inconnue : ordinateur, reseau ou internet")?;
            if !sh.s3.settings.read().unwrap().active {
                return Err("activez d'abord l'API S3".into());
            }
            let public = if to == Scope::Internet { Some(public_address(&text(PUBLIC))?) } else { None };
            // Adresse gardée pour une réouverture.
            change(&|s| {
                s.portee = to;
                s.adresse = public.clone().or(s.adresse.take());
            })?;
            start(sh);
            if let Some(e) = sh.s3.error.lock().unwrap().clone() {
                return Err(format!("API S3 : {e}"));
            }
            Ok(json!({ "ok": true, "message": match to {
                Scope::Ordinateur => "API S3 réservée à cet ordinateur",
                Scope::Reseau => "API S3 ouverte au réseau local, en HTTPS",
                Scope::Internet => "API S3 ouverte à Internet, en HTTPS : réglez maintenant la box",
            } }))
        }
        "s3_certificate" => Ok(json!({ "ok": true, "message": "Certificat affiché", "révéler": {
            "titre": "Certificat de l'API S3",
            "texte": ["Enregistrez ce texte dans un fichier s3m.pem sur l'autre machine, puis indiquez-le à votre logiciel : restic --cacert s3m.pem, rclone --ca-cert s3m.pem.",
                      "Il n'est pas secret, mais transmettez-le par un moyen sûr : il prouve à l'autre machine qu'elle parle bien à cet ordinateur."],
            "à copier": Authority::open(dir)?.pem() } })),
        "s3_add_bucket" => {
            let name = text(BUCKET_NAME);
            if !bucket_name(&name) {
                return Err(BUCKET_REFUSED.into());
            }
            let folders = sh.s3.running.lock().unwrap().as_ref().map(|r| r.folders.clone()).ok_or("activez d'abord l'API S3")?;
            folders.store.create_bucket(&name).map_err(|e| match e {
                StoreError::BucketExists => "ce bucket existe déjà".to_string(),
                e => e.to_string(),
            })?;
            folders.refresh();
            Ok(json!({ "ok": true, "message": format!("Bucket créé : {name}") }))
        }
        "s3_link_info" => {
            let path = text("chemin");
            let s = sh.s3.settings.read().unwrap();
            Ok(json!({ "ok": true, "proposé": suggested(path.rsplit('/').next().unwrap_or("")), "active": s.active,
                "clés": s.cles.iter().map(|k| json!([k.id, key_field(k)])).collect::<Vec<_>>() }))
        }
        "s3_link" => {
            let (bucket, path) = (text(BUCKET_NAME), text("chemin"));
            let path = format!("/{}", path.split('/').filter(|x| !x.is_empty()).collect::<Vec<_>>().join("/"));
            if !bucket_name(&bucket) {
                return Err(BUCKET_REFUSED.into());
            }
            crate::explorer::writable(&path)?;
            let root = crate::s3_store::ROOT;
            if path == root || path.starts_with(&format!("{root}/")) {
                return Err("ce dossier est déjà dans /S3 : ses dossiers directs sont des buckets".into());
            }
            let right = Right::parse(&text("droit"))?;
            let cree = {
                let mut d = sh.drive.as_ref().ok_or("choisissez d'abord l'accès à vos fichiers, page Synchronisation")?.lock().unwrap();
                if d.stat(&format!("{root}/{bucket}")).map_err(|e| e.to_string())?.is_some() {
                    return Err("ce bucket existe déjà".into());
                }
                let m = d.stat(&path).map_err(|e| e.to_string())?.filter(|m| m.is_dir).ok_or("choisissez un dossier")?;
                m.created_at
            };
            let key = text("clé");
            store_settings(sh, |s| {
                if s.linked(&bucket) {
                    return Err("ce bucket existe déjà".into());
                }
                s.forget(&bucket);
                s.liens.push(Link { bucket: bucket.clone(), dossier: path.clone(), cree });
                if !key.is_empty() {
                    let k = s.cles.iter_mut().find(|k| k.id == key).ok_or("clé inconnue")?;
                    k.droits.insert(bucket.clone(), right);
                }
                Ok(())
            })?;
            let active = sh.s3.settings.read().unwrap().active;
            Ok(json!({ "ok": true, "message": if !active {
                format!("Bucket créé : {bucket}. Activez l'API S3 pour l'utiliser (mode expert, page API S3)")
            } else if key.is_empty() {
                format!("Bucket créé : {bucket}. Aucune clé n'y a encore accès : réglez ses droits page API S3")
            } else {
                format!("Bucket créé : {bucket}")
            } }))
        }
        "s3_unlink" => {
            let bucket = text("bucket");
            if !sh.s3.settings.read().unwrap().linked(&bucket) {
                return Err("bucket inconnu".into());
            }
            store_settings(sh, |s| {
                s.forget(&bucket);
                Ok(())
            })?;
            Ok(json!({ "ok": true, "message": "Bucket retiré : le dossier et ses fichiers restent en place" }))
        }
        "s3_edit_key" => {
            let id = text("clé");
            // Champ absent : inchangé.
            let name = v.get(NAME).map(|_| key_name(&text(NAME))).transpose()?;
            let validity = match text(VALIDITY).as_str() {
                "" | KEEP => None,
                _ => Some(Validity::parse(v, (sh.clock)())?),
            };
            let fields = v.as_object().ok_or("demande invalide")?;
            let present = present(sh)?;
            store_settings(sh, |s| {
                // Le droit des nouveaux buckets ne change pas celui des présents.
                let links: Vec<String> = s.liens.iter().map(|l| l.bucket.clone()).collect();
                let k = s.cles.iter_mut().find(|k| k.id == id).ok_or("clé inconnue")?;
                k.nom = name.unwrap_or(std::mem::take(&mut k.nom));
                k.validite = validity.unwrap_or(k.validite);
                if let Some(d) = v.get(DEFAULT_RIGHT).and_then(Value::as_str) {
                    let before = std::mem::replace(&mut k.defaut, Right::parse(d)?);
                    if before != k.defaut {
                        present.into_iter().filter(|b| !links.contains(b)).for_each(|b| _ = k.droits.entry(b).or_insert(before));
                    }
                }
                for (n, r) in fields {
                    if let (Some(b), Some(r)) = (n.strip_prefix("bucket « ").and_then(|n| n.strip_suffix(" »")), r.as_str()) {
                        k.droits.insert(b.into(), Right::parse(r)?);
                    }
                }
                Ok(())
            })?;
            Ok(json!({ "ok": true, "message": "Clé modifiée" }))
        }
        "s3_edit_bucket" => {
            let (from, folder, to) = (text("bucket"), text("dossier"), text(BUCKET_NAME));
            if !bucket_name(&to) {
                return Err(BUCKET_REFUSED.into());
            }
            let (link, rights) = {
                let s = sh.s3.settings.read().unwrap();
                if to != from && s.linked(&to) {
                    return Err("ce bucket existe déjà".into());
                }
                let rights = s.cles.iter().filter_map(|k| Some((k.id.clone(), v.get(key_field(k))?.as_str()?)));
                let rights = rights.map(|(id, r)| Ok((id, Right::parse(r)?))).collect::<Result<Vec<_>, String>>()?;
                // Un dossier de /S3 peut porter le nom d'un bucket relié.
                (s.liens.iter().any(|l| l.bucket == from && (folder.is_empty() || l.dossier == folder)), rights)
            };
            let root = crate::s3_store::ROOT;
            if !link {
                in_root(sh, &from)?;
            }
            if to != from {
                let taken = {
                    let mut d = sh.drive.as_ref().ok_or("bucket inconnu")?.lock().unwrap();
                    d.stat(&format!("{root}/{to}")).map_err(|e| e.to_string())?.is_some()
                };
                if taken {
                    return Err("ce bucket existe déjà".into());
                }
                if !link {
                    explorer(sh, "explorer_move", json!({ "de": format!("{root}/{from}"), "vers": format!("{root}/{to}") }))?;
                }
            }
            store_settings(sh, |s| {
                if link && to != from {
                    s.relabel(&from, &to);
                }
                for (id, r) in rights {
                    if let Some(k) = s.cles.iter_mut().find(|k| k.id == id) {
                        k.droits.insert(to.clone(), r);
                    }
                }
                Ok(())
            })?;
            refresh_folders(sh);
            Ok(json!({ "ok": true, "message": "Bucket modifié" }))
        }
        "s3_delete_bucket" => {
            let bucket = text("bucket");
            // Nom vérifié d'abord : vide, il désignerait tout /S3.
            if !bucket_name(&bucket) || sh.s3.settings.read().unwrap().linked(&bucket) {
                return Err("bucket inconnu".into());
            }
            in_root(sh, &bucket)?;
            explorer(sh, "explorer_delete", json!({ "chemin": format!("{}/{bucket}", crate::s3_store::ROOT) }))?;
            refresh_folders(sh);
            Ok(json!({ "ok": true, "message": format!("Bucket supprimé : {bucket}") }))
        }
        "s3_add_key" => {
            let defaut = match text(DEFAULT_RIGHT).as_str() {
                "" => Right::Ecriture,
                r => Right::parse(r)?,
            };
            let nom = key_name(&text(NAME))?;
            let validite = Validity::parse(v, (sh.clock)())?;
            if sh.s3.settings.read().unwrap().cles.len() >= MAX_KEYS {
                return Err(format!("{MAX_KEYS} clés au plus : révoquez-en une"));
            }
            let k = AccessKey { defaut, droits: BTreeMap::new(), nom, id: format!("S3M{}", random_text(17)?), secret: random_text(40)?, le: (sh.clock)(), validite };
            change(&|s| s.cles.push(k.clone()))?;
            let s = sh.s3.settings.read().unwrap().clone();
            let address = match (public_url(&s), s.portee) {
                (Some(u), _) => format!("{u}\nendpoint (LAN) = {}", remote_address(s.port)),
                (None, Scope::Ordinateur) => format!("http://localhost:{}", s.port),
                (None, _) => remote_address(s.port),
            };
            Ok(json!({ "ok": true, "message": "Clé d'accès créée", "révéler": {
                "titre": "Clé d'accès S3",
                "texte": ["Copiez ces réglages dans votre logiciel : le secret ne sera plus affiché."],
                "à copier": format!("endpoint = {address}\nregion = us-east-1\naccess_key_id = {}\nsecret_access_key = {}", k.id, k.secret) } }))
        }
        "s3_remove_key" => {
            let id = text("clé");
            let now = (sh.clock)();
            store_settings(sh, |s| {
                let at = s.cles.iter().position(|k| k.id == id).ok_or("clé inconnue")?;
                let k = s.cles.remove(at);
                s.revoquees.retain(|k| k.shown(now));
                s.revoquees.push(Revoked { nom: k.nom, id: k.id, le: k.le, revoquee: now });
                Ok(())
            })?;
            Ok(json!({ "ok": true, "message": "Clé révoquée" }))
        }
        "s3_forget_key" => {
            let id = text("clé");
            if !sh.s3.settings.read().unwrap().revoquees.iter().any(|k| k.id == id) {
                return Err("clé inconnue".into());
            }
            change(&|s| s.revoquees.retain(|k| k.id != id))?;
            Ok(json!({ "ok": true, "message": "Clé retirée de la liste" }))
        }
        _ => Err(format!("action inconnue : {name}")),
    }
}

/// ETag d'un objet envoyé en plusieurs parties, pour les essais.
#[doc(hidden)]
pub fn multipart_etag(parts: &[&[u8]]) -> String {
    let sums: Vec<u8> = parts.iter().flat_map(|p| hex::decode(md5_hex(p)).expect("hex")).collect();
    format!("{}-{}", md5_hex(&sums), parts.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `protocols.api-s3#acces-distant` : un appareil n'occupe pas toutes les
    /// connexions ; une connexion fermée rend sa place.
    #[test]
    fn one_device_cannot_take_every_remote_connection() {
        let peers = Peers::default();
        let (a, b) = ("192.168.1.10".parse().unwrap(), "192.168.1.11".parse().unwrap());
        let mut held: Vec<Seat> = (0..MAX_PER_PEER).map(|_| peers.enter(&a).unwrap()).collect();
        assert!(peers.enter(&a).is_none());
        assert!(peers.enter(&b).is_some(), "un autre appareil passe");
        held.pop();
        let last = peers.enter(&a);
        assert!(last.is_some());
        drop((held, last));
        assert!(peers.0.lock().unwrap().is_empty());
    }
}
