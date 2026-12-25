//! Coffre local des phrases secrètes (`deploiement.packaging#coffre-local`).
//!
//! Une phrase (`user.seed`, `node.seed`) est gardée :
//! - en clair (`<fichier>` lui-même, droits restreints) : mode historique ;
//! - dans le magasin du système (Gestionnaire d'identification Windows,
//!   Trousseau macOS) : `<fichier>.coffre` ne contient que la référence ;
//! - sous une phrase de passe : `<fichier>.coffre` contient la phrase
//!   chiffrée (Argon2id → ChaCha20-Poly1305). Le programme démarre alors
//!   verrouillé jusqu'à la saisie de la phrase de passe (localement, ou à
//!   distance pour un Nœud : clé de déverrouillage en clair, `unlock_key`).
//!
//! Le fichier en clair n'est supprimé qu'après relecture réussie du coffre.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Service du magasin du système.
pub const SERVICE: &str = "S3m";

/// Où est gardée une phrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Storage {
    /// Fichier en clair.
    Plain,
    /// Magasin du système.
    System,
    /// Chiffrée sous une phrase de passe.
    Passphrase,
    /// Fichier du coffre abîmé : à réparer, jamais à remplacer d'office.
    Unreadable,
    /// Aucune phrase.
    Missing,
}

impl Storage {
    pub fn label(self) -> &'static str {
        match self {
            Storage::Plain => "fichier en clair",
            Storage::System => "coffre du système",
            Storage::Passphrase => "phrase de passe",
            Storage::Unreadable => "coffre illisible",
            Storage::Missing => "aucune",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("phrase verrouillée : phrase de passe nécessaire")]
    Locked,
    #[error("phrase de passe incorrecte")]
    BadPassphrase,
    #[error("coffre du système indisponible : {0}")]
    System(String),
    #[error("coffre illisible : {0}")]
    Format(String),
    #[error("E/S : {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Serialize, Deserialize, Default)]
struct VaultFile {
    v: u32,
    /// "systeme" ou "phrase".
    mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    compte: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    sel: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    nonce: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    chiffre: String,
    /// Clé de déverrouillage à distance (graine Ed25519 en clair) : identité
    /// libp2p du Nœud verrouillé, distincte de la sienne.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    deverrouillage: String,
}

/// Clés dérivées des phrases de passe saisies (réécriture sans redemande).
type Keys = HashMap<PathBuf, ([u8; 16], [u8; 32])>;
static KEYS: Mutex<Option<Keys>> = Mutex::new(None);

fn vault_path(seed: &Path) -> PathBuf {
    let mut p = seed.as_os_str().to_owned();
    p.push(".coffre");
    PathBuf::from(p)
}

/// Choix explicite du clair : plus de migration automatique.
fn plain_marker(seed: &Path) -> PathBuf {
    let mut p = seed.as_os_str().to_owned();
    p.push(".clair");
    PathBuf::from(p)
}

/// Nom d'une phrase dans le magasin du système : tiré au hasard. Jusqu'à la
/// 0.1.0-beta.5 il venait du chemin, et une identité ajoutée à la place d'une
/// identité archivée remplaçait sa phrase.
fn new_account(seed: &Path) -> String {
    format!("{}:{}", seed.file_name().unwrap_or_default().to_string_lossy(), hex::encode(random::<16>()))
}

/// Une autre identité rangée à côté désigne-t-elle la même entrée du
/// magasin ? (Rangements antérieurs à la 0.1.0-beta.6.) Dans le doute, oui :
/// l'entrée est gardée.
fn shared(seed: &Path, acc: &str) -> bool {
    let vault = vault_path(seed);
    let (Some(name), Some(dir)) = (vault.file_name(), vault.parent()) else { return true };
    let Some(Ok(siblings)) = dir.parent().map(std::fs::read_dir) else { return false };
    siblings.flatten().map(|e| e.path()).filter(|d| d.file_name() != dir.file_name()).any(|d| {
        match std::fs::read(d.join(name)) {
            Ok(b) => serde_json::from_slice::<VaultFile>(&b).map_or(true, |v| v.compte == acc),
            // Pas un dossier d'identité.
            Err(e) => !matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory),
        }
    })
}

/// Efface l'entrée `acc`, que `seed` n'utilise plus, sauf si une autre
/// identité en a besoin.
fn release(seed: &Path, acc: &str) {
    if !acc.is_empty() && !shared(seed, acc) {
        sys_delete(acc);
    }
}

/// Range `words` sous un nom neuf, relu, puis désigné par le fichier du
/// coffre ; l'entrée précédente ne part qu'ensuite. En cas d'échec, rien n'a
/// changé.
fn sys_store(seed: &Path, words: &str) -> Result<(), VaultError> {
    let old = load(seed)?;
    let acc = new_account(seed);
    let stored = (|| {
        sys_set(&acc, words)?;
        if sys_get(&acc)?.trim() != words.trim() {
            return Err(VaultError::System("relecture différente".into()));
        }
        save(seed, &VaultFile { v: 1, mode: "systeme".into(), compte: acc.clone(), ..Default::default() })
    })();
    if stored.is_err() {
        sys_delete(&acc);
    } else if let Some(o) = old {
        release(seed, &o.compte);
    }
    stored
}

fn load(seed: &Path) -> Result<Option<VaultFile>, VaultError> {
    match std::fs::read(vault_path(seed)) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|e| VaultError::Format(e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn save(seed: &Path, v: &VaultFile) -> Result<(), VaultError> {
    let p = vault_path(seed);
    let tmp = p.with_extension("coffre.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(v).map_err(|e| VaultError::Format(e.to_string()))?)?;
    restrict(&tmp);
    std::fs::rename(&tmp, &p)?;
    Ok(())
}

/// Droits restreints au propriétaire (Unix : 0600).
pub fn restrict(p: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = p;
}

/// Répertoire réservé au compte (Unix : 0700), créé s'il manque
/// (`deploiement.packaging#ligne-de-commande`).
pub fn private_dir(p: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Dossier d'un autre compte (conteneur, partage) : laissé tel quel.
        let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Écrit un fichier secret, réservé au compte avant d'en recevoir le contenu,
/// et remplace l'ancien d'un coup.
pub fn write_private(p: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(&tmp)?, content)?;
    std::fs::rename(&tmp, p)
}

/// Où est gardée la phrase de `seed`.
pub fn storage(seed: &Path) -> Storage {
    match load(seed) {
        Ok(Some(v)) if v.mode == "systeme" => Storage::System,
        Ok(Some(_)) => Storage::Passphrase,
        Err(_) => Storage::Unreadable,
        _ if seed.exists() => Storage::Plain,
        _ => Storage::Missing,
    }
}

/// Le magasin du système est-il utilisable ici ?
pub fn system_available() -> bool {
    #[cfg(feature = "memory-vault")]
    if memory::enabled() {
        return true;
    }
    #[cfg(all(feature = "secret-service", target_os = "linux"))]
    return crate::secret_service::available();
    #[cfg(not(all(feature = "secret-service", target_os = "linux")))]
    cfg!(any(windows, target_os = "macos"))
}

/// Les phrases y vont-elles d'office ? Pas sous Linux : le trousseau du
/// bureau manque hors de la session graphique, l'utilisateur choisit
/// (`deploiement.packaging#trousseau-linux`).
pub fn automatic() -> bool {
    // Essais : jamais d'office dans le vrai magasin du développeur.
    #[cfg(feature = "memory-vault")]
    return memory::enabled();
    #[cfg(not(feature = "memory-vault"))]
    cfg!(any(windows, target_os = "macos"))
}

/// Nouvel essai demandé par l'utilisateur : un trousseau verrouillé peut de
/// nouveau demander son mot de passe.
pub fn retry() {
    #[cfg(all(feature = "secret-service", target_os = "linux"))]
    crate::secret_service::retry();
}

/// Magasin du système simulé en mémoire, pour les tests seulement.
#[cfg(feature = "memory-vault")]
pub mod memory {
    use super::VaultError;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Store {
        entries: HashMap<String, String>,
        locked: bool,
    }
    static STORE: Mutex<Option<Store>> = Mutex::new(None);

    pub fn enable() {
        STORE.lock().unwrap().get_or_insert_with(Store::default);
    }

    pub(super) fn enabled() -> bool {
        STORE.lock().unwrap().is_some()
    }

    fn with<T>(f: impl FnOnce(&mut Store) -> T) -> Result<T, VaultError> {
        let mut s = STORE.lock().unwrap();
        let s = s.as_mut().expect("activé");
        if s.locked {
            return Err(VaultError::System("verrouillé".into()));
        }
        Ok(f(s))
    }

    /// Magasin verrouillé : plus rien ne s'y lit ni ne s'y écrit.
    pub fn lock(on: bool) {
        STORE.lock().unwrap().as_mut().expect("activé").locked = on;
    }

    pub fn set(acc: &str, words: &str) -> Result<(), VaultError> {
        with(|s| drop(s.entries.insert(acc.into(), words.into())))
    }

    pub(super) fn get(acc: &str) -> Result<String, VaultError> {
        with(|s| s.entries.get(acc).cloned())?.ok_or_else(|| VaultError::System("entrée absente".into()))
    }

    pub(super) fn delete(acc: &str) {
        let _ = with(|s| s.entries.remove(acc));
    }

    pub fn len() -> usize {
        STORE.lock().unwrap().as_ref().map_or(0, |s| s.entries.len())
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn sys_entry(acc: &str) -> Result<keyring::Entry, VaultError> {
    keyring::Entry::new(SERVICE, acc).map_err(|e| VaultError::System(e.to_string()))
}

fn sys_get(acc: &str) -> Result<String, VaultError> {
    #[cfg(feature = "memory-vault")]
    if memory::enabled() {
        return memory::get(acc);
    }
    #[cfg(any(windows, target_os = "macos"))]
    return sys_entry(acc)?.get_password().map_err(|e| VaultError::System(e.to_string()));
    #[cfg(all(feature = "secret-service", target_os = "linux"))]
    return crate::secret_service::get(acc).map_err(VaultError::System);
    #[cfg(not(any(windows, target_os = "macos", all(feature = "secret-service", target_os = "linux"))))]
    {
        let _ = acc;
        Err(VaultError::System("pas de magasin du système pris en charge".into()))
    }
}

fn sys_set(acc: &str, words: &str) -> Result<(), VaultError> {
    #[cfg(feature = "memory-vault")]
    if memory::enabled() {
        return memory::set(acc, words);
    }
    #[cfg(any(windows, target_os = "macos"))]
    return sys_entry(acc)?.set_password(words).map_err(|e| VaultError::System(e.to_string()));
    #[cfg(all(feature = "secret-service", target_os = "linux"))]
    return crate::secret_service::set(acc, words).map_err(VaultError::System);
    #[cfg(not(any(windows, target_os = "macos", all(feature = "secret-service", target_os = "linux"))))]
    {
        let _ = (acc, words);
        Err(VaultError::System("pas de magasin du système pris en charge".into()))
    }
}

fn sys_delete(acc: &str) {
    #[cfg(feature = "memory-vault")]
    if memory::enabled() {
        return memory::delete(acc);
    }
    #[cfg(any(windows, target_os = "macos"))]
    if let Ok(e) = sys_entry(acc) {
        let _ = e.delete_credential();
    }
    #[cfg(all(feature = "secret-service", target_os = "linux"))]
    if let Err(e) = crate::secret_service::delete(acc) {
        eprintln!("{}", crate::i18n::tr(&format!("trousseau : entrée pas effacée ({e})")));
    }
    #[cfg(not(any(windows, target_os = "macos", all(feature = "secret-service", target_os = "linux"))))]
    let _ = acc;
}

fn derive(pass: &str, salt: &[u8; 16]) -> Result<[u8; 32], VaultError> {
    let mut k = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(pass.as_bytes(), salt, &mut k)
        .map_err(|e| VaultError::Format(e.to_string()))?;
    Ok(k)
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("CSPRNG du système");
    b
}

fn seal(key: &[u8; 32], words: &str) -> Result<(String, String), VaultError> {
    let nonce: [u8; 12] = random();
    let ct = ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(Nonce::from_slice(&nonce), words.as_bytes())
        .map_err(|_| VaultError::Format("chiffrement".into()))?;
    Ok((hex::encode(nonce), hex::encode(ct)))
}

fn open(key: &[u8; 32], v: &VaultFile) -> Result<String, VaultError> {
    let f = |e: hex::FromHexError| VaultError::Format(e.to_string());
    let nonce = hex::decode(&v.nonce).map_err(f)?;
    let ct = hex::decode(&v.chiffre).map_err(f)?;
    if nonce.len() != 12 {
        return Err(VaultError::Format("nonce".into()));
    }
    let pt = Zeroizing::new(
        ChaCha20Poly1305::new(Key::from_slice(key))
            .decrypt(Nonce::from_slice(&nonce), ct.as_slice())
            .map_err(|_| VaultError::BadPassphrase)?,
    );
    String::from_utf8(pt.to_vec()).map_err(|e| VaultError::Format(e.to_string()))
}

fn remember(seed: &Path, salt: [u8; 16], key: [u8; 32]) {
    KEYS.lock().unwrap().get_or_insert_with(HashMap::new).insert(seed.to_path_buf(), (salt, key));
}

fn remembered(seed: &Path) -> Option<([u8; 16], [u8; 32])> {
    KEYS.lock().unwrap().as_ref()?.get(seed).copied()
}

/// Phrases transmises par le processus parent (redémarrage sans
/// redemander la phrase de passe).
static PROVIDED: Mutex<Option<HashMap<PathBuf, Zeroizing<String>>>> = Mutex::new(None);

/// Fournit la phrase déjà déverrouillée.
pub fn provide(seed: &Path, words: &str) {
    PROVIDED
        .lock()
        .unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(seed.to_path_buf(), Zeroizing::new(words.trim().to_string()));
}

/// Lit la phrase ; `Locked` si une phrase de passe est nécessaire et n'a pas
/// encore été saisie dans ce processus.
pub fn read(seed: &Path) -> Result<String, VaultError> {
    match load(seed)? {
        None => Ok(std::fs::read_to_string(seed)?),
        Some(v) if v.mode == "systeme" => sys_get(&v.compte),
        Some(v) => match remembered(seed) {
            Some((_, key)) => open(&key, &v),
            None => PROVIDED
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|m| m.get(seed))
                .map(|w| w.to_string())
                .ok_or(VaultError::Locked),
        },
    }
}

/// Déverrouille avec la phrase de passe (gardée dérivée en mémoire).
pub fn unlock(seed: &Path, pass: &str) -> Result<String, VaultError> {
    let v = load(seed)?.filter(|v| v.mode == "phrase").ok_or(VaultError::Format("pas de phrase de passe".into()))?;
    let salt: [u8; 16] = hex::decode(&v.sel)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or(VaultError::Format("sel".into()))?;
    let key = derive(pass, &salt)?;
    let words = open(&key, &v)?;
    remember(seed, salt, key);
    Ok(words)
}

/// Efface le fichier en clair (réécrit avant suppression).
fn shred(p: &Path) {
    if let Ok(m) = std::fs::metadata(p) {
        let _ = std::fs::write(p, vec![0u8; m.len() as usize]);
    }
    let _ = std::fs::remove_file(p);
}

/// Range la phrase dans le magasin du système ; rend la main sans rien
/// changer si le magasin ne relit pas la même phrase.
pub fn protect_system(seed: &Path, words: &str) -> Result<(), VaultError> {
    sys_store(seed, words)?;
    let _ = std::fs::remove_file(plain_marker(seed));
    shred(seed);
    Ok(())
}

/// Chiffre la phrase sous `pass` ; `with_unlock_key` crée la clé de
/// déverrouillage à distance (Nœud).
pub fn protect_passphrase(seed: &Path, words: &str, pass: &str, with_unlock_key: bool) -> Result<(), VaultError> {
    if pass.chars().count() < 8 {
        return Err(VaultError::Format("phrase de passe trop courte (8 caractères au moins)".into()));
    }
    let salt: [u8; 16] = random();
    let key = derive(pass, &salt)?;
    let (nonce, chiffre) = seal(&key, words)?;
    let old = load(seed)?;
    let deverrouillage = match &old {
        Some(o) if !o.deverrouillage.is_empty() => o.deverrouillage.clone(),
        _ if with_unlock_key => hex::encode(random::<32>()),
        _ => String::new(),
    };
    let v = VaultFile { v: 1, mode: "phrase".into(), sel: hex::encode(salt), nonce, chiffre, deverrouillage, ..Default::default() };
    if open(&key, &v)?.trim() != words.trim() {
        return Err(VaultError::Format("relecture différente".into()));
    }
    save(seed, &v)?;
    if let Some(o) = old.filter(|o| o.mode == "systeme") {
        release(seed, &o.compte);
    }
    remember(seed, salt, key);
    let _ = std::fs::remove_file(plain_marker(seed));
    shred(seed);
    Ok(())
}

/// Remet la phrase en clair (export, retour au mode historique).
pub fn to_plain(seed: &Path, words: &str) -> Result<(), VaultError> {
    std::fs::write(seed, format!("{}\n", words.trim()))?;
    restrict(seed);
    if let Some(o) = load(seed)? {
        std::fs::remove_file(vault_path(seed))?;
        release(seed, &o.compte);
    }
    std::fs::write(plain_marker(seed), "phrase laissée en clair à la demande de l'utilisateur
")?;
    Ok(())
}

/// Remplace la phrase en gardant le mode de rangement (rotation
/// d'identité). Phrase de passe : la clé saisie dans ce processus sert.
pub fn write(seed: &Path, words: &str) -> Result<(), VaultError> {
    match load(seed)? {
        None => {
            std::fs::write(seed, format!("{}\n", words.trim()))?;
            restrict(seed);
            Ok(())
        }
        Some(v) if v.mode == "systeme" => sys_store(seed, words),
        Some(mut v) => {
            let (salt, key) = remembered(seed).ok_or(VaultError::Locked)?;
            let (nonce, chiffre) = seal(&key, words)?;
            v.sel = hex::encode(salt);
            v.nonce = nonce;
            v.chiffre = chiffre;
            save(seed, &v)
        }
    }
}

/// Enregistre la phrase d'une identité créée, reprise ou ressaisie. Là où le
/// magasin du système sert d'office, elle y va directement, sans passer par
/// un fichier en clair ; celui-ci ne sert que si le magasin refuse.
pub fn create(seed: &Path, words: &str) -> Result<(), VaultError> {
    let st = storage(seed);
    if !matches!(st, Storage::Missing | Storage::Plain) {
        return write(seed, words);
    }
    if automatic() && !plain_marker(seed).exists() {
        match protect_system(seed, words.trim()) {
            Ok(()) => return Ok(()),
            Err(e) => eprintln!("coffre du système : {e} — phrase laissée en clair"),
        }
    }
    if st == Storage::Plain {
        return write(seed, words);
    }
    Ok(write_private(seed, format!("{}\n", words.trim()).as_bytes())?)
}

/// Range `words` dans `seed` comme l'est la phrase `model` : magasin du
/// système si elle y est, sinon fichier réservé au compte.
pub fn write_like(model: &Path, seed: &Path, words: &str) -> Result<(), VaultError> {
    match storage(model) {
        Storage::System => sys_store(seed, words),
        _ => Ok(write_private(seed, words.trim().as_bytes())?),
    }
}

/// Remet une phrase ressaisie par l'utilisateur, même si le fichier du coffre
/// est abîmé ou vient d'un ordinateur dont le magasin n'existe pas ici (il
/// est alors gardé à part).
pub fn repair(seed: &Path, words: &str) -> Result<(), VaultError> {
    let st = storage(seed);
    if st != Storage::Unreadable && !(st == Storage::System && !system_available()) {
        return create(seed, words);
    }
    let vault = vault_path(seed);
    let aside = vault.with_extension("coffre.abime");
    std::fs::rename(&vault, &aside)?;
    create(seed, words).inspect_err(|_| {
        let _ = std::fs::rename(&aside, &vault);
    })
}

/// Supprime la phrase où qu'elle soit (identité retirée).
pub fn remove(seed: &Path) {
    if let Ok(Some(o)) = load(seed) {
        let _ = std::fs::remove_file(vault_path(seed));
        release(seed, &o.compte);
    }
    let _ = std::fs::remove_file(plain_marker(seed));
    let _ = std::fs::remove_file(seed);
}

/// Migration au démarrage des exécutables : une phrase en clair passe dans
/// le magasin du système quand il existe. Rend le rangement final.
pub fn auto_protect(seed: &Path) -> Storage {
    if storage(seed) == Storage::Plain && automatic() && !plain_marker(seed).exists() {
        if let Ok(words) = std::fs::read_to_string(seed) {
            if let Err(e) = protect_system(seed, words.trim()) {
                eprintln!("coffre du système : {e} — phrase laissée en clair");
            }
        }
    }
    storage(seed)
}

/// Clé de déverrouillage à distance (graine Ed25519), si créée.
pub fn unlock_key(seed: &Path) -> Option<[u8; 32]> {
    hex::decode(load(seed).ok()??.deverrouillage).ok()?.try_into().ok()
}
