//! Secrets du Nœud chiffrés sur le disque (`deploiement.configuration-noeud`) :
//! alertes, MFA des Utilisateurs et MFA de l'opérateur, dans `secrets.bin`.
//! Convertit les anciens fichiers en clair au démarrage.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use s3m_protocol::node_config::{open_local, seal_local, NodeConfig};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::alerts::AlertConfig;
use crate::daemon::SavedState;
use crate::node2fa;
use crate::user2fa::TwoFa;

const FILE: &str = "secrets.bin";

/// Contenu chiffré de `secrets.bin`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Secrets {
    pub alerts: AlertConfig,
    /// MFA des Utilisateurs, par `user_id` (hex).
    pub users: BTreeMap<String, TwoFa>,
    /// MFA de l'opérateur et actions critiques différées.
    pub operator: node2fa::State,
    /// Le mot de passe SMTP actuel a été écrit en clair dans `node.json`.
    pub smtp_was_plain: bool,
    /// Dernière configuration publiable (celle qui tenait dans la limite).
    pub config: Option<NodeConfig>,
    /// Utilisateurs dont le MFA est inconnu depuis la perte de ce fichier :
    /// leurs opérations protégées sont refusées.
    pub unknown_users: BTreeSet<String>,
    pub recovery: Option<Recovery>,
}

/// Reprise en cours après la perte du fichier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Recovery {
    pub since: u64,
    /// Configuration relue dans l'annuaire (ou absente).
    pub config_done: bool,
    /// MFA des Utilisateurs relu dans le snapshot (ou snapshot absent).
    pub users_done: bool,
}

impl Recovery {
    pub fn pending(&self) -> bool {
        !(self.config_done && self.users_done)
    }
}

/// Fichier des secrets ouvert.
pub struct Store {
    dir: PathBuf,
    key: [u8; 32],
    data: Secrets,
    /// Dernière écriture en échec : à refaire au prochain appel.
    dirty: bool,
}

impl Store {
    pub fn get(&self) -> &Secrets {
        &self.data
    }

    /// Modifie les secrets ; écrits aussitôt s'ils ont changé.
    pub fn update(&mut self, f: impl FnOnce(&mut Secrets)) -> Result<(), String> {
        let before = self.data.clone();
        f(&mut self.data);
        if !self.dirty && self.data == before {
            return Ok(());
        }
        self.dirty = true;
        write(&self.dir, &self.key, &self.data)?;
        self.dirty = false;
        Ok(())
    }
}

fn read(path: &Path, key: &[u8; 32]) -> Result<Option<Secrets>, ReadError> {
    let blob = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ReadError::Io(e.to_string())),
    };
    let clear = open_local(key, &blob).map_err(|_| ReadError::Unreadable)?;
    serde_json::from_slice(&clear).map(Some).map_err(|_| ReadError::Unreadable)
}

enum ReadError {
    /// Disque : le contenu n'est pas en cause.
    Io(String),
    /// Abîmé, ou écrit sous une autre phrase.
    Unreadable,
}

/// Écriture atomique.
fn write(dir: &Path, key: &[u8; 32], s: &Secrets) -> Result<(), String> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let clear = serde_json::to_vec(s).map_err(|e| e.to_string())?;
    let blob = seal_local(key, &clear, &nonce).map_err(|e| e.to_string())?;
    let (path, tmp) = (dir.join(FILE), dir.join(format!("{FILE}.tmp")));
    let put = || {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        s3m_protocol::vault::restrict(&tmp);
        f.write_all(&blob)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &path)
    };
    put().map_err(|e: std::io::Error| format!("secrets.bin : {e}"))
}

/// Ce que l'ouverture a fait, pour le journal.
#[derive(Debug, Default)]
pub struct Opened {
    pub notes: Vec<String>,
}

/// Fichiers en clair d'une version antérieure, à convertir.
pub struct Legacy<'a> {
    /// `node.json` d'origine.
    pub config_file: Option<&'a Path>,
    /// Alertes de la configuration chargée.
    pub alerts: &'a AlertConfig,
    /// Numéro de série du TOTP dérivé (`admin_totp_serial`).
    pub totp_serial: u32,
    /// État enregistré, dont le MFA est retiré après conversion.
    pub state: Option<&'a mut SavedState>,
}

/// Ouvre `secrets.bin`, reprend les secrets trouvés en clair, puis rend le
/// MFA à `state`. L'ordre compte : chiffrer, relire, et seulement alors
/// retirer du clair.
pub fn open(dir: &Path, priv_node: &[u8; 32], legacy: Legacy<'_>, now: u64) -> Result<(Store, Opened), String> {
    let path = dir.join(FILE);
    let mut out = Opened::default();
    let mut lost = false;
    let found = match read(&path, priv_node) {
        Ok(f) => f,
        Err(ReadError::Io(e)) => return Err(format!("secrets.bin : {e}")),
        Err(ReadError::Unreadable) => {
            let aside = dir.join(format!("{FILE}.illisible-{now}"));
            std::fs::rename(&path, &aside).map_err(|e| format!("secrets.bin : {e}"))?;
            out.notes.push(format!("encrypted secrets unreadable: file kept as {}", aside.display()));
            lost = true;
            None
        }
    };
    let state_known = legacy.state.is_some();
    let mut state = legacy.state;
    // Fichier effacé alors que `state.json` le disait présent : perdu aussi.
    if found.is_none() && !lost && state.as_ref().is_some_and(|s| s.mfa_in_secrets) {
        out.notes.push("encrypted secrets missing".into());
        lost = true;
    }
    let first = found.is_none();
    let mut data = found.unwrap_or_default();

    let raw: Option<Value> = legacy
        .config_file
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok());
    let has = |k: &str| raw.as_ref().is_some_and(|v| v.get(k).is_some());
    // Section ajoutée à la main ou d'une version antérieure : elle l'emporte.
    if has("alerts") || (first && raw.is_none()) {
        data.alerts = legacy.alerts.clone();
        data.smtp_was_plain = has("alerts") && data.alerts.smtp_password.is_some();
    }
    let old_ops = node2fa::load_legacy(dir);
    if first && !lost && (old_ops.is_some() || state_known) {
        let old = old_ops.clone().unwrap_or_default();
        // Ancien secret, dérivé de la phrase : copié, l'ancien code reste valable.
        let secret = s3m_core::symmetric_suite::derive_admin_totp_secret(priv_node, legacy.totp_serial)
            .map_err(|e| e.to_string())?;
        data.operator = old.convert(secret, legacy.totp_serial);
    }
    if let Some(s) = state.as_deref_mut() {
        for u in &mut s.users {
            match u.twofa.take() {
                Some(t) => {
                    data.users.entry(u.user_id.clone()).or_insert(t);
                }
                None if lost => {
                    data.unknown_users.insert(u.user_id.clone());
                }
                None => {}
            }
        }
    }
    if lost {
        data.recovery = Some(Recovery { since: now, ..Default::default() });
    }

    write(dir, priv_node, &data)?;
    match read(&path, priv_node) {
        Ok(Some(back)) if back == data => {}
        _ => return Err("secrets.bin : relecture différente de l'écriture".into()),
    }
    // Clair retiré, une fois le chiffré relu.
    if let (Some(p), true) = (legacy.config_file, has("alerts") || has("admin_totp_serial")) {
        crate::settings::edit_raw(p, |f| {
            if let Some(o) = f.as_object_mut() {
                o.shift_remove("alerts");
                o.shift_remove("admin_totp_serial");
            }
        })?;
        out.notes.push("plain-text alert settings moved to the encrypted secrets".into());
    }
    if let Some(s) = state {
        let state_path = dir.join("state.json");
        if state_path.exists() {
            s.mfa_in_secrets = true;
            crate::daemon::save_state(&state_path, s).map_err(|e| e.to_string())?;
        }
        // Rendu à l'état en mémoire (jamais réécrit en clair).
        for u in &mut s.users {
            u.twofa = data.users.get(&u.user_id).cloned();
        }
    }
    if old_ops.is_some() {
        node2fa::remove_legacy(dir);
    }
    Ok((Store { dir: dir.to_path_buf(), key: *priv_node, data, dirty: false }, out))
}

/// Assistant de premier lancement : garde le secret TOTP montré à l'écran.
/// Un fichier existant illisible est traité au démarrage ([`open`]).
pub fn enrol(dir: &Path, priv_node: &[u8; 32], totp: [u8; 20]) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut data = match read(&dir.join(FILE), priv_node) {
        Ok(d) => d.unwrap_or_default(),
        Err(ReadError::Io(e)) => return Err(e),
        // Autre phrase : ce dossier servait à un autre Nœud.
        Err(ReadError::Unreadable) => {
            let now = crate::daemon::unix_now();
            std::fs::rename(dir.join(FILE), dir.join(format!("{FILE}.illisible-{now}"))).map_err(|e| e.to_string())?;
            Secrets::default()
        }
    };
    data.operator.set_totp(totp);
    write(dir, priv_node, &data)
}
