//! 2FA de l'opérateur du Nœud (`deploiement.packaging#2fa-noeud`) : une fois
//! activé (code confirmé), les actions critiques du dashboard s'exécutent
//! aussitôt avec un code valide ; sans code (ou 2FA non activé), elles sont
//! différées de 72 h, annulables, notées au journal et signalées par les
//! alertes de l'opérateur.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use s3m_protocol::mfa::SecurityKey;

/// Délai d'une action critique sans code 2FA.
pub const DEFER_S: u64 = 72 * 3600;
/// Fichier en clair d'une version antérieure.
const LEGACY_FILE: &str = "operations-noeud.json";

/// Actions toujours critiques ; `volume_apply` aussi, dès que la liste des
/// modifications de volumes n'est pas vide.
pub const CRITICAL: &[&str] = &[
    "replace_announce_key",
    "send_alert",
    "regenerate_totp",
    "vault_plain",
    "disable_node_2fa",
];

/// État gardé dans `secrets.bin` (`crate::secrets`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct State {
    /// Secret TOTP (hex, 20 o), tiré au hasard ; jamais publié.
    pub totp_secret: Option<String>,
    /// Secret confirmé par un code : le QR code n'est plus réaffiché.
    pub totp_on: bool,
    /// Secret d'une version antérieure, dérivé de la phrase : à régénérer.
    pub totp_derived: bool,
    /// TOTP retiré par l'opérateur.
    pub totp_disabled: bool,
    /// Le TOTP était actif avant une restauration : à activer de nouveau.
    pub totp_lost: bool,
    pub keys: Vec<SecurityKey>,
    /// Dernier pas TOTP accepté (un code ne sert qu'une fois).
    pub last_step: u64,
    pub next_id: u64,
    pub pending: Vec<Op>,
    /// Codes faux consécutifs, et fin du blocage qu'ils ont causé.
    #[serde(default)]
    pub code_failures: u32,
    #[serde(default)]
    pub code_locked_until: u64,
}

/// Refus d'un code 2FA : 5 échecs bloquent 15 min, comme la preuve de la
/// phrase (`s3m_protocol::phrase_proof`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    /// Minutes restantes.
    #[error("trop d'essais : nouvel essai possible dans {0} min")]
    Locked(u64),
    /// Essais restants avant blocage.
    #[error("code 2FA invalide ou déjà utilisé (vérifiez l'heure du téléphone) : {0} essai(s) restant(s)")]
    Wrong(u32),
    /// Pas un code (champ vide, faute de frappe) : essai non compté.
    #[error("{}", s3m_protocol::code_2fa::TOTP_EXPECTED)]
    Malformed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Op {
    pub id: u64,
    pub name: String,
    pub values: Value,
    pub label: String,
    pub created_at: u64,
    pub due_at: u64,
}

impl State {
    /// MFA actif : TOTP confirmé, ou clé de sécurité.
    pub fn active(&self) -> bool {
        self.totp_on || !self.keys.is_empty()
    }

    pub fn secret(&self) -> Option<[u8; 20]> {
        hex::decode(self.totp_secret.as_deref()?).ok()?.try_into().ok()
    }

    /// Nouveau secret, à confirmer par un code.
    pub fn set_totp(&mut self, secret: [u8; 20]) {
        self.totp_secret = Some(hex::encode(secret));
        self.totp_on = false;
        self.totp_derived = false;
        self.totp_disabled = false;
        self.last_step = 0;
    }

    /// Le secret est confirmé.
    pub fn confirm_totp(&mut self) {
        self.totp_on = true;
        self.totp_lost = false;
    }

    /// Retire le TOTP et oublie son secret.
    pub fn remove_totp(&mut self) {
        self.totp_secret = None;
        self.totp_on = false;
        self.totp_derived = false;
        self.totp_disabled = true;
        self.totp_lost = false;
    }

    /// Code TOTP valide (±1 pas), jamais deux fois le même pas.
    pub fn check(&mut self, secret: &[u8; 20], code: &str, now: u64) -> bool {
        let Some(c) = s3m_protocol::code_2fa::totp(code).and_then(|c| c.parse::<u32>().ok()) else {
            return false;
        };
        let step = now / crate::admin::TOTP_STEP;
        match [step.wrapping_sub(1), step, step + 1]
            .into_iter()
            .find(|s| *s > self.last_step && crate::admin::hotp(secret, *s, 6) == c)
        {
            Some(s) => {
                self.last_step = s;
                true
            }
            None => false,
        }
    }

    /// Minutes restantes du blocage des codes (arrondies au-dessus).
    pub fn code_locked(&self, now: u64) -> Option<u64> {
        (self.code_locked_until > now).then(|| (self.code_locked_until - now).div_ceil(60))
    }

    /// [`Self::check`] avec essais comptés : pendant un blocage, même un
    /// code juste est refusé. Une saisie qui n'est pas un code ne compte
    /// pas. L'appelant enregistre l'état.
    pub fn try_code(&mut self, secret: &[u8; 20], code: &str, now: u64) -> Result<(), CodeError> {
        use s3m_protocol::phrase_proof::{LOCK_S, MAX_FAILURES};
        if let Some(min) = self.code_locked(now) {
            return Err(CodeError::Locked(min));
        }
        if s3m_protocol::code_2fa::totp(code).is_none() {
            return Err(CodeError::Malformed);
        }
        if self.check(secret, code, now) {
            self.code_failures = 0;
            self.code_locked_until = 0;
            return Ok(());
        }
        self.code_failures += 1;
        if self.code_failures >= MAX_FAILURES {
            self.code_failures = 0;
            self.code_locked_until = now + LOCK_S;
            return Err(CodeError::Locked(LOCK_S / 60));
        }
        Err(CodeError::Wrong(MAX_FAILURES - self.code_failures))
    }

    /// Met une action en attente ; rend l'opération créée.
    pub fn defer(&mut self, name: &str, values: Value, label: &str, now: u64) -> Op {
        self.next_id += 1;
        let op = Op {
            id: self.next_id,
            name: name.into(),
            values,
            label: label.into(),
            created_at: now,
            due_at: now + DEFER_S,
        };
        self.pending.push(op.clone());
        op
    }

    /// Opérations échues, retirées de la liste.
    pub fn take_due(&mut self, now: u64) -> Vec<Op> {
        let (due, keep): (Vec<Op>, Vec<Op>) = std::mem::take(&mut self.pending)
            .into_iter()
            .partition(|o| o.due_at <= now);
        self.pending = keep;
        due
    }
}

/// État en clair d'une version antérieure.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct LegacyState {
    enabled_serial: Option<u32>,
    last_step: u64,
    next_id: u64,
    pending: Vec<Op>,
    code_failures: u32,
    code_locked_until: u64,
}

impl LegacyState {
    /// `secret` : secret dérivé de la série courante `serial`.
    pub fn convert(self, secret: [u8; 20], serial: u32) -> State {
        State {
            totp_secret: Some(hex::encode(secret)),
            totp_on: self.enabled_serial == Some(serial),
            totp_derived: true,
            last_step: self.last_step,
            next_id: self.next_id,
            pending: self.pending,
            code_failures: self.code_failures,
            code_locked_until: self.code_locked_until,
            ..Default::default()
        }
    }
}

pub fn load_legacy(dir: &Path) -> Option<LegacyState> {
    serde_json::from_slice(&std::fs::read(dir.join(LEGACY_FILE)).ok()?).ok()
}

pub fn remove_legacy(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(LEGACY_FILE));
}

/// Secret TOTP tiré au hasard.
pub fn random_secret() -> Result<[u8; 20], String> {
    let mut s = [0u8; 20];
    getrandom::getrandom(&mut s).map_err(|e| e.to_string())?;
    Ok(s)
}

/// Libellé lisible d'une action critique.
pub fn label(name: &str) -> &'static str {
    match name {
        "replace_announce_key" => "remplacement de la clé d'annonce",
        "send_alert" => "envoi d'une alerte de compromission aux utilisateurs",
        "regenerate_totp" => "régénération du 2FA",
        "vault_plain" => "remise en clair de la phrase secrète du Nœud",
        "disable_node_2fa" => "désactivation du 2FA du Nœud",
        "volume_apply" => "application des modifications de volumes",
        _ => "action critique",
    }
}

/// Champ « code 2FA » ajouté aux formulaires des actions critiques, partout
/// dans l'état présenté (panneaux compris). Pendant un blocage (`locked` :
/// minutes restantes), le champ est remplacé par une explication : l'action
/// reste possible, différée de 72 h.
pub fn add_code_fields(v: &mut Value, critical: &dyn Fn(&str) -> bool, enabled: bool, locked: Option<u64>) {
    match v {
        Value::Object(m) => {
            let is_form = m.get("nom").and_then(Value::as_str).is_some_and(critical)
                && (m.contains_key("libellé") || m.contains_key("champs"))
                && !m.contains_key("panneau");
            if let (true, Some(min)) = (is_form, locked) {
                let mut texte = match m.remove("texte") {
                    Some(Value::Array(a)) => a,
                    Some(t) => vec![t],
                    None => vec![],
                };
                texte.push(json!(format!("Code 2FA bloqué après 5 essais faux : nouvel essai possible dans {min} min. D'ici là, cette action ne sera exécutée que dans 72 h, annulable.")));
                m.insert("texte".into(), Value::Array(texte));
            } else if is_form {
                let champs = m.entry("champs").or_insert_with(|| json!([]));
                if let Some(a) = champs.as_array_mut() {
                    if !a.iter().any(|x| x == "code 2FA") {
                        a.push(json!("code 2FA"));
                    }
                }
                let types = m.entry("types").or_insert_with(|| json!({}));
                types["code 2FA"] = json!("secret");
                let formats = m.entry("formats").or_insert_with(|| json!({}));
                formats["code 2FA"] = s3m_protocol::code_2fa::format(false, true);
                let aide = m.entry("aide").or_insert_with(|| json!({}));
                aide["code 2FA"] = json!(if enabled {
                    "Code à 6 chiffres de votre application d'authentification : exécution immédiate. Vide : exécution dans 72 h, annulable."
                } else {
                    "2FA du Nœud non activé : l'action sera exécutée dans 72 h, annulable (activez le 2FA pour agir aussitôt)."
                });
            }
            for x in m.values_mut() {
                add_code_fields(x, critical, enabled, locked);
            }
        }
        Value::Array(a) => {
            for x in a {
                add_code_fields(x, critical, enabled, locked);
            }
        }
        _ => {}
    }
}

/// Preuve de la phrase (`securite.incidents-compromissions#preuve-phrase`)
/// exigée avant d'afficher le QR code 2FA ou de le régénérer.
pub const PROOF_ACTIONS: &[&str] = &["show_totp", "regenerate_totp"];
const PROOF_FILE: &str = "preuve-phrase.json";

pub fn load_proof(dir: &Path) -> s3m_protocol::phrase_proof::State {
    std::fs::read(dir.join(PROOF_FILE))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

pub fn save_proof(dir: &Path, st: &s3m_protocol::phrase_proof::State) {
    let tmp = dir.join(format!("{PROOF_FILE}.tmp"));
    if std::fs::write(&tmp, serde_json::to_vec_pretty(st).expect("sérialisable")).is_ok() {
        let _ = std::fs::rename(tmp, dir.join(PROOF_FILE));
    }
}

/// Champs des 4 mots ajoutés aux formulaires de [`PROOF_ACTIONS`], partout
/// dans l'état présenté ; boutons grisés pendant un blocage (`locked` :
/// minutes restantes).
pub fn add_proof_fields(v: &mut Value, positions: &[u8], words: u8, locked: Option<u64>) {
    s3m_protocol::phrase_proof::add_to_forms(v, PROOF_ACTIONS, positions, words, locked);
}
