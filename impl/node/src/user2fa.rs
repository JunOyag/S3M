//! 2FA des Utilisateurs et opérations différées
//! (`securite.incidents-compromissions#2fa`) : changer d'identité, purger
//! l'historique ou retirer le 2FA exigent un code TOTP (ou de secours) ;
//! sans 2FA, ces opérations sont différées (72 h, 7 jours pour le retrait
//! du 2FA) et annulables par tout appareil de l'identité, qui en est
//! prévenu.

use s3m_core::symmetric_suite::hash_sha256;
use s3m_protocol::exchange::Refusal;
use serde::{Deserialize, Serialize};

use crate::admin::{hotp, TOTP_STEP};

/// Délai d'une opération sensible sans 2FA (s).
pub const DEFER_S: u64 = 72 * 3_600;
/// Délai du retrait du 2FA sans code (s).
pub const REMOVE_DEFER_S: u64 = 7 * 86_400;
/// Codes de secours au plus.
pub const MAX_RECOVERY: usize = 16;

/// 2FA d'un Utilisateur : secret TOTP, empreintes des codes de secours
/// restants, dernier pas TOTP accepté (anti-rejeu), essais faux.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFa {
    /// Secret TOTP (hex) ; vide : pas de TOTP, clés de sécurité seulement.
    pub secret: String,
    pub recovery: Vec<String>,
    /// Clés de sécurité (`securite.mfa`).
    #[serde(default)]
    pub keys: Vec<s3m_protocol::mfa::SecurityKey>,
    #[serde(default)]
    pub last_step: u64,
    /// Codes faux consécutifs, et fin du blocage qu'ils ont causé.
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub locked_until: u64,
}

/// Opération différée.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PendingKind {
    Rotate {
        new_user: String,
        salt: String,
        /// Nouvelle identité des autres appareils ; absentes du snapshot (un
        /// Nœud reconstruit : l'appareil demande la nouvelle phrase).
        #[serde(default)]
        envelopes: Vec<crate::rotation::Stored>,
    },
    Purge { before: u64 },
    Remove2fa,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub id: u64,
    pub kind: PendingKind,
    pub created_at: u64,
    pub due_at: u64,
}

impl PendingKind {
    /// Message de sécurité envoyé aux appareils (accordé à l'opération).
    /// Avis envoyé à l'Utilisateur : une phrase complète par opération
    /// (traduite telle quelle, `s3m_protocol::i18n`).
    pub fn notice(&self, hours: u64) -> String {
        match self {
            PendingKind::Rotate { .. } => format!("Sécurité : un changement d'identité a été demandé pour votre compte ; il prendra effet dans {hours} h. Si ce n'est pas vous, annulez-le depuis « Mon compte » et activez le 2FA."),
            PendingKind::Purge { .. } => format!("Sécurité : une purge de l'historique a été demandée pour votre compte ; elle prendra effet dans {hours} h. Si ce n'est pas vous, annulez-la depuis « Mon compte » et activez le 2FA."),
            PendingKind::Remove2fa => format!("Sécurité : un retrait du 2FA a été demandé pour votre compte ; il prendra effet dans {hours} h. Si ce n'est pas vous, annulez-le depuis « Mon compte » et activez le 2FA."),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            PendingKind::Rotate { .. } => "changement d'identité",
            PendingKind::Purge { .. } => "purge de l'historique",
            PendingKind::Remove2fa => "retrait du 2FA",
        }
    }
}

/// Empreinte d'un code de secours (sans espaces ni tirets, en majuscules).
pub fn recovery_hash(code: &str) -> [u8; 32] {
    let norm: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .flat_map(char::to_uppercase)
        .collect();
    hash_sha256(norm.as_bytes())
}

/// Code TOTP valide pour `secret` (pas courant ± 1, postérieur à
/// `last_step`) : rend le pas accepté.
pub fn totp_step(secret: &[u8], code: &str, last_step: u64, now: u64) -> Option<u64> {
    let c: u32 = s3m_protocol::code_2fa::totp(code)?.parse().ok()?;
    let step = now / TOTP_STEP;
    [step.saturating_sub(1), step, step + 1]
        .into_iter()
        .find(|s| *s > last_step && hotp(secret, *s, 6) == c)
}

/// Opération différée ↔ `PendingUserOp` du snapshot.
pub fn to_snap(p: &Pending) -> s3m_protocol::snapshot::SnapPending {
    let mut s = s3m_protocol::snapshot::SnapPending { id: p.id, created_at: p.created_at, due_at: p.due_at, ..Default::default() };
    match &p.kind {
        PendingKind::Rotate { new_user, salt, .. } => {
            s.new_user_id = hex::decode(new_user).unwrap_or_default();
            s.new_salt = hex::decode(salt).unwrap_or_default();
        }
        PendingKind::Purge { before } => {
            s.kind = 1;
            s.before = *before;
        }
        PendingKind::Remove2fa => s.kind = 2,
    }
    s
}

pub fn from_snap(s: &s3m_protocol::snapshot::SnapPending) -> Option<Pending> {
    let kind = match s.kind {
        0 => PendingKind::Rotate { new_user: hex::encode(&s.new_user_id), salt: hex::encode(&s.new_salt), envelopes: Vec::new() },
        1 => PendingKind::Purge { before: s.before },
        2 => PendingKind::Remove2fa,
        _ => return None,
    };
    Some(Pending { id: s.id, kind, created_at: s.created_at, due_at: s.due_at })
}

impl TwoFa {
    /// Au moins un facteur enregistré.
    pub fn active(&self) -> bool {
        self.has_totp() || !self.keys.is_empty()
    }

    pub fn has_totp(&self) -> bool {
        !self.secret.is_empty()
    }

    /// Nouveaux codes de secours ; vide : les codes en place restent.
    pub fn replace_recovery(&mut self, hashes: &[u8]) {
        if !hashes.is_empty() {
            self.recovery = hashes.chunks(32).map(hex::encode).collect();
        }
    }

    /// Un facteur valide met fin au blocage des codes.
    pub fn unlock(&mut self) {
        self.failures = 0;
        self.locked_until = 0;
    }

    /// Vérifie un code TOTP ou de secours (consommé). 5 codes faux de suite
    /// bloquent les codes TOTP 15 min (`RateLimited`) ; un code de secours,
    /// trop long pour être deviné, reste accepté : un voleur de la phrase ne
    /// peut pas bloquer la victime. Une saisie qui n'est pas un code à 6
    /// chiffres (vide, faute de frappe, code de secours mal recopié) ne
    /// compte pas comme un essai.
    pub fn verify(&mut self, code: &str, now: u64) -> Result<(), Refusal> {
        use s3m_protocol::phrase_proof::{LOCK_S, MAX_FAILURES};
        if code.trim().is_empty() {
            return Err(Refusal::Unauthorized);
        }
        let h = hex::encode(recovery_hash(code));
        let locked = self.locked_until > now;
        if let Some(i) = self.recovery.iter().position(|r| *r == h) {
            self.recovery.remove(i);
        } else if locked {
            return Err(Refusal::RateLimited);
        } else if let Some(s) = hex::decode(&self.secret).ok().filter(|k| !k.is_empty()).and_then(|k| totp_step(&k, code, self.last_step, now)) {
            self.last_step = s;
        } else if s3m_protocol::code_2fa::totp(code).is_none() || !self.has_totp() {
            return Err(Refusal::Unauthorized);
        } else {
            self.failures += 1;
            if self.failures < MAX_FAILURES {
                return Err(Refusal::Unauthorized);
            }
            self.failures = 0;
            self.locked_until = now + LOCK_S;
            return Err(Refusal::RateLimited);
        }
        self.unlock();
        Ok(())
    }
}
