//! Défis des clés de sécurité (`securite.mfa#verification`), communs aux
//! Utilisateurs, au tableau de bord local et au canal d'administration.

use std::collections::VecDeque;

use s3m_protocol::mfa::{challenge, Assertion, SecurityKey};
use s3m_protocol::webauthn::{self, Port, WebauthnError};

/// Validité d'un défi (s).
pub const VALIDITY_S: u64 = 120;
/// Défis en cours par pair ; au-delà, le plus ancien est oublié.
pub const PER_PEER: usize = 4;
/// Défis en cours, tous pairs confondus.
pub const MAX_PENDING: usize = 4_096;

/// Message à l'Utilisateur dont une clé a peut-être été copiée.
pub const CLONED_NOTICE: &str = "Sécurité : une de vos clés de sécurité a peut-être été copiée ; une opération a été refusée. Retirez cette clé depuis « Mon compte » et enregistrez-en une autre.";

/// Ce qu'un défi autorise, et pour qui.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// Pair qui a demandé le défi (vide : tableau de bord local).
    pub peer: Vec<u8>,
    /// Utilisateur ; vide : opérateur du Nœud.
    pub user: Vec<u8>,
    pub operation: String,
    pub binding: [u8; 32],
    /// État couvert par l'autorisation et inconnu du client (brouillon des
    /// volumes) ; comparé par le Nœud, absent du défi.
    pub context: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Pending {
    nonce: [u8; 32],
    scope: Scope,
    expires_at: u64,
}

/// Défis en cours, du plus ancien au plus récent ; en mémoire seulement.
#[derive(Debug, Default)]
pub struct Challenges {
    pending: VecDeque<Pending>,
}

impl Challenges {
    /// Nouveau défi : `(nonce, échéance)`.
    pub fn issue(&mut self, scope: Scope, now: u64) -> Result<([u8; 32], u64), String> {
        let mut nonce = [0u8; 32];
        getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
        self.pending.retain(|p| p.expires_at > now);
        if self.pending.iter().filter(|p| p.scope.peer == scope.peer).count() >= PER_PEER {
            let i = self.pending.iter().position(|p| p.scope.peer == scope.peer).unwrap_or(0);
            self.pending.remove(i);
        }
        if self.pending.len() >= MAX_PENDING {
            self.pending.pop_front();
        }
        let expires_at = now + VALIDITY_S;
        self.pending.push_back(Pending { nonce, scope, expires_at });
        Ok((nonce, expires_at))
    }

    /// Consomme `nonce` s'il a été donné pour `scope` et n'a pas expiré ;
    /// rend le défi présenté à la clé.
    pub fn take(&mut self, pub_node: &[u8; 32], scope: &Scope, nonce: &[u8], now: u64) -> Result<[u8; 32], WebauthnError> {
        let i = self
            .pending
            .iter()
            .position(|p| p.nonce == nonce && p.scope == *scope)
            .ok_or(WebauthnError::Challenge)?;
        let p = self.pending.remove(i).expect("indice trouvé");
        if p.expires_at <= now {
            return Err(WebauthnError::Challenge);
        }
        Ok(challenge(pub_node, &scope.user, &scope.operation, &scope.binding, &p.nonce))
    }

    /// Vérifie la réponse d'une des clés de `keys` et avance son compteur.
    pub fn verify(
        &mut self,
        pub_node: &[u8; 32],
        scope: &Scope,
        keys: &mut [SecurityKey],
        a: &Assertion,
        port: Port,
        now: u64,
    ) -> Result<(), WebauthnError> {
        let c = self.take(pub_node, scope, &a.nonce, now)?;
        let key = keys.iter_mut().find(|k| k.credential_id == a.credential_id).ok_or(WebauthnError::Signature)?;
        key.sign_count = webauthn::verify(key, a, &c, port)?;
        Ok(())
    }
}
