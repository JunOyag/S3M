//! K_attach — clé partagée Nœud <-> Connecteur pour un couple (User, Node).
//! Ids `crypto.k-attach` (Phase 0) et `agilite.k-attach-kem`. Réf. spec :
//! docs/03-crypto/k-attach.md (§3.8), docs/08-agilite-crypto/k-attach-kem.md.
//! NE chiffre JAMAIS le contenu réel des blocs (c'est le rôle de `k_block`) —
//! uniquement le `DispersalManifest`.
//!
//! ```text
//! K_attach = KDF(X25519(…) ‖ secret_ML-KEM, "attach-hybrid", salt,
//!                pub_node_kem, kem_ciphertext)
//! ```
//!
//! Le Connecteur part du `salt` (16 o) et de la clé ML-KEM du Nœud ; le Nœud,
//! de l'**attachement** reçu : `salt ‖ kem_ciphertext`.
//!
//! `priv_user` / `priv_node` : graine Ed25519 de 32 octets (voir `keys.rs`).

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::hybrid::{attach_as_node, attach_as_user, KEM_CIPHERTEXT_LEN};
use crate::keys::{ed25519_priv_to_x25519, ed25519_pub_to_x25519};
use crate::labels;
use crate::symmetric_suite::kdf;

pub const SALT_LEN: usize = 16;
/// `salt ‖ kem_ciphertext`, remis au Nœud.
pub const ATTACHMENT_LEN: usize = SALT_LEN + KEM_CIPHERTEXT_LEN;

/// Côté User : `(K_attach, attachement à remettre au Nœud)`.
pub fn derive_k_attach_as_user(
    priv_user: &[u8; 32],
    pub_node: &[u8; 32],
    node_kem: &[u8],
    salt: &[u8],
) -> Result<([u8; 32], Vec<u8>), CoreError> {
    if salt.len() != SALT_LEN {
        return Err(CoreError::InvalidSaltLength { expected: SALT_LEN, got: salt.len() });
    }
    let (k, ct) = attach_as_user(priv_user, pub_node, node_kem, salt)?;
    Ok((k, [salt, &ct].concat()))
}

/// Côté Nœud, depuis l'attachement conservé — même `K_attach`.
pub fn derive_k_attach_as_node(
    priv_node: &[u8; 32],
    pub_user: &[u8; 32],
    attachment: &[u8],
) -> Result<[u8; 32], CoreError> {
    if attachment.len() != ATTACHMENT_LEN {
        return Err(CoreError::InvalidSaltLength { expected: ATTACHMENT_LEN, got: attachment.len() });
    }
    let (salt, ct) = attachment.split_at(SALT_LEN);
    attach_as_node(priv_node, pub_user, ct, salt)
}

/// Secret X25519 entre deux identités Ed25519 converties.
pub fn shared_secret(own_priv: &[u8; 32], peer_pub: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let own = StaticSecret::from(ed25519_priv_to_x25519(own_priv)?);
    let peer = PublicKey::from(ed25519_pub_to_x25519(peer_pub)?);
    Ok(Zeroizing::new(own.diffie_hellman(&peer).to_bytes()))
}

/// Graine de `sig_priv_dispersal = KDF(K_attach, "dispersal-signing")`.
pub fn derive_sig_priv_dispersal(k_attach: &[u8; 32]) -> Result<[u8; 32], CoreError> {
    kdf(k_attach, labels::DISPERSAL_SIGNING, &[], &[])
}
