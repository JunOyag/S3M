//! Enveloppe de rotation d'identité (`securite.incidents-compromissions
//! #autres-appareils`) : la nouvelle identité, chiffrée pour l'identité
//! réseau (Ed25519 → X25519) d'un autre appareil.
//!
//! ```text
//! ephemeral_pub = X25519(éph)
//! ciphertext    = nonce ‖ AEAD(KDF(X25519(éph, clé de l'appareil), "rotation-envelope", —, ephemeral_pub),
//!                              aad = old_user_id ‖ device_peer_id, contenu)
//! ```
//! L'authentification du contenu (signature de l'ancienne identité) est
//! faite par `s3m_protocol::rotation`.

use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::CoreError;
use crate::keys::{ed25519_priv_to_x25519, ed25519_pub_to_x25519};
use crate::labels;
use crate::symmetric_suite::{aead_open, aead_seal, kdf, AEAD_NONCE_LEN};

fn aad(old_user_id: &[u8; 32], device_peer_id: &[u8]) -> Vec<u8> {
    [old_user_id.as_slice(), device_peer_id].concat()
}

/// Clé publique éphémère (X25519) de la graine `ephemeral`.
pub fn ephemeral_public(ephemeral: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*ephemeral)).to_bytes()
}

/// Chiffre `content` pour l'appareil de clé publique Ed25519 `device_pub` :
/// `nonce ‖ chiffré ‖ tag`. `ephemeral` et `nonce` tirés par l'appelant.
pub fn seal_rotation(
    device_pub: &[u8; 32],
    device_peer_id: &[u8],
    old_user_id: &[u8; 32],
    ephemeral: &[u8; 32],
    nonce: &[u8; AEAD_NONCE_LEN],
    content: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let peer = PublicKey::from(ed25519_pub_to_x25519(device_pub)?);
    let shared = StaticSecret::from(*ephemeral).diffie_hellman(&peer);
    let k = kdf(shared.as_bytes(), labels::ROTATION_ENVELOPE, &[], &[&ephemeral_public(ephemeral)])?;
    let mut out = nonce.to_vec();
    out.extend(aead_seal(&k, nonce, &aad(old_user_id, device_peer_id), content)?);
    Ok(out)
}

/// Ouvre une enveloppe avec la graine Ed25519 de l'identité réseau de
/// l'appareil.
pub fn open_rotation(
    device_priv: &[u8; 32],
    device_peer_id: &[u8],
    old_user_id: &[u8; 32],
    ephemeral_pub: &[u8; 32],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CoreError> {
    if ciphertext.len() < AEAD_NONCE_LEN + 16 {
        return Err(CoreError::AeadFailure);
    }
    let (nonce, ct) = ciphertext.split_at(AEAD_NONCE_LEN);
    let nonce: &[u8; AEAD_NONCE_LEN] = nonce.try_into().map_err(|_| CoreError::AeadFailure)?;
    let own = StaticSecret::from(ed25519_priv_to_x25519(device_priv)?);
    let shared = own.diffie_hellman(&PublicKey::from(*ephemeral_pub));
    let k = kdf(shared.as_bytes(), labels::ROTATION_ENVELOPE, &[], &[ephemeral_pub])?;
    aead_open(&k, nonce, &aad(old_user_id, device_peer_id), ct)
}
