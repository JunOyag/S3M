//! Clés d'un partage — id `protocols.partage`. Réf. spec :
//! docs/04-protocols/partage.md. Aucun aléa tiré ici : secret, clés
//! éphémères et nonces sont fournis par l'appelant.
//!
//! ```text
//! share_id        = SHA-256(L("s3m/share-id") ‖ S)
//! K_share_content = KDF(S, "share-content")
//! sig_priv_share  = KDF(priv_user, "share-signing", —, share_id)
//! clé d'annuaire  = SHA-256(sig_pub_share ‖ "share")
//! invitation      = 0x02 ‖ éph_pub ‖ kem_ct ‖ nonce ‖ AEAD(K, jeton)
//! K               = KDF(X25519(éph, pub_user_x25519) ‖ secret_ML-KEM, "share-invite-hybrid", —, éph_pub, pub_user_kem, kem_ct)
//! ```

use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::CoreError;
use crate::hybrid::{decapsulate, encapsulate_with, user_kem_public, KEM_CIPHERTEXT_LEN, KEY_ALGORITHM_HYBRID};
use crate::keys::{ed25519_priv_to_x25519, ed25519_pub_to_x25519};
use crate::labels;
use crate::symmetric_suite::{
    aead_open, aead_seal, canonical_encode, hash_sha256, kdf, AEAD_NONCE_LEN,
};

const INVITE_AAD: &[u8] = b"s3m/share-invite";

/// `share_id = SHA-256(L("s3m/share-id") ‖ S)`.
pub fn share_id(secret: &[u8; 32]) -> [u8; 32] {
    let mut m = canonical_encode(&[&crate::network::tag_bytes(b"s3m/share-id")]);
    m.extend_from_slice(secret);
    hash_sha256(&m)
}

/// `K_share_content = KDF(S, "share-content")`.
pub fn share_content_key(secret: &[u8; 32]) -> Result<[u8; 32], CoreError> {
    kdf(secret, labels::SHARE_CONTENT, &[], &[])
}

/// Graine de `sig_priv_share = KDF(priv_user, "share-signing", —, share_id)`.
pub fn share_signing_seed(
    priv_user: &[u8; 32],
    share_id: &[u8; 32],
) -> Result<[u8; 32], CoreError> {
    kdf(priv_user, labels::SHARE_SIGNING, &[], &[share_id])
}

/// Clé de l'annuaire : `SHA-256(sig_pub_share ‖ "share")`.
pub fn share_dht_key(sig_pub_share: &[u8; 32]) -> [u8; 32] {
    let mut m = sig_pub_share.to_vec();
    m.extend_from_slice(b"share");
    hash_sha256(&m)
}

fn invite_aad(recipient_pub_user: &[u8; 32]) -> Vec<u8> {
    canonical_encode(&[&crate::network::tag_bytes(INVITE_AAD), recipient_pub_user, &[KEY_ALGORITHM_HYBRID]])
}

/// Taille d'une invitation hors contenu : tag d'algorithme, `éph_pub`,
/// `kem_ciphertext`, nonce, tag AEAD.
pub const INVITE_OVERHEAD: usize = 1 + 32 + KEM_CIPHERTEXT_LEN + AEAD_NONCE_LEN + 16;

/// Aléas d'une invitation, tirés par l'appelant et jamais réutilisés.
pub struct InviteRandom {
    /// Clé X25519 éphémère.
    pub ephemeral: [u8; 32],
    /// Aléa d'encapsulation ML-KEM.
    pub coins: [u8; 32],
    pub nonce: [u8; AEAD_NONCE_LEN],
}

/// Clé de l'invitation : secrets X25519 et ML-KEM, liés aux clés et au chiffré.
fn invite_key(x25519: &[u8; 32], pq: &[u8; 32], eph_pub: &[u8; 32], kem: &[u8], ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(x25519);
    ikm[32..].copy_from_slice(pq);
    Ok(Zeroizing::new(kdf(&*ikm, labels::SHARE_INVITE, &[], &[eph_pub, kem, ct])?))
}

/// Chiffre `token` pour `recipient_pub_user` seul, dont `recipient_kem` est la
/// clé ML-KEM : `0x02 ‖ éph_pub ‖ kem_ciphertext ‖ nonce ‖ chiffré ‖ tag`.
pub fn seal_invite(
    recipient_pub_user: &[u8; 32],
    recipient_kem: &[u8],
    random: &InviteRandom,
    token: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let eph = StaticSecret::from(random.ephemeral);
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let peer = PublicKey::from(ed25519_pub_to_x25519(recipient_pub_user)?);
    let shared = eph.diffie_hellman(&peer);
    let (ct, pq) = encapsulate_with(recipient_kem, &random.coins)?;
    let k = invite_key(shared.as_bytes(), &pq, &eph_pub, recipient_kem, &ct)?;
    let sealed = aead_seal(&*k, &random.nonce, &invite_aad(recipient_pub_user), token)?;
    Ok([&[KEY_ALGORITHM_HYBRID][..], &eph_pub, &ct, &random.nonce, &sealed].concat())
}

/// Ouvre une invitation avec `priv_user` du destinataire. Un tag d'algorithme
/// inconnu a sa propre erreur : l'invitation vient d'un logiciel plus récent.
pub fn open_invite(
    priv_user: &[u8; 32],
    pub_user: &[u8; 32],
    invite: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let (&tag, rest) = invite.split_first().ok_or(CoreError::AeadFailure)?;
    crate::vdf::check_key_algorithm(tag)?;
    if invite.len() < INVITE_OVERHEAD {
        return Err(CoreError::AeadFailure);
    }
    let (eph_pub, rest) = rest.split_at(32);
    let (ct, rest) = rest.split_at(KEM_CIPHERTEXT_LEN);
    let (nonce, sealed) = rest.split_at(AEAD_NONCE_LEN);
    let eph_pub: [u8; 32] = eph_pub.try_into().map_err(|_| CoreError::AeadFailure)?;
    let own = StaticSecret::from(ed25519_priv_to_x25519(priv_user)?);
    let shared = own.diffie_hellman(&PublicKey::from(eph_pub));
    let pq = decapsulate(priv_user, ct)?;
    let k = invite_key(shared.as_bytes(), &pq, &eph_pub, &user_kem_public(priv_user)?, ct)?;
    aead_open(&*k, nonce, &invite_aad(pub_user), sealed)
}
