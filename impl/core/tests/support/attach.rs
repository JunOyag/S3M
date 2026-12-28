//! Attachements d'essai (`agilite.k-attach-kem`), partagés par les essais du
//! Nœud et du Connecteur : l'essai connaît les deux clés privées.
#![allow(dead_code)]

fn derive(user: &[u8; 32], node: &[u8; 32], salt: &[u8]) -> ([u8; 32], Vec<u8>) {
    let id = ed25519_dalek::SigningKey::from_bytes(node).verifying_key().to_bytes();
    let keys = s3m_core::hybrid::node_kem_public(node).unwrap();
    s3m_core::k_attach::derive_k_attach_as_user(user, &id, &keys, salt).unwrap()
}

/// `sel ‖ kem_ciphertext`, tel que le Nœud le conserve.
pub fn attachment(user: &[u8; 32], node: &[u8; 32], salt: &[u8]) -> Vec<u8> {
    derive(user, node, salt).1
}

pub fn k_attach(user: &[u8; 32], node: &[u8; 32], salt: &[u8]) -> [u8; 32] {
    derive(user, node, salt).0
}
