//! Enveloppe de rotation (`securite.incidents-compromissions
//! #autres-appareils`) : X25519 et le secret de l'ancienne phrase comptent
//! tous les deux.

use s3m_core::keys::ed25519_pub_to_x25519;
use s3m_core::rotation::{ephemeral_public, open_rotation, seal_rotation};
use s3m_core::symmetric_suite::{aead_open, kdf};
use x25519_dalek::{PublicKey, StaticSecret};

const OLD: [u8; 32] = [1; 32];
const DEVICE: [u8; 32] = [2; 32];
const EPHEMERAL: [u8; 32] = [7; 32];
const PEER: &[u8] = b"appareil-destinataire";

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

/// Un ordinateur quantique tire des clés publiques de quoi refaire X25519,
/// pas le secret de l'ancienne phrase : l'enveloppe copiée reste fermée. Clé
/// recalculée ici sans le module testé.
#[test]
fn breaking_x25519_alone_does_not_open_a_copied_envelope() {
    let sealed = seal_rotation(&pk(&DEVICE), PEER, &OLD, &EPHEMERAL, &[8; 12], b"phrase").unwrap();
    let eph = ephemeral_public(&EPHEMERAL);
    assert_eq!(open_rotation(&DEVICE, PEER, &OLD, &eph, &sealed).unwrap(), b"phrase");
    assert!(open_rotation(&DEVICE, PEER, &[9; 32], &eph, &sealed).is_err(), "sans l'ancienne phrase");
    assert!(open_rotation(&[9; 32], PEER, &OLD, &eph, &sealed).is_err(), "l'ancienne phrase seule");

    let device = PublicKey::from(ed25519_pub_to_x25519(&pk(&DEVICE)).unwrap());
    let x = StaticSecret::from(EPHEMERAL).diffie_hellman(&device).to_bytes();
    let (nonce, ct) = sealed.split_at(12);
    let nonce: &[u8; 12] = nonce.try_into().unwrap();
    let aad = [&pk(&OLD)[..], PEER].concat();
    let opens = |secret: &[u8], label: &str| {
        let k = kdf(&[&x[..], secret].concat(), label, &[], &[&eph]).unwrap();
        aead_open(&k, nonce, &aad, ct).is_ok()
    };
    let secret = kdf(&OLD, "rotation-envelope-secret", &[], &[&eph]).unwrap();
    assert!(opens(&secret, "rotation-envelope-mixed"), "les deux secrets");
    assert!(!opens(&[], "rotation-envelope-mixed") && !opens(&[0; 32], "rotation-envelope-mixed"), "X25519 seul");
    assert!(!opens(&[], "rotation-envelope"), "ancienne dérivation");
}
