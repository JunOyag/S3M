//! Enveloppe de rotation (`securite.incidents-compromissions
//! #autres-appareils`) : lisible du seul appareil destinataire, signée par
//! l'ancienne identité.

use s3m_protocol::rotation::{open, seal, Device, NewIdentity, RotationEnvelope};

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

const OLD: [u8; 32] = [1; 32];
const DEVICE: [u8; 32] = [2; 32];
const PEER: &[u8] = b"appareil-destinataire";
const NEW_USER: [u8; 32] = [3; 32];

fn id() -> NewIdentity {
    NewIdentity { entropy: [4; 32], salt: [5; 16], from_device: [6; 16] }
}

fn sealed_by(signer: &[u8; 32]) -> RotationEnvelope {
    seal(signer, &NEW_USER, &id(), &Device { public: &pk(&DEVICE), peer_id: PEER }, &[7; 32], &[8; 12]).unwrap()
}

#[test]
fn only_the_device_opens_its_envelope() {
    let e = sealed_by(&OLD);
    assert!(e.well_formed());
    let user = |_: &[u8; 32]| Some(NEW_USER);
    assert!(open(&DEVICE, PEER, &pk(&OLD), &s3m_protocol::dht::signer_id(&OLD), &e, user).unwrap() == id());
    assert!(open(&DEVICE, PEER, &pk(&OLD), &[0; 32], &e, user).is_err(), "autre clé hybride");
    assert!(open(&[9; 32], PEER, &pk(&OLD), &s3m_protocol::dht::signer_id(&OLD), &e, user).is_err(), "autre appareil");
    assert!(open(&DEVICE, b"autre", &pk(&OLD), &s3m_protocol::dht::signer_id(&OLD), &e, user).is_err(), "autre PeerId");
    assert!(open(&DEVICE, PEER, &pk(&OLD), &s3m_protocol::dht::signer_id(&OLD), &e, |_| Some([0; 32])).is_err(), "autre identité que celle signée");
}

/// Un Nœud connaît la clé publique de l'appareil et l'ancien identifiant :
/// il peut chiffrer une enveloppe, pas la signer.
#[test]
fn an_envelope_forged_by_the_node_is_refused() {
    use s3m_core::rotation::{ephemeral_public, seal_rotation};
    let user = |_: &[u8; 32]| Some(NEW_USER);
    let node = [0x15; 32];
    // Signature d'une autre clé, dans un chiffré par ailleurs valable.
    let content = [&[4u8; 32][..], &[5; 16], &[6; 16], &s3m_protocol::dht::sign(&node, "s3m/sig/rotation-envelope/v1", b"x")].concat();
    let forged = RotationEnvelope {
        device_peer_id: PEER.to_vec(),
        ephemeral_pub: ephemeral_public(&[7; 32]).to_vec(),
        ciphertext: seal_rotation(&pk(&DEVICE), PEER, &pk(&OLD), &[7; 32], &[8; 12], &content).unwrap(),
    };
    assert!(forged.well_formed());
    assert!(open(&DEVICE, PEER, &pk(&OLD), &s3m_protocol::dht::signer_id(&OLD), &forged, user).is_err());
    assert!(open(&DEVICE, PEER, &pk(&OLD), &s3m_protocol::dht::signer_id(&OLD), &sealed_by(&node), user).is_err());
}
