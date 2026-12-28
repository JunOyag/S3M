//! `securite.incidents-compromissions` : rotation du Nœud.

use s3m_core::identity_derivation::mnemonic_to_seed;
use s3m_node::incidents::{node_identity, sign_migration_pointer};
use s3m_protocol::dht::{verify_migration_pointer, DhtError};
use s3m_protocol::fb::dht::SignedMigrationPointer;

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Compromission de priv_node : identité suivante de la même seed, pointeur
/// signé par l'ancienne clé de secours, vérifiable sans la clé compromise.
#[test]
fn node_rotation_publishes_a_pointer_signed_by_the_old_recovery_key() {
    let seed = mnemonic_to_seed(MNEMONIC, "").unwrap();
    let old = node_identity(&seed, 0).unwrap();
    let new = node_identity(&seed, 1).unwrap();
    assert_ne!(old.node_seed, new.node_seed);
    assert_ne!(old.recovery_seed, new.recovery_seed);
    let pubk = |s: &[u8; 32]| {
        ed25519_dalek::SigningKey::from_bytes(s)
            .verifying_key()
            .to_bytes()
    };
    let (old_id, new_id, old_rec) = (
        pubk(&old.node_seed),
        pubk(&new.node_seed),
        s3m_protocol::dht::signer_id(&old.recovery_seed),
    );
    let bytes = sign_migration_pointer(&old.recovery_seed, &old_id, &new_id, 1, 100);
    let smp = flatbuffers::root::<SignedMigrationPointer>(&bytes).unwrap();
    assert_eq!(
        verify_migration_pointer(smp, &old_rec, &old_id, None).unwrap(),
        new_id
    );
    // Signé par la clé compromise elle-même : rejeté.
    let forged = sign_migration_pointer(&old.node_seed, &old_id, &new_id, 1, 100);
    let smp = flatbuffers::root::<SignedMigrationPointer>(&forged).unwrap();
    assert!(matches!(
        verify_migration_pointer(smp, &old_rec, &old_id, None),
        Err(DhtError::BadSignature)
    ));
}
