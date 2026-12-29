//! Clés d'élément et clés de partage (`protocols.partage`, révision de
//! `crypto.k-block`). Valeurs attendues générées par `cryptography`.

use s3m_core::hybrid::user_kem_public;
use s3m_core::k_block::*;
use s3m_core::share::*;
use s3m_core::symmetric_suite::{aead_open, canonical_encode, kdf};
use s3m_core::CoreError;

include!("vectors/symmetric_suite_expected.rs");

fn arr<const N: usize>(h: &str) -> [u8; N] {
    hex::decode(h).unwrap().try_into().unwrap()
}

#[test]
fn element_key_and_derived_block_key_match_vectors() {
    let (mk, salt) = (arr(FX_MASTER_KEY_HEX), arr::<16>(FX_ENC_SALT_HEX));
    let k_elem = derive_k_elem(&mk, &salt).unwrap();
    assert_eq!(hex::encode(k_elem), K_ELEM_HEX);
    // Avec la seule clé d'élément, les mêmes clés de blocs que le propriétaire.
    assert_eq!(
        derive_k_block_from_elem(&k_elem, FX_BLOCK_INDEX).unwrap(),
        derive_k_block(&mk, &salt, FX_BLOCK_INDEX).unwrap()
    );
    assert_eq!(
        hex::encode(derive_k_block_from_elem(&k_elem, FX_BLOCK_INDEX).unwrap()),
        K_BLOCK_HEX
    );
}

#[test]
fn child_keys_are_wrapped_under_the_directory_key() {
    let (parent, child, salt) = ([1u8; 32], [2u8; 32], [3u8; 16]);
    let w = wrap_child_key(&parent, &child, &salt, &[9; 12]).unwrap();
    assert_eq!(w.len(), WRAPPED_KEY_LEN);
    assert_eq!(unwrap_child_key(&parent, &w, &salt).unwrap(), child);
    assert!(
        unwrap_child_key(&[7; 32], &w, &salt).is_err(),
        "autre répertoire"
    );
    assert!(
        unwrap_child_key(&parent, &w, &[4; 16]).is_err(),
        "autre enfant"
    );
    let mut t = w.clone();
    t[20] ^= 1;
    assert!(unwrap_child_key(&parent, &t, &salt).is_err(), "altérée");
}

#[test]
fn share_keys_match_vectors_and_invites_open_only_for_their_recipient() {
    let s = arr::<32>(FX_SECRET_HEX);
    assert_eq!(hex::encode(share_id(&s)), SHARE_ID_HEX);
    assert_eq!(
        hex::encode(share_content_key(&s).unwrap()),
        K_SHARE_CONTENT_HEX
    );
    let seed = share_signing_seed(&[5; 32], &share_id(&s)).unwrap();
    assert_ne!(
        seed,
        share_signing_seed(&[6; 32], &share_id(&s)).unwrap(),
        "propre au propriétaire"
    );
    assert_ne!(share_dht_key(&[1; 32]), share_dht_key(&[2; 32]));
    // Invitation : seul le destinataire l'ouvre.
    let alice_priv = [0x11u8; 32];
    let alice_pub = ed25519_dalek::SigningKey::from_bytes(&alice_priv)
        .verifying_key()
        .to_bytes();
    let bob_priv = [0x22u8; 32];
    let bob_pub = ed25519_dalek::SigningKey::from_bytes(&bob_priv)
        .verifying_key()
        .to_bytes();
    let kem = user_kem_public(&alice_priv).unwrap();
    let random = InviteRandom { ephemeral: [0x33; 32], coins: [0x55; 32], nonce: [0x44; 12] };
    let inv = seal_invite(&alice_pub, &kem, &random, b"jeton").unwrap();
    assert_eq!(inv.len(), INVITE_OVERHEAD + 5);
    assert_eq!(
        open_invite(&alice_priv, &alice_pub, &inv).unwrap(),
        b"jeton"
    );
    assert!(open_invite(&bob_priv, &bob_pub, &inv).is_err());
    assert!(open_invite(&alice_priv, &alice_pub, &inv[..20]).is_err());
    assert!(open_invite(&alice_priv, &alice_pub, &[]).is_err());
    // Chaque champ compte, chiffré ML-KEM compris.
    for i in [1, 33, 33 + 1088, inv.len() - 1] {
        let mut bad = inv.clone();
        bad[i] ^= 1;
        assert!(open_invite(&alice_priv, &alice_pub, &bad).is_err(), "octet {i}");
    }
    // Algorithme d'un logiciel plus récent : erreur à part.
    let mut newer = inv.clone();
    newer[0] = 3;
    assert!(matches!(open_invite(&alice_priv, &alice_pub, &newer), Err(CoreError::UnknownKeyAlgorithm { tag: 3 })));
    newer[0] = 0;
    assert!(matches!(open_invite(&alice_priv, &alice_pub, &newer), Err(CoreError::UnsupportedKeyAlgorithm { tag: 0 })));
}

/// X25519 refait (ordinateur quantique) : l'invitation copiée reste fermée
/// sans le secret ML-KEM. Clé recalculée ici sans le module testé.
#[test]
fn breaking_x25519_alone_does_not_open_a_copied_invite() {
    let alice = [0x11u8; 32];
    let alice_pub = ed25519_dalek::SigningKey::from_bytes(&alice).verifying_key().to_bytes();
    let kem = user_kem_public(&alice).unwrap();
    let random = InviteRandom { ephemeral: [0x33; 32], coins: [0x55; 32], nonce: [0x44; 12] };
    let inv = seal_invite(&alice_pub, &kem, &random, b"jeton").unwrap();
    let (eph, ct, sealed) = (&inv[1..33], &inv[33..33 + 1088], &inv[33 + 1088 + 12..]);
    let public = x25519_dalek::PublicKey::from(s3m_core::keys::ed25519_pub_to_x25519(&alice_pub).unwrap());
    let x = x25519_dalek::StaticSecret::from([0x33; 32]).diffie_hellman(&public).to_bytes();
    let aad = canonical_encode(&[&s3m_core::network::tag_bytes(b"s3m/share-invite"), &alice_pub, &[2]]);
    let opens = |pq: &[u8]| {
        let k = kdf(&[&x[..], pq].concat(), "share-invite-hybrid", &[], &[eph, &kem, ct]).unwrap();
        aead_open(&k, &[0x44; 12], &aad, sealed).is_ok()
    };
    // Seconde implémentation de ML-KEM : même secret.
    use ml_kem::{kem::Decapsulate, KeyInit};
    let half = |i: u8| kdf(&alice, "mlkem768-keygen", &[], &[&[i]]).unwrap();
    let seed: [u8; 64] = [half(0), half(1)].concat().try_into().unwrap();
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::new(&seed.into());
    let ss = dk.decapsulate(ct.try_into().unwrap());
    assert!(opens(ss.as_slice()), "les deux secrets");
    assert!(!opens(&[]) && !opens(&[0; 32]), "X25519 seul");
}
