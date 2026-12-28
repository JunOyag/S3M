//! Mode hybride (`agilite.k-attach-kem`, `agilite.signature-mldsa`) :
//! accord des deux côtés, clés retrouvées depuis la graine, refus de toute
//! altération, contrôle croisé avec une seconde implémentation.

use s3m_core::hybrid::*;

const NODE: [u8; 32] = [0x21; 32];
const USER: [u8; 32] = [0x42; 32];
const SALT: [u8; 16] = [7; 16];

fn ed_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

#[test]
fn both_sides_agree_and_the_user_needs_only_the_phrase() {
    let kem = node_kem_public(&NODE).unwrap();
    assert_eq!(kem.len(), KEM_PUBLIC_LEN);
    assert_eq!(kem, node_kem_public(&NODE).unwrap(), "même graine, même clé");
    let (k, ct, signer) = attach_as_user(&USER, &ed_public(&NODE), &kem, &SALT).unwrap();
    assert_eq!(ct.len(), KEM_CIPHERTEXT_LEN);
    assert_eq!(attach_as_node(&NODE, &ed_public(&USER), &ct, &signer, &SALT).unwrap(), k);
    // Rien de conservé côté Connecteur : tout se recalcule.
    assert_eq!(attach_as_user(&USER, &ed_public(&NODE), &kem, &SALT).unwrap(), (k, ct.clone(), signer));
    assert_eq!(signer, signer_id(&USER).unwrap());
    // Autre sel, autre Utilisateur : autre clé et autre chiffré.
    let (k2, ct2, _) = attach_as_user(&USER, &ed_public(&NODE), &kem, &[8; 16]).unwrap();
    assert!(k2 != k && ct2 != ct);
    let (k3, ct3, _) = attach_as_user(&[0x43; 32], &ed_public(&NODE), &kem, &SALT).unwrap();
    assert!(k3 != k && ct3 != ct);
}

#[test]
fn each_half_of_the_exchange_counts() {
    let kem = node_kem_public(&NODE).unwrap();
    let (k, ct, signer) = attach_as_user(&USER, &ed_public(&NODE), &kem, &SALT).unwrap();
    // Moitié post-quantique altérée : ML-KEM rend un autre secret, sans erreur.
    let mut bad = ct.clone();
    bad[0] ^= 1;
    assert_ne!(attach_as_node(&NODE, &ed_public(&USER), &bad, &signer, &SALT).unwrap(), k);
    // Moitié classique différente, même chiffré.
    assert_ne!(attach_as_node(&NODE, &ed_public(&[0x43; 32]), &ct, &signer, &SALT).unwrap(), k);
    // Clé de signature substituée au passage : `K_attach` diffère.
    assert_ne!(attach_as_node(&NODE, &ed_public(&USER), &ct, &signer_id(&NODE).unwrap(), &SALT).unwrap(), k);
    assert!(attach_as_node(&NODE, &ed_public(&USER), &ct[1..], &signer, &SALT).is_err());
    assert!(attach_as_user(&USER, &ed_public(&NODE), &kem[1..], &SALT).is_err());
}

#[test]
fn a_hybrid_signature_needs_both_halves() {
    const KEYS: usize = 32 + 1952;
    let (id, message) = (signer_id(&USER).unwrap(), b"message".as_slice());
    let sig = sign(&USER, message).unwrap();
    assert_eq!((SIGNATURE_LEN, sig.len()), (5357, 5357));
    verify(&id, message, &sig).unwrap();
    assert!(verify(&id, b"autre", &sig).is_err());
    assert!(verify(&signer_id(&NODE).unwrap(), message, &sig).is_err());
    // Clé jointe, moitié Ed25519 puis moitié ML-DSA altérées.
    for i in [0, 32, KEYS, KEYS + 63, KEYS + 64, SIGNATURE_LEN - 1] {
        let mut bad = sig.clone();
        bad[i] ^= 1;
        assert!(verify(&id, message, &bad).is_err(), "octet {i}");
    }
    // Clé attendue, une des deux signatures venant d'une autre clé.
    let other = sign(&NODE, message).unwrap();
    let ed = KEYS + 64;
    assert!(verify(&id, message, &[&sig[..ed], &other[ed..]].concat()).is_err());
    assert!(verify(&id, message, &[&sig[..KEYS], &other[KEYS..ed], &sig[ed..]].concat()).is_err());
    assert!(verify(&id, message, &sig[..ed]).is_err(), "Ed25519 seule refusée");
}

#[test]
fn an_attacker_holding_the_ed25519_key_cannot_swap_the_other_half() {
    // Ed25519 de la victime (cassée), ML-DSA de l'attaquant : l'identifiant
    // engage les deux clés, il ne correspond plus.
    let (victim, attacker) = (sign(&USER, b"m").unwrap(), sign(&NODE, b"m").unwrap());
    let keys = 32 + 1952;
    let forged = [&victim[..32], &attacker[32..keys], &victim[keys..keys + 64], &attacker[keys + 64..]].concat();
    assert!(verify(&signer_id(&USER).unwrap(), b"m", &forged).is_err());
}

#[test]
fn an_identity_is_checked_by_its_ed25519_key_and_names_its_hybrid_key() {
    let (me, m) = (ed_public(&USER), b"m".as_slice());
    let sig = sign(&USER, m).unwrap();
    assert_eq!(verify_identity(&me, m, &sig).unwrap(), signer_id(&USER).unwrap());
    assert_eq!(signer_of(&sig), signer_of(&sign(&USER, b"autre").unwrap()));
    assert!(verify_identity(&ed_public(&NODE), m, &sig).is_err());
    assert!(verify_identity(&me, b"autre", &sig).is_err());
    let mut bad = sig.clone();
    bad[SIGNATURE_LEN - 1] ^= 1;
    assert!(verify_identity(&me, m, &bad).is_err(), "ML-DSA vérifiée aussi");
    assert!(verify_identity(&me, m, &sig[1..]).is_err() && signer_of(&sig[1..]).is_none());
    // Ed25519 cassée, clé ML-DSA de l'attaquant : la signature passe, mais la
    // clé hybride rendue n'est pas celle retenue au premier contact.
    let ed = ed25519_dalek::SigningKey::from_bytes(&USER);
    let theirs = sign(&NODE, m).unwrap();
    use ed25519_dalek::Signer;
    let forged = [&me[..], &theirs[32..1984], &ed.sign(m).to_bytes(), &theirs[2048..]].concat();
    assert_ne!(verify_identity(&me, m, &forged).unwrap(), signer_id(&USER).unwrap());
}

/// Mêmes graines, seconde implémentation (Rust pur) : mêmes clés, même
/// chiffré, mêmes secrets, signatures acceptées dans les deux sens.
#[test]
fn a_second_implementation_agrees() {
    use ml_dsa::signature::Keypair;
    use ml_kem::{kem::Decapsulate, KeyExport, KeyInit};
    use s3m_core::labels::{ATTACH_HYBRID, KEM_ENCAPS, KEM_KEYGEN, MLDSA_KEYGEN};
    use s3m_core::symmetric_suite::kdf;

    // ML-KEM-768.
    let half = |i: u8| kdf(&NODE, KEM_KEYGEN, &[], &[&[i]]).unwrap();
    let seed: [u8; 64] = [half(0), half(1)].concat().try_into().unwrap();
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::new(&seed.into());
    let kem = node_kem_public(&NODE).unwrap();
    assert_eq!(dk.encapsulation_key().to_bytes().as_slice(), kem);
    let (k, ct, signer) = attach_as_user(&USER, &ed_public(&NODE), &kem, &SALT).unwrap();
    let coins = kdf(&USER, KEM_ENCAPS, &SALT, &[&kem]).unwrap();
    let (ct2, ss) = dk.encapsulation_key().encapsulate_deterministic(&coins.into());
    assert_eq!(ct2.as_slice(), ct);
    assert_eq!(dk.decapsulate(&ct2), ss);
    // Combinaison refaite à la main.
    let x = s3m_core::k_attach::shared_secret(&USER, &ed_public(&NODE)).unwrap();
    assert_eq!(kdf(&[&x[..], ss.as_slice()].concat(), ATTACH_HYBRID, &SALT, &[&kem, &ct, &signer]).unwrap(), k);

    // ML-DSA-65.
    let s = kdf(&USER, MLDSA_KEYGEN, &[], &[]).unwrap();
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&s.into());
    let sig = sign(&USER, b"message").unwrap();
    let vk = sk.verifying_key();
    assert_eq!(vk.encode().as_slice(), &sig[32..1984]);
    let dsa = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(&sig[2048..]).unwrap();
    assert!(vk.verify_with_context(b"message", b"", &dsa));
    let theirs = sk.expanded_key().sign_deterministic(b"message", b"").unwrap().encode();
    verify(&signer_id(&USER).unwrap(), b"message", &[&sig[..2048], theirs.as_slice()].concat()).unwrap();
}
