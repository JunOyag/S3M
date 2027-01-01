//! Code de contact (`protocols.partage#code-de-contact`).

use s3m_core::hybrid::user_kem_public;
use s3m_protocol::contact_card::{build, from_text, open, own_card, qr_parts, text};

const ALICE: [u8; 32] = [1; 32];
const BOB: [u8; 32] = [2; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

#[test]
fn a_contact_card_carries_the_identifier_and_the_key_and_cannot_be_altered() {
    let b = own_card(&ALICE).unwrap();
    assert_eq!(b, own_card(&ALICE).unwrap(), "recalculé depuis la phrase");
    let c = open(&b).unwrap();
    assert_eq!((c.user_id, c.kem().unwrap()), (pk(&ALICE), &user_kem_public(&ALICE).unwrap()[..]));
    let t = text(&b);
    assert!(t.starts_with("S3MC1:"));
    let (left, right) = t.split_at(500);
    assert_eq!(from_text(&format!(" {left}\r\n{right}\n")).unwrap().unwrap(), b);
    assert!(from_text("bonjour").is_none() && from_text(&"ab".repeat(32)).is_none());
    assert!(from_text(&t[..t.len() - 20]).unwrap().is_err(), "tronqué");
    for i in [0, 32, 33, 40, b.len() - 1] {
        let mut bad = b.clone();
        bad[i] ^= 1;
        assert!(open(&bad).is_none(), "octet {i}");
    }
    assert!(open(&[]).is_none() && open(&[0; 64]).is_none());
}

/// `protocols.partage#qr-anime` : petits QR codes (41 × 41), lisibles par une
/// caméra ordinaire.
#[test]
fn a_code_is_split_into_small_qr_codes_that_give_it_back() {
    let code = text(&own_card(&ALICE).unwrap());
    let parts = qr_parts(&code);
    assert_eq!(parts.len(), 12);
    let field = |p: &str, i: usize| p.splitn(4, ':').nth(i).unwrap().to_string();
    for (i, p) in parts.iter().enumerate() {
        // Version 6, correction L, mode alphanumérique : 195 caractères.
        assert!(p.len() <= 195 && p.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || "/:".contains(c)), "{p}");
        assert_eq!((field(p, 0), field(p, 1)), ("S3MQ1".into(), format!("{}/12", i + 1)));
        assert_eq!(field(p, 2), field(&parts[0], 2));
    }
    assert_eq!(parts.iter().map(|p| field(p, 3)).collect::<String>(), code);
    let other = qr_parts(&text(&own_card(&BOB).unwrap()));
    assert_ne!(field(&other[0], 2), field(&parts[0], 2), "deux codes ne se mélangent pas");
}

/// Changement d'algorithme : deux clés pendant la transition, l'inconnue est
/// ignorée ; un code sans clé connue demande une mise à jour.
#[test]
fn a_card_with_a_newer_key_still_works_and_an_unknown_one_asks_for_an_update() {
    let kem = user_kem_public(&ALICE).unwrap();
    let both = open(&build(&ALICE, &[(2, kem.clone()), (3, vec![9; 2000])])).unwrap();
    assert_eq!(both.kem().unwrap(), kem);
    let newer = open(&build(&ALICE, &[(3, vec![9; 2000])])).unwrap();
    assert!(newer.kem().unwrap_err().contains("mettez S3m à jour"));
    let old = open(&own_card(&ALICE).unwrap()).unwrap();
    assert!(!both.conflicts(&old) && !newer.conflicts(&old));
    // Autre clé du même algorithme sous le même identifiant.
    let other = open(&build(&ALICE, &[(2, user_kem_public(&BOB).unwrap())])).unwrap();
    assert!(other.conflicts(&old));
    assert!(open(&build(&ALICE, &[(2, vec![1; 10])])).is_none(), "taille de clé");
    assert!(open(&build(&ALICE, &[(2, kem.clone()), (2, kem)])).is_none(), "clé en double");
}
