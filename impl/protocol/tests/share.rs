//! Partage (`protocols.partage`), partie commune : autorisation signée,
//! pointeur dans l'annuaire lié à la clé du propriétaire, jeton, lien et
//! invitation, codage des requêtes.

use s3m_protocol::dht::accept_record;
use s3m_protocol::exchange::*;
use s3m_protocol::share::*;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

const OWNER: [u8; 32] = [0x11; 32];
const BOB: [u8; 32] = [0x22; 32];
const NOW: u64 = 1_000_000;

#[test]
fn grant_is_signed_by_its_owner() {
    let g = ShareGrant {
        owner_user_id: pk(&OWNER),
        node_id: [3; 32],
        share_id: [4; 32],
        expires_at: 0,
    };
    let (bytes, sig) = sign_grant(&OWNER, &g);
    assert_eq!(verify_grant(&bytes, &sig).unwrap(), (g.clone(), s3m_protocol::dht::signer_id(&OWNER)));
    let (_, other) = sign_grant(&BOB, &g);
    assert!(verify_grant(&bytes, &other).is_err(), "signée par un autre");
}

#[test]
fn pointer_is_readable_with_the_token_and_bound_to_the_owner_key() {
    let token = ShareToken::new(&OWNER, [7; 32]);
    let p = SharePointer {
        share_id: token.share_id(),
        is_dir: true,
        name: "Photos".into(),
        size_bytes: 0,
        modified_at: 5,
        first_block_hash: [8; 32],
        element_key: [9; 32],
        node_id: [3; 32],
        node_addrs: vec!["/ip4/1.2.3.4/tcp/4001".into()],
        owner_label: "Alice".into(),
        grant: (vec![1], vec![2]),
        revoked: false,
        owner_successions: vec![],
        owner_card: vec![7; 1281],
    };
    let env = share_entry_envelope(&signing_seed(&OWNER, &token.secret), &token, &p, 1, NOW, &[1; 12]).unwrap();
    assert_eq!(open_share_entry(&env, &token, NOW).unwrap(), (1, p.clone()));
    // Les pairs n'acceptent l'entrée que sous la clé liée au propriétaire.
    let vdf = |_: &[u8; s3m_core::vdf::TAGGED_IDENTITY_LEN], _: &s3m_core::vdf::VdfProof| Ok(false);
    assert!(accept_record(&token.dht_key(), &env, None, NOW, &vdf).is_ok());
    assert!(accept_record(&[0; 32], &env, None, NOW, &vdf).is_err());
    // Un destinataire (sans la clé du propriétaire) ne peut pas réécrire.
    let forged = share_entry_envelope(
        &signing_seed(&BOB, &[7; 32]),
        &ShareToken {
            sig_pub: token.sig_pub,
            ..ShareToken::new(&BOB, [7; 32])
        },
        &p,
        2,
        NOW,
        &[2; 12],
    )
    .unwrap();
    assert!(open_share_entry(&forged, &token, NOW).is_err());
    // Seq : une entrée plus ancienne ne remplace pas la plus récente.
    let newer = share_entry_envelope(&signing_seed(&OWNER, &token.secret), &token, &p, 3, NOW, &[3; 12]).unwrap();
    assert!(accept_record(&token.dht_key(), &env, Some(&newer), NOW, &vdf).is_err());
    // Mauvais secret : illisible.
    assert!(open_share_entry(
        &env,
        &ShareToken {
            secret: [0; 32],
            ..token
        },
        NOW
    )
    .is_err());
}

#[test]
fn links_and_invites_carry_the_token() {
    let token = ShareToken::new(&OWNER, [7; 32]);
    let link = token.link();
    assert!(link.starts_with("s3m://partage#"));
    assert_eq!(ShareToken::parse(&link, &BOB, &pk(&BOB)).unwrap(), token);
    let kem = s3m_core::hybrid::user_kem_public(&BOB).unwrap();
    let random = InviteRandom { ephemeral: [5; 32], coins: [4; 32], nonce: [6; 12] };
    let inv = token.invite(&pk(&BOB), &kem, &random).unwrap();
    assert!(inv.starts_with("S3MS2:"));
    assert_eq!(ShareToken::parse(&inv, &BOB, &pk(&BOB)).unwrap(), token);
    assert!(
        ShareToken::parse(&inv, &OWNER, &pk(&OWNER)).is_err(),
        "pas pour lui"
    );
    assert!(ShareToken::parse("bonjour", &BOB, &pk(&BOB)).is_err());
    // Recopiée avec des retours à la ligne, en minuscules.
    let folded: String = inv.to_lowercase().chars().enumerate().flat_map(|(i, c)| [Some(c), (i % 76 == 75).then_some('\n')]).flatten().collect();
    assert_eq!(ShareToken::parse(&folded, &BOB, &pk(&BOB)).unwrap(), token);
    // Ancien format, puis algorithme plus récent (premier octet : 3).
    assert!(ShareToken::parse(&inv.replace("S3MS2:", "S3MS1:"), &BOB, &pk(&BOB)).unwrap_err().contains("ancienne version"));
    let mut b = s3m_core::identity_derivation::base32_decode(&inv[6..]).unwrap();
    b[0] = 3;
    let newer = format!("S3MS2:{}", s3m_core::identity_derivation::base32_encode(&b));
    assert!(ShareToken::parse(&newer, &BOB, &pk(&BOB)).unwrap_err().contains("mettez S3m à jour"));
}

#[test]
fn share_requests_roundtrip() {
    let r = Request {
        credential: Some(Credential::Share {
            grant: vec![1, 2],
            signature: vec![3],
        }),
        body: Body::GetBlock { hash: vec![4; 32] },
    };
    assert_eq!(decode_request(&encode_request(&r)).unwrap(), r);
    let r = Request {
        credential: Some(Credential::User {
            user_id: vec![1; 32],
            proof: vec![2; 32],
        }),
        body: Body::RevokeShare {
            share_id: vec![9; 32],
        },
    };
    assert_eq!(decode_request(&encode_request(&r)).unwrap(), r);
}

/// Succession d'identité (`#apres-rotation`) : signée par le Nœud, suivie dans
/// l'ordre depuis le propriétaire connu ; celle d'un tiers est ignorée.
#[test]
fn owner_successions_are_followed_only_when_signed_by_the_node() {
    const NODE: [u8; 32] = [0x33; 32];
    let node = pk(&NODE);
    let s = |k: &[u8; 32], old: u8, new: u8| {
        sign_succession(k, &Succession { old_user_id: [old; 32], new_user_id: [new; 32], rotated_at: NOW })
    };
    let list = vec![s(&NODE, 1, 2), s(&NODE, 2, 3)];
    assert_eq!(open_succession(&list[0], &node).unwrap(), Succession { old_user_id: [1; 32], new_user_id: [2; 32], rotated_at: NOW });
    assert_eq!(follow_successions(&[1; 32], &node, &list), [3; 32]);
    assert_eq!(follow_successions(&[2; 32], &node, &list), [3; 32], "première déjà connue");
    assert_eq!(follow_successions(&[9; 32], &node, &list), [9; 32]);
    // Forgée par qui détient l'ancienne phrase : pas la clé du Nœud.
    let forged = vec![s(&OWNER, 1, 6)];
    assert!(open_succession(&forged[0], &node).is_err());
    assert_eq!(follow_successions(&[1; 32], &node, &forged), [1; 32]);
    assert!(open_succession(b"x", &node).is_err());
    // Dans le pointeur, et réponse du Nœud.
    let token = ShareToken::new(&OWNER, [7; 32]);
    let p = SharePointer { share_id: token.share_id(), owner_successions: list.clone(), ..Default::default() };
    let seed = signing_seed(&OWNER, &token.secret);
    assert_eq!(ShareToken::with_seed(&seed, token.secret), token);
    let env = share_entry_envelope(&seed, &token, &p, 1, NOW, &[1; 12]).unwrap();
    assert_eq!(open_share_entry(&env, &token, NOW).unwrap().1.owner_successions, list);
    let r = Response::UserSuccession(list[0].clone());
    assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
}
