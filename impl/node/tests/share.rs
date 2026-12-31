//! Partage (`protocols.partage#lecture`), côté Nœud : blocs servis sur
//! autorisation signée du propriétaire, refus hors conditions, retrait,
//! débit limité.

#[path = "../../core/tests/support/attach.rs"]
mod attach;

use s3m_node::exchange::*;
use s3m_protocol::exchange::*;
use s3m_protocol::share::{sign_grant, ShareGrant, BLOCKS_PER_MINUTE};

const NODE: [u8; 32] = [0x10; 32];
const OWNER: [u8; 32] = [0x40; 32];
const STRANGER: [u8; 32] = [0x50; 32];
const SALT: [u8; 16] = [7; 16];
const NOW: u64 = 1_000_000;

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

fn owner_req(body: Body) -> Request {
    let k = attach::k_attach(&OWNER, &NODE, &SALT);
    Request {
        credential: Some(Credential::User {
            user_id: pk(&OWNER).to_vec(),
            proof: connector_proof(&k, b"c", b"n").to_vec(),
        }),
        body,
    }
}

fn share_req(signer: &[u8; 32], g: &ShareGrant, hash: &[u8]) -> Request {
    let (grant, signature) = sign_grant(signer, g);
    Request {
        credential: Some(Credential::Share { grant, signature }),
        body: Body::GetBlock {
            hash: hash.to_vec(),
        },
    }
}

#[test]
fn share_grant_reads_only_the_owner_blocks_until_revoked() {
    let mut s = NodeService::new(NODE);
    s.users.insert(
        pk(&OWNER),
        UserAccount {
            salt: attach::attachment(&OWNER, &NODE, &SALT),
            quota_bytes: 1 << 30,
            used_bytes: 0,
            root: [0; 32],
        },
    );
    let block = vec![0xAB; 65_536];
    let stored = s.handle(
        b"c",
        None,
        b"n",
        owner_req(Body::PutBlock {
            data: block.clone(),
        }),
        NOW,
    );
    let Response::Stored(hash) = stored else {
        panic!("{stored:?}")
    };
    let g = ShareGrant {
        owner_user_id: pk(&OWNER),
        node_id: pk(&NODE),
        share_id: [1; 32],
        expires_at: 0,
    };
    let read = |s: &mut NodeService, signer: &[u8; 32], g: &ShareGrant, now| {
        s.handle(b"x", None, b"n", share_req(signer, g, &hash), now)
    };
    assert_eq!(
        read(&mut s, &OWNER, &g, NOW),
        Response::BlockData(block.clone())
    );
    // Signée par un autre, pour un autre Nœud, expirée, propriétaire inconnu : refus.
    assert_eq!(
        read(&mut s, &STRANGER, &g, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    let other_node = ShareGrant {
        node_id: [9; 32],
        ..g.clone()
    };
    assert_eq!(
        read(&mut s, &OWNER, &other_node, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    let expired = ShareGrant {
        expires_at: NOW,
        ..g.clone()
    };
    assert_eq!(
        read(&mut s, &OWNER, &expired, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    let unknown = ShareGrant {
        owner_user_id: pk(&STRANGER),
        ..g.clone()
    };
    assert_eq!(
        read(&mut s, &STRANGER, &unknown, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    // Retrait par le propriétaire.
    assert_eq!(
        s.handle(
            b"c",
            None,
            b"n",
            owner_req(Body::RevokeShare {
                share_id: vec![1; 32]
            }),
            NOW
        ),
        Response::Ack { freed: 0 }
    );
    assert_eq!(
        read(&mut s, &OWNER, &g, NOW),
        Response::Failure(Refusal::Unauthorized)
    );
    // Débit limité par partage et par minute.
    let g2 = ShareGrant {
        share_id: [2; 32],
        ..g
    };
    for _ in 1..BLOCKS_PER_MINUTE {
        read(&mut s, &OWNER, &g2, NOW);
    }
    assert_eq!(
        read(&mut s, &OWNER, &g2, NOW),
        Response::BlockData(block.clone())
    );
    assert_eq!(
        read(&mut s, &OWNER, &g2, NOW),
        Response::Failure(Refusal::RateLimited)
    );
    assert_eq!(
        read(&mut s, &OWNER, &g2, NOW + 60),
        Response::BlockData(block)
    );
}

/// `protocols.partage#retrait` : seul le propriétaire retire son partage.
#[test]
fn a_user_cannot_revoke_the_share_of_another_user() {
    let mut s = NodeService::new(NODE);
    for who in [&OWNER, &STRANGER] {
        s.users.insert(
            pk(who),
            UserAccount { salt: attach::attachment(who, &NODE, &SALT), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] },
        );
    }
    let as_user = |who: &[u8; 32], body| Request {
        credential: Some(Credential::User {
            user_id: pk(who).to_vec(),
            proof: connector_proof(&attach::k_attach(who, &NODE, &SALT), b"c", b"n").to_vec(),
        }),
        body,
    };
    let block = vec![0xCD; 65_536];
    let Response::Stored(hash) = s.handle(b"c", None, b"n", as_user(&OWNER, Body::PutBlock { data: block.clone() }), NOW) else {
        panic!("bloc attendu")
    };
    let g = ShareGrant { owner_user_id: pk(&OWNER), node_id: pk(&NODE), share_id: [1; 32], expires_at: 0 };
    let revoke = |s: &mut NodeService, who| s.handle(b"c", None, b"n", as_user(who, Body::RevokeShare { share_id: vec![1; 32] }), NOW);
    revoke(&mut s, &STRANGER);
    assert_eq!(s.handle(b"x", None, b"n", share_req(&OWNER, &g, &hash), NOW), Response::BlockData(block));
    // Le retrait survit à l'enregistrement de l'état.
    revoke(&mut s, &OWNER);
    let saved = s3m_node::daemon::SavedState::capture(&s, &Default::default());
    let mut again = NodeService::new(NODE);
    saved.restore(&mut again).unwrap();
    assert_eq!(again.revoked_shares, s.revoked_shares);
    assert_eq!(s.handle(b"x", None, b"n", share_req(&OWNER, &g, &hash), NOW), Response::Failure(Refusal::Unauthorized));
}

/// État enregistré avant le 2026-12-31 (partage retiré, sans propriétaire) :
/// il reste retiré ; un changement d'identité garde les retraits.
#[test]
fn older_revocations_stay_and_follow_an_identity_rotation() {
    let mut s = NodeService::new(NODE);
    s.users.insert(
        pk(&OWNER),
        UserAccount { salt: attach::attachment(&OWNER, &NODE, &SALT), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] },
    );
    let mut saved = s3m_node::daemon::SavedState::capture(&s, &Default::default());
    saved.revoked_shares = vec!["01".repeat(32)];
    let mut again = NodeService::new(NODE);
    saved.restore(&mut again).unwrap();
    assert!(again.revoked_shares[&pk(&OWNER)].contains(&[1; 32]));
    again.rotate_user(pk(&OWNER), [9; 32], vec![1; 48], NOW);
    assert!(again.revoked_shares[&[9; 32]].contains(&[1; 32]));
}
