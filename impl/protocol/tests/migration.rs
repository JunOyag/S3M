//! Invariants de `protocols.migration-noeud` (partie commune) :
//! autorisation et avis de migration, codage des requêtes et réponses.

use s3m_protocol::dht::signer_id;
use s3m_protocol::exchange::*;
use s3m_protocol::migration::{self, Failure, Notice, Progress, State};

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

const USER: [u8; 32] = [7; 32];
const OLD: [u8; 32] = [8; 32];
const NEW: [u8; 32] = [9; 32];
const MID: [u8; 16] = [5; 16];
const NOW: u64 = 1_800_000_000;

fn notice() -> Notice {
    Notice {
        user_id: pk(&USER),
        old_node_id: pk(&OLD),
        new_node_id: pk(&NEW),
        new_node_addrs: vec!["/ip4/10.0.0.2/udp/4001/quic-v1".into()],
        new_salt: [3; 16],
        migration_id: MID,
        frozen_at: NOW,
    }
}

#[test]
fn migration_requests_and_responses_roundtrip() {
    let g = migration::issue_grant(&USER, &pk(&OLD), &pk(&NEW), &MID, NOW, 86_400);
    let n = migration::sign_notice(&USER, &notice());
    let bodies = vec![
        Body::StartMigration {
            grant: g.clone(),
            old_node_addrs: vec!["/ip4/10.0.0.1/udp/4001/quic-v1".into()],
        },
        Body::MigrationStatus,
        Body::HandoffDispersal {
            dispersal_root_pointer: vec![1; 200],
            k_dispersal_content: vec![2; 32],
        },
        Body::CancelMigration { migration_id: MID.to_vec() },
        Body::FreezeForMigration { notice: n.clone() },
        Body::ConcludeMigration { migration_id: MID.to_vec() },
        Body::ListBlocks { after: vec![], limit: 100 },
        Body::GetBlock { hash: vec![4; 32] },
    ];
    for body in bodies {
        for credential in [
            None,
            Some(Credential::User { user_id: vec![1; 32], proof: vec![2; 32] }),
            Some(Credential::Migration(g.clone())),
        ] {
            let r = Request { credential, body: body.clone() };
            assert_eq!(decode_request(&encode_request(&r)).unwrap(), r);
        }
    }
    for state in [State::Transferring, State::Rebuilding, State::WaitingGrant, State::Complete, State::Failed] {
        let r = Response::MigrationProgress(Progress {
            state,
            total: 1_000,
            from_old_node: 600,
            rebuilt: 300,
            missing: 2,
            needs_handoff: true,
            ..Default::default()
        });
        assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    }
    // Raison d'un échec et instant du premier échec : transportés tels quels.
    for failure in [Failure::None, Failure::NothingRecoverable, Failure::BlocksMissing] {
        let r = Response::MigrationProgress(Progress {
            state: State::Failed,
            failure,
            failing_since: 1_797_460_000,
            ..Default::default()
        });
        assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    }
    let r = Response::Migrated { notice: n.clone() };
    assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    // L'avis transmis reste vérifiable tel quel après le transport.
    let Ok(Request { body: Body::FreezeForMigration { notice: got }, .. }) =
        decode_request(&encode_request(&Request { credential: None, body: Body::FreezeForMigration { notice: n } }))
    else {
        panic!()
    };
    assert_eq!(migration::open_notice(&got, &pk(&USER), Some(&signer_id(&USER))).unwrap(), notice());
}

#[test]
fn grant_admits_only_the_new_node_at_the_old_node_for_at_most_a_day() {
    let g = migration::issue_grant(&USER, &pk(&OLD), &pk(&NEW), &MID, NOW, 10 * 86_400);
    let ok = migration::verify_grant(&g, |_| Some(signer_id(&USER)), &pk(&OLD), &pk(&NEW), NOW + 10).unwrap();
    assert_eq!(ok.user_id, pk(&USER));
    assert_eq!(ok.migration_id, MID);
    // Durée bornée à 24 h même si plus est demandé.
    assert_eq!(ok.expires_at, NOW + migration::GRANT_MAX_S);
    assert_eq!(
        migration::verify_grant(&g, |_| Some(signer_id(&USER)), &pk(&OLD), &pk(&NEW), NOW + migration::GRANT_MAX_S),
        Err(Refusal::Unauthorized)
    );
    // Autre demandeur, autre Nœud présenté : refus.
    assert_eq!(migration::verify_grant(&g, |_| Some(signer_id(&USER)), &pk(&OLD), &pk(&USER), NOW), Err(Refusal::Unauthorized));
    assert_eq!(migration::verify_grant(&g, |_| Some(signer_id(&USER)), &pk(&NEW), &pk(&NEW), NOW), Err(Refusal::Unauthorized));
    // Autorisation altérée : signature invalide.
    let mut bad = g.clone();
    let last = bad.grant.len() - 1;
    bad.grant[last] ^= 1;
    assert!(migration::verify_grant(&bad, |_| Some(signer_id(&USER)), &pk(&OLD), &pk(&NEW), NOW).is_err());
    // Renouvellement : même migration_id, nouvelle échéance.
    let r = migration::issue_grant(&USER, &pk(&OLD), &pk(&NEW), &MID, NOW + migration::GRANT_RENEW_S, 86_400);
    let r = migration::verify_grant(&r, |_| Some(signer_id(&USER)), &pk(&OLD), &pk(&NEW), NOW + migration::GRANT_MAX_S).unwrap();
    assert_eq!(r.migration_id, MID);
    // Côté nouveau Nœud : l'Utilisateur de la connexion, ce Nœud-ci.
    assert!(migration::verify_grant(&g, |_| Some([0; 32]), &pk(&OLD), &pk(&NEW), NOW).is_err(), "autre clé hybride");
    assert!(migration::verify_grant_as_new_node(&g, &pk(&USER), None, &pk(&NEW), NOW).is_err());
    assert!(migration::verify_grant_as_new_node(&g, &pk(&USER), Some(signer_id(&USER)), &pk(&NEW), NOW).is_ok());
    assert_eq!(migration::verify_grant_as_new_node(&g, &pk(&OLD), Some(signer_id(&USER)), &pk(&NEW), NOW), Err(Refusal::Unauthorized));
    assert_eq!(migration::verify_grant_as_new_node(&g, &pk(&USER), Some(signer_id(&USER)), &pk(&OLD), NOW), Err(Refusal::Unauthorized));
}

#[test]
fn notice_is_signed_by_the_user_and_bound_to_it() {
    let n = migration::sign_notice(&USER, &notice());
    assert_eq!(migration::open_notice(&n, &pk(&USER), Some(&signer_id(&USER))).unwrap(), notice());
    assert_eq!(migration::open_notice(&n, &pk(&OLD), Some(&signer_id(&OLD))), Err(Refusal::Unauthorized));
    // Avis signé par un tiers au nom de l'Utilisateur : refusé.
    let forged = migration::sign_notice(&OLD, &notice());
    assert_eq!(migration::open_notice(&forged, &pk(&USER), Some(&signer_id(&USER))), Err(Refusal::Unauthorized));
    assert_eq!(migration::open_notice(&[1, 2, 3], &pk(&USER), Some(&signer_id(&USER))), Err(Refusal::Malformed));
}
