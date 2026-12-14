//! `protocols.historique-versions#blocage` : messages du blocage après une
//! modification massive, et seuil commun aux appareils.

use s3m_protocol::entries::{mass_change_threshold, merge_mass_change, MASS_CHANGE_DEFAULT, MASS_CHANGE_MIN};
use s3m_protocol::exchange::*;

fn alert() -> MassChangeAlert {
    MassChangeAlert {
        suspect_root: vec![5; 32],
        origin_peer_id: vec![6; 38],
        reported_by: vec![7; 38],
        frozen_at: 1_800_000_000,
        changed: 312,
    }
}

#[test]
fn freeze_messages_roundtrip() {
    let cred = Some(Credential::User { user_id: vec![1; 32], proof: vec![2; 32] });
    for body in [
        Body::FreezeSpace { suspect_root: vec![3; 32], changed: 120 },
        Body::FreezeSpace { suspect_root: vec![], changed: 100 },
        Body::UnfreezeSpace { approve: true },
        Body::UnfreezeSpace { approve: false },
    ] {
        let r = Request { credential: cred.clone(), body };
        assert_eq!(decode_request(&encode_request(&r)).unwrap(), r);
    }
    for r in [
        Response::RootState {
            committed: false,
            current_root: vec![5; 32],
            quota_bytes: 1,
            used_bytes: 0,
            current_root_seal: vec![],
            alert: Some(alert()),
            approved_root: vec![4; 32],
            held_approved: true,
        },
        Response::SpaceFrozen(alert()),
        Response::RootList {
            versions: vec![RootVersion { root: vec![1; 32], committed_by: vec![6; 38], ..Default::default() }],
            retention_s: 30,
        },
    ] {
        assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
    }
}

#[test]
fn a_malformed_suspect_root_is_rejected() {
    let r = Request { credential: None, body: Body::FreezeSpace { suspect_root: vec![3; 31], changed: 1 } };
    assert_eq!(decode_request(&encode_request(&r)), Err(Refusal::Malformed));
}

#[test]
fn threshold_defaults_floors_and_merges_by_date() {
    assert_eq!(mass_change_threshold(0), MASS_CHANGE_DEFAULT);
    assert_eq!(mass_change_threshold(3), MASS_CHANGE_MIN);
    assert_eq!(mass_change_threshold(500), 500);
    assert_eq!(merge_mass_change((50, 10), (300, 20)), (300, 20));
    assert_eq!(merge_mass_change((50, 30), (300, 20)), (50, 30));
}
