//! `agilite.migration-vehicule` : avis de changement de clé. L'algorithme 3
//! n'existe pas : il est simulé par une seconde clé hybride.

use s3m_protocol::dht::{sign, signer_id, verify_signature, DhtError};
use s3m_protocol::exchange::{decode_response, encode_response, Id, Refusal, Response};
use s3m_protocol::key_upgrade::*;

const OLD: [u8; 32] = [1; 32];
const NEW: [u8; 32] = [2; 32];
const THIEF: [u8; 32] = [3; 32];
const NODE: Id = [9; 32];
const J: u64 = 2_000_000_000;

fn check(tag: u8, id: &Id, label: &str, payload: &[u8], sig: &[u8]) -> bool {
    matches!(tag, 2 | 3) && verify_signature(id, label, payload, sig).is_ok()
}

const T: Transition = Transition { from: 2, to: 3, switch_at: J, check };

fn notice(old_seed: &[u8; 32], new_seed: &[u8; 32], u: &KeyUpgrade) -> SignedKeyUpgrade {
    let payload = u.encode();
    SignedKeyUpgrade {
        old_signature: sign(old_seed, SIG_LABEL_KEY_UPGRADE, &payload),
        new_signature: sign(new_seed, SIG_LABEL_KEY_UPGRADE, &payload),
        payload,
    }
}

fn upgrade() -> KeyUpgrade {
    KeyUpgrade { identity: NODE, old_algorithm: 2, new_algorithm: 3, old_signer: signer_id(&OLD), new_signer: signer_id(&NEW) }
}

#[test]
fn a_notice_needs_both_signatures_and_the_retained_key() {
    let old = signer_id(&OLD);
    let ok = notice(&OLD, &NEW, &upgrade());
    assert_eq!(verify(&ok, &NODE, &old, Some(&T), J - 1).unwrap(), signer_id(&NEW));
    // Une seule des deux clés ne suffit pas.
    for (a, b) in [(&THIEF, &NEW), (&OLD, &THIEF)] {
        assert!(matches!(verify(&notice(a, b, &upgrade()), &NODE, &old, Some(&T), J), Err(DhtError::BadSignature)));
    }
    // Autre clé retenue (déjà remplacée, ou clé de secours), autre identité.
    assert!(verify(&ok, &NODE, &signer_id(&NEW), Some(&T), J).is_err());
    assert!(verify(&ok, &[8; 32], &old, Some(&T), J).is_err());
    // Contenu altéré ou illisible.
    let mut bad = ok.clone();
    *bad.payload.last_mut().unwrap() ^= 1;
    assert!(verify(&bad, &NODE, &old, Some(&T), J).is_err());
    bad.payload = vec![0; 3];
    assert!(verify(&bad, &NODE, &old, Some(&T), J).is_err());
}

#[test]
fn a_notice_only_goes_forward_and_only_during_the_transition() {
    let old = signer_id(&OLD);
    let ok = notice(&OLD, &NEW, &upgrade());
    assert!(verify(&ok, &NODE, &old, Some(&T), J + GRACE_S - 1).is_ok());
    assert!(matches!(verify(&ok, &NODE, &old, Some(&T), J + GRACE_S), Err(DhtError::Expired)));
    // Repli vers un algorithme plus ancien, ou sur place.
    for (from, to) in [(3, 2), (2, 2), (2, 1)] {
        let u = KeyUpgrade { old_algorithm: from, new_algorithm: to, ..upgrade() };
        let n = notice(&OLD, &NEW, &u);
        assert!(verify(&n, &NODE, &old, Some(&T), J).is_err());
        assert!(verify(&n, &NODE, &old, Some(&Transition { from, to, ..T }), J).is_err());
    }
    // Ce logiciel ne connaît aucune transition : tout est refusé.
    assert!(current().is_none());
    assert!(verify(&ok, &NODE, &old, current().as_ref(), J).is_err());
}

#[test]
fn the_first_valid_notice_of_a_list_is_followed() {
    let old = signer_id(&OLD);
    let list = [notice(&THIEF, &THIEF, &upgrade()), notice(&OLD, &NEW, &upgrade())];
    assert_eq!(successor(&list, &NODE, &old, Some(&T), J), Some(signer_id(&NEW)));
    assert_eq!(successor(&list[..1], &NODE, &old, Some(&T), J), None);
}

#[test]
fn the_update_required_refusal_roundtrips() {
    let r = Response::Failure(Refusal::UpgradeRequired);
    assert_eq!(decode_response(&encode_response(&r)).unwrap(), r);
}

/// Entrée Node détenue sous l'ancienne clé : celle de la nouvelle clé n'est
/// admise que si elle porte l'avis.
#[test]
fn a_directory_entry_changes_key_only_with_its_notice() {
    use flatbuffers::FlatBufferBuilder;
    use s3m_protocol::dht::{build_envelope, same_or_successor, EntryKind};
    use s3m_protocol::fb::dht as fb;
    let entry = |seed: &[u8; 32], u: Option<&SignedKeyUpgrade>| {
        let mut b = FlatBufferBuilder::new();
        let list = u.map(|u| {
            let args = fb::SignedKeyUpgradeArgs {
                payload: Some(b.create_vector(&u.payload)),
                old_signature: Some(b.create_vector(&u.old_signature)),
                new_signature: Some(b.create_vector(&u.new_signature)),
            };
            let o = fb::SignedKeyUpgrade::create(&mut b, &args);
            b.create_vector(&[o])
        });
        let e = fb::NodeEntry::create(&mut b, &fb::NodeEntryArgs { key_upgrades: list, ..Default::default() });
        fb::finish_node_entry_buffer(&mut b, e);
        let payload = b.finished_data().to_vec();
        build_envelope(&payload, &sign(seed, EntryKind::Node.signature_label(), &payload))
    };
    let (held, ok) = (entry(&OLD, None), notice(&OLD, &NEW, &upgrade()));
    let admits = |env: &[u8], t: Option<&Transition>| same_or_successor(&NODE, &held, env, t, J);
    assert!(admits(&entry(&OLD, None), None), "même clé");
    assert!(admits(&entry(&NEW, Some(&ok)), Some(&T)));
    assert!(!admits(&entry(&NEW, Some(&ok)), None), "hors transition");
    assert!(!admits(&entry(&NEW, None), Some(&T)), "sans avis");
    assert!(!admits(&entry(&THIEF, Some(&ok)), Some(&T)), "avis d'une autre clé");
}
