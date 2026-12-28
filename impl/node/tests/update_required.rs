//! `agilite.migration-vehicule` (partie node) : partenaire passé à un
//! algorithme plus récent.

#[path = "../../core/tests/support/future_node.rs"]
mod future_node;

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

use s3m_node::exchange::{follow_key_upgrade, BlockServer, NodeService, PartnerState};
use s3m_protocol::dht::{sign, signer_id, verify_signature};
use s3m_protocol::exchange::{Body, Id, Refusal, Request, Response};
use s3m_protocol::key_upgrade::{current, KeyUpgrade, SignedKeyUpgrade, Transition, SIG_LABEL_KEY_UPGRADE};

const ME: [u8; 32] = [0x31; 32];
const PARTNER: [u8; 32] = [0x32; 32];

fn pk(s: &[u8; 32]) -> Id {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

/// Le partenaire refuse ce logiciel : c'est retenu, puis oublié dès qu'il
/// répond de nouveau.
#[tokio::test(flavor = "multi_thread")]
async fn a_partner_that_refuses_this_version_is_noted_until_it_answers() {
    let too_old = Arc::new(AtomicBool::new(true));
    let noise = s3m_node::net::noise_upgrade(s3m_protocol::network::current());
    let handler: future_node::Handler = Box::new(|_, _, _| Response::Failure(Refusal::NotFound));
    let addr = future_node::start(PARTNER, noise, handler, too_old.clone()).await;
    let service = Arc::new(s3m_node::service_lock::ServiceLock::new(NodeService::new(ME)));
    let me = BlockServer::start(ME, "/ip4/127.0.0.1/tcp/0".parse().unwrap(), service.clone(), Arc::new(|| 1_000)).await.unwrap();
    let ask = || me.request(addr.clone(), Request { credential: None, body: Body::FetchFragment { hash: vec![1; 32] } });
    let noted = || service.lock().unwrap().usage.lock().unwrap().update_required.contains(&pk(&PARTNER));
    assert_eq!(ask().await.unwrap(), Response::Failure(Refusal::UpgradeRequired));
    assert!(noted());
    too_old.store(false, Relaxed);
    assert_eq!(ask().await.unwrap(), Response::Failure(Refusal::NotFound));
    assert!(!noted());
}

/// Un avis valide remplace la seule clé retenue : le compte du partenaire
/// reste. L'algorithme 3 est simulé par une seconde clé hybride.
#[test]
fn a_partner_key_upgrade_keeps_its_account() {
    fn check(tag: u8, id: &Id, label: &str, payload: &[u8], sig: &[u8]) -> bool {
        matches!(tag, 2 | 3) && verify_signature(id, label, payload, sig).is_ok()
    }
    let t = Transition { from: 2, to: 3, switch_at: 5_000, check };
    let new = [0x33; 32];
    let u = KeyUpgrade { identity: pk(&PARTNER), old_algorithm: 2, new_algorithm: 3, old_signer: signer_id(&PARTNER), new_signer: signer_id(&new) };
    let payload = u.encode();
    let list = [SignedKeyUpgrade {
        old_signature: sign(&PARTNER, SIG_LABEL_KEY_UPGRADE, &payload),
        new_signature: sign(&new, SIG_LABEL_KEY_UPGRADE, &payload),
        payload,
    }];
    let mut st = PartnerState { signer: signer_id(&PARTNER), proved_at: 42, ..Default::default() };
    let before = st;
    // Ce logiciel ne connaît aucune transition : rien ne change.
    assert!(!follow_key_upgrade(&mut st, &pk(&PARTNER), &list, current().as_ref(), 1_000));
    // Partenaire dont aucune clé n'est retenue : l'avis n'en apporte pas.
    assert!(!follow_key_upgrade(&mut PartnerState::default(), &pk(&PARTNER), &list, Some(&t), 1_000));
    assert!(follow_key_upgrade(&mut st, &pk(&PARTNER), &list, Some(&t), 1_000));
    assert_eq!(st, PartnerState { signer: signer_id(&new), ..before });
    // Rejoué : l'ancienne clé n'est plus celle qui est retenue.
    assert!(!follow_key_upgrade(&mut st, &pk(&PARTNER), &list, Some(&t), 1_000));
}
