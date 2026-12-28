//! Invariants de `protocols.tombstones`.

use std::collections::HashSet;

use s3m_node::exchange::PartnerState;
use s3m_node::tombstones::*;

const SENDER_SEED: [u8; 32] = [0x51; 32];

fn sender_pub() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&SENDER_SEED)
        .verifying_key()
        .to_bytes()
}

fn partner() -> PartnerState {
    PartnerState { ledger: PartnerLedger { hosted_by_partner: 3, ..Default::default() }, ..Default::default() }
}

fn hosted() -> HashSet<[u8; 32]> {
    [[1u8; 32], [2; 32], [3; 32]].into()
}

/// Libération bilatérale équivalente : le récepteur libère les blocs
/// effectivement hébergés et décrémente son compte ; l'émetteur décrémente
/// le sien du même nombre à l'accusé de réception.
#[test]
fn bilateral_release_keeps_both_accounts_equivalent() {
    let mut store = hosted();
    let mut st = partner();
    let mut sender = PartnerLedger {
        hosted_for_partner: 3,
        ..Default::default()
    };
    // [9; 32] n'est pas hébergé : ignoré, non compté.
    let notice = TombstoneNotice::sign(&SENDER_SEED, 100, vec![[1; 32], [3; 32], [9; 32]]);
    let freed = apply_received(&mut st, &sender_pub(), &notice, &mut |h| {
        store.remove(h)
    })
    .unwrap();
    assert_eq!(freed, 2);
    assert_eq!(store, [[2u8; 32]].into());
    apply_acknowledged(&mut sender, freed);
    assert_eq!(st.ledger.hosted_by_partner, 1);
    assert_eq!(sender.hosted_for_partner, 1);
}

/// Preuve d'identité : un avis signé par une autre clé, ou altéré, est rejeté
/// sans rien libérer.
#[test]
fn forged_or_altered_notices_free_nothing() {
    let mut store = hosted();
    let mut st = partner();
    let forged = TombstoneNotice::sign(&[0x52; 32], 100, vec![[1; 32]]);
    assert!(
        apply_received(&mut st, &sender_pub(), &forged, &mut |h| store
            .remove(h))
        .is_err()
    );
    let mut altered = TombstoneNotice::sign(&SENDER_SEED, 100, vec![[1; 32]]);
    altered.block_hashes.push([2; 32]);
    assert!(
        apply_received(&mut st, &sender_pub(), &altered, &mut |h| store
            .remove(h))
        .is_err()
    );
    assert_eq!(store.len(), 3);
    assert_eq!(st.ledger.hosted_by_partner, 3);
}

/// La clé hybride constatée au premier avis est retenue : casser Ed25519
/// ensuite ne permet pas de parler au nom du partenaire.
#[test]
fn a_partner_keeps_the_hybrid_key_of_its_first_notice() {
    let mut store = hosted();
    let mut st = partner();
    let n = TombstoneNotice::sign(&SENDER_SEED, 100, vec![[1; 32]]);
    apply_received(&mut st, &sender_pub(), &n, &mut |h| store.remove(h)).unwrap();
    assert_eq!(st.signer, s3m_protocol::dht::signer_id(&SENDER_SEED));
    let n = TombstoneNotice::sign(&SENDER_SEED, 101, vec![[2; 32]]);
    st.signer = [9; 32];
    assert!(matches!(
        apply_received(&mut st, &sender_pub(), &n, &mut |h| store.remove(h)),
        Err(TombstoneError::Signature(_))
    ));
    assert_eq!(store.len(), 2);
}

/// Anti-rejeu : un avis de timestamp inférieur ou égal au dernier appliqué
/// est refusé.
#[test]
fn replayed_notices_are_refused() {
    let mut store = hosted();
    let mut st = partner();
    let n1 = TombstoneNotice::sign(&SENDER_SEED, 100, vec![[1; 32]]);
    apply_received(&mut st, &sender_pub(), &n1, &mut |h| store.remove(h)).unwrap();
    assert!(matches!(
        apply_received(&mut st, &sender_pub(), &n1, &mut |h| store.remove(h)),
        Err(TombstoneError::Replay)
    ));
    let older = TombstoneNotice::sign(&SENDER_SEED, 99, vec![[2; 32]]);
    assert!(matches!(
        apply_received(&mut st, &sender_pub(), &older, &mut |h| store.remove(h)),
        Err(TombstoneError::Replay)
    ));
    assert_eq!(store.len(), 2);
}

/// Séparation de contexte : une signature d'avis ne vaut pas signature
/// d'entrée DHT, et réciproquement.
#[test]
fn tombstone_label_is_distinct_from_dht_labels() {
    use s3m_protocol::dht::{EntryKind, SIG_LABEL_MIGRATION_POINTER};
    for k in [
        EntryKind::Node,
        EntryKind::User,
        EntryKind::Dispersal,
        EntryKind::Emergency,
    ] {
        assert_ne!(k.signature_label(), SIG_LABEL_TOMBSTONE);
    }
    assert_ne!(SIG_LABEL_MIGRATION_POINTER, SIG_LABEL_TOMBSTONE);
}
