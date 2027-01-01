//! `network.dht-directory`, partie commune (component `protocol`, spec V3).
//! Vecteurs : `vectors/dht_expected.rs` (bibliothèque `cryptography`).
//! La VDF est remplacée par un double injecté (la vérification chiavdf réelle
//! est couverte par `impl/core`, tests `vdf_smoke` et `vdf_fixtures`).

use flatbuffers::FlatBufferBuilder;
use s3m_core::vdf::VdfProof;
use s3m_core::CoreError;
use s3m_protocol::dht::*;
use s3m_protocol::fb::dht as fb;

include!("vectors/dht_expected.rs");

fn arr<const N: usize>(h: &str) -> [u8; N] {
    hex::decode(h).unwrap().try_into().unwrap()
}

const SEED: [u8; 32] = [0x11; 32];
const NOW: u64 = 1_800_000_000;
const GOOD_Y: [u8; 100] = [1; 100];

/// Double de VDF : accepte une preuve dont `y` vaut `GOOD_Y`.
fn fake_vdf(_id: &[u8; 33], p: &VdfProof) -> Result<bool, CoreError> {
    Ok(p.y == GOOD_Y)
}

/// Clé qui ne fait que signer : identifiant de sa clé hybride.
fn pub_of(seed: &[u8; 32]) -> [u8; 32] {
    signer_id(seed)
}

/// Identité (`node_id`) : clé Ed25519.
fn ed_of(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

fn proof<'a>(
    fbb: &mut FlatBufferBuilder<'a>,
    tag: u8,
    key: &[u8; 32],
    y: [u8; 100],
) -> flatbuffers::WIPOffset<fb::VdfProof<'a>> {
    let mut id = vec![tag];
    id.extend_from_slice(key);
    let identity = fbb.create_vector(&id);
    let y = fbb.create_vector(&y);
    let pi = fbb.create_vector(&[2u8; 100]);
    fb::VdfProof::create(
        fbb,
        &fb::VdfProofArgs {
            identity: Some(identity),
            y: Some(y),
            pi: Some(pi),
        },
    )
}

fn user_payload(
    sig_pub: &[u8; 32],
    vdf_tag: u8,
    vdf_key: &[u8; 32],
    y: [u8; 100],
    ts: u64,
) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let key = fbb.create_vector(sig_pub);
    let p = proof(&mut fbb, vdf_tag, vdf_key, y);
    let e = fb::UserEntry::create(
        &mut fbb,
        &fb::UserEntryArgs {
            sig_pub_user: Some(key),
            timestamp: ts,
            vdf_proof: Some(p),
            ciphertext: None,
        },
    );
    fb::finish_user_entry_buffer(&mut fbb, e);
    fbb.finished_data().to_vec()
}

fn emergency_payload(sig_pub: &[u8; 32], seq: u64) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let key = fbb.create_vector(sig_pub);
    let e = fb::EmergencyEntry::create(
        &mut fbb,
        &fb::EmergencyEntryArgs {
            sig_pub_emergency: Some(key),
            seq,
            timestamp: NOW,
            ciphertext: None,
        },
    );
    fb::finish_emergency_entry_buffer(&mut fbb, e);
    fbb.finished_data().to_vec()
}

fn envelope_with_tag(tag: u8, payload: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let p = fbb.create_vector(payload);
    let s = fbb.create_vector(sig);
    let env = fb::DhtEnvelope::create(
        &mut fbb,
        &fb::DhtEnvelopeArgs {
            key_algorithm: tag,
            payload: Some(p),
            signature: Some(s),
        },
    );
    fbb.finish_minimal(env);
    fbb.finished_data().to_vec()
}

fn ctx() -> VerifyContext<'static> {
    VerifyContext {
        now: NOW,
        node_lookup_key: None,
        previous_seq: None,
    }
}

fn signed_user(payload: &[u8]) -> Vec<u8> {
    build_envelope(
        payload,
        &sign(&SEED, EntryKind::User.signature_label(), payload),
    )
}

// --- Vecteurs indépendants -------------------------------------------------

#[test]
fn signature_over_labelled_payload_matches_generated_vector() {
    let sig = sign(
        &arr(FX_SIG_SEED_HEX),
        "s3m/sig/user-entry/v1",
        &hex::decode(FX_SIG_PAYLOAD_HEX).unwrap(),
    );
    // Moitié Ed25519 (l'autre moitié : `s3m-core`, `hybrid::a_second_implementation_agrees`).
    assert_eq!(hex::encode(&sig[..32]), SIG_PUB_HEX);
    assert_eq!(hex::encode(&sig[1984..2048]), SIGNATURE_HEX);
}

#[test]
fn blob_matches_generated_vector_and_is_bound_to_its_label() {
    let key = arr(FX_BLOB_KEY_HEX);
    let blob = seal_blob(
        &key,
        "dht-user-plaintext",
        &arr(FX_BLOB_NONCE_HEX),
        &hex::decode(FX_BLOB_PLAINTEXT_HEX).unwrap(),
    )
    .unwrap();
    assert_eq!(hex::encode(&blob), BLOB_HEX);
    assert_eq!(
        open_blob(&key, "dht-user-plaintext", &blob).unwrap(),
        hex::decode(FX_BLOB_PLAINTEXT_HEX).unwrap()
    );
    assert!(open_blob(&key, "dht-node-snapshot", &blob).is_err());
}

#[test]
fn lookup_keys_match_generated_vectors() {
    let of = |kind| lookup_key(kind, &arr(FX_SIGNER_HEX)).map(hex::encode);
    assert_eq!(of(EntryKind::Dispersal).as_deref(), Some(DISPERSAL_DHT_KEY_HEX));
    assert_eq!(of(EntryKind::Emergency).as_deref(), Some(EMERGENCY_DHT_KEY_HEX));
    assert_eq!(of(EntryKind::Node), None);
}

#[test]
fn republish_smoothing_matches_generated_offset_and_unix_anchor() {
    let id = hex::decode(FX_OFFSET_ID_HEX).unwrap();
    assert_eq!(republish_offset(&id), OFFSET_S);
    let t = next_republish_at(&id, NOW);
    assert!((NOW..NOW + REPUBLISH_PERIOD_S).contains(&t));
    assert_eq!(t % REPUBLISH_PERIOD_S, OFFSET_S);
}

#[test]
fn ttl_constants_are_exact_seconds() {
    assert_eq!(TTL_SIX_MONTHS_S, 15_552_000);
    assert_eq!(ONE_YEAR_S, 31_536_000);
    assert_eq!(TTL_TEN_YEARS_S, 315_360_000);
    assert_eq!(REPUBLISH_PERIOD_S, 2_592_000);
    assert_eq!(EntryKind::User.ttl_seconds(), TTL_TEN_YEARS_S);
    for k in [EntryKind::Node, EntryKind::Dispersal, EntryKind::Emergency] {
        assert_eq!(k.ttl_seconds(), TTL_SIX_MONTHS_S);
    }
}

// --- Règles de vérification -----------------------------------------------

#[test]
fn valid_user_entry_verifies_and_returns_exact_payload_bytes() {
    let pk = pub_of(&SEED);
    let payload = user_payload(&pk, 2, &pk, GOOD_Y, NOW);
    let got = verify_envelope(&signed_user(&payload), EntryKind::User, &ctx(), &fake_vdf).unwrap();
    assert_eq!(got, payload);
}

#[test]
fn altered_payload_byte_is_rejected_as_bad_signature() {
    let pk = pub_of(&SEED);
    let payload = user_payload(&pk, 2, &pk, GOOD_Y, NOW);
    let sig = sign(&SEED, EntryKind::User.signature_label(), &payload);
    let mut altered = payload.clone();
    let last = altered.len() - 1;
    altered[last] ^= 1;
    let r = verify_envelope(
        &build_envelope(&altered, &sig),
        EntryKind::User,
        &ctx(),
        &fake_vdf,
    );
    assert!(matches!(
        r,
        Err(DhtError::BadSignature) | Err(DhtError::Format(_))
    ));
}

/// Séparation de contexte : une signature produite sous un autre libellé
/// (ex. Dispersal) par la même clé est rejetée pour une entrée User.
#[test]
fn signature_under_another_type_label_is_rejected() {
    let pk = pub_of(&SEED);
    let payload = user_payload(&pk, 2, &pk, GOOD_Y, NOW);
    let sig = sign(&SEED, EntryKind::Dispersal.signature_label(), &payload);
    let r = verify_envelope(
        &build_envelope(&payload, &sig),
        EntryKind::User,
        &ctx(),
        &fake_vdf,
    );
    assert!(matches!(r, Err(DhtError::BadSignature)));
}

#[test]
fn payload_of_another_type_is_rejected_by_file_identifier() {
    let pk = pub_of(&SEED);
    let payload = emergency_payload(&pk, 1);
    let r = verify_envelope(&signed_user(&payload), EntryKind::User, &ctx(), &fake_vdf);
    assert!(matches!(r, Err(DhtError::WrongFileIdentifier)));
}

#[test]
fn key_algorithm_tags_0_1_and_255_are_rejected_with_dedicated_errors() {
    let pk = pub_of(&SEED);
    let payload = user_payload(&pk, 2, &pk, GOOD_Y, NOW);
    let sig = sign(&SEED, EntryKind::User.signature_label(), &payload);
    for tag in [0u8, 1] {
        let r = verify_envelope(
            &envelope_with_tag(tag, &payload, &sig),
            EntryKind::User,
            &ctx(),
            &fake_vdf,
        );
        assert!(matches!(r, Err(DhtError::UnsupportedKeyAlgorithm(t)) if t == tag));
    }
    let r = verify_envelope(
        &envelope_with_tag(255, &payload, &sig),
        EntryKind::User,
        &ctx(),
        &fake_vdf,
    );
    assert!(matches!(r, Err(DhtError::UnknownKeyAlgorithm(255))));
    // Tag non supporté côté identité VDF, enveloppe en tag 2.
    let p1 = user_payload(&pk, 1, &pk, GOOD_Y, NOW);
    let r = verify_envelope(&signed_user(&p1), EntryKind::User, &ctx(), &fake_vdf);
    assert!(matches!(r, Err(DhtError::UnsupportedKeyAlgorithm(1))));
}

/// Preuve VDF User : porte sur `0x02 ‖ sig_pub_user` (❓2) ; autre clé ou
/// preuve refusée par le vérificateur → rejet.
#[test]
fn user_vdf_must_prove_sig_pub_user_and_be_valid() {
    let pk = pub_of(&SEED);
    let other = [0x77; 32];
    let wrong_key = user_payload(&pk, 2, &other, GOOD_Y, NOW);
    let r = verify_envelope(&signed_user(&wrong_key), EntryKind::User, &ctx(), &fake_vdf);
    assert!(matches!(r, Err(DhtError::InvalidVdf)));
    let bad_proof = user_payload(&pk, 2, &pk, [9; 100], NOW);
    let r = verify_envelope(&signed_user(&bad_proof), EntryKind::User, &ctx(), &fake_vdf);
    assert!(matches!(r, Err(DhtError::InvalidVdf)));
}

#[test]
fn expired_entry_is_rejected() {
    let pk = pub_of(&SEED);
    let old = NOW - TTL_TEN_YEARS_S - 1;
    let payload = user_payload(&pk, 2, &pk, GOOD_Y, old);
    let r = verify_envelope(&signed_user(&payload), EntryKind::User, &ctx(), &fake_vdf);
    assert!(matches!(r, Err(DhtError::Expired)));
}

/// `EmergencyEntry` : tout `seq` inférieur ou égal au `seq` détenu est rejeté.
#[test]
fn emergency_sequence_must_strictly_increase() {
    let pk = pub_of(&SEED);
    let label = EntryKind::Emergency.signature_label();
    let mk = |seq| {
        let p = emergency_payload(&pk, seq);
        build_envelope(&p, &sign(&SEED, label, &p))
    };
    let with_prev = |prev| VerifyContext {
        previous_seq: Some(prev),
        ..ctx()
    };
    assert!(verify_envelope(&mk(6), EntryKind::Emergency, &with_prev(5), &fake_vdf).is_ok());
    for seq in [5, 4] {
        let r = verify_envelope(&mk(seq), EntryKind::Emergency, &with_prev(5), &fake_vdf);
        assert!(matches!(r, Err(DhtError::StaleSequence)));
    }
}

/// `NodeEntry` : clé de vérification = clé de recherche `pub_node`.
#[test]
fn node_entry_is_verified_with_its_lookup_key() {
    let pk = ed_of(&SEED);
    let mut fbb = FlatBufferBuilder::new();
    let p = proof(&mut fbb, 2, &pub_of(&SEED), GOOD_Y);
    let e = fb::NodeEntry::create(
        &mut fbb,
        &fb::NodeEntryArgs {
            timestamp: NOW,
            vdf_proof: Some(p),
            ..Default::default()
        },
    );
    fb::finish_node_entry_buffer(&mut fbb, e);
    let payload = fbb.finished_data().to_vec();
    let env = build_envelope(
        &payload,
        &sign(&SEED, EntryKind::Node.signature_label(), &payload),
    );
    let good = VerifyContext {
        node_lookup_key: Some(&pk),
        ..ctx()
    };
    assert!(verify_envelope(&env, EntryKind::Node, &good, &fake_vdf).is_ok());
    let other = ed_of(&[0x12; 32]);
    let bad = VerifyContext {
        node_lookup_key: Some(&other),
        ..ctx()
    };
    assert!(matches!(
        verify_envelope(&env, EntryKind::Node, &bad, &fake_vdf),
        Err(DhtError::BadSignature)
    ));
}

/// `migration_pointer` : signature `pub_node_recovery` sous son libellé,
/// `old_node_id` = nœud porteur, `seq` ≥ 1 et strictement croissant.
#[test]
fn migration_pointer_rules() {
    let recovery_seed = [0x21; 32];
    let recovery_pub = pub_of(&recovery_seed);
    let old_id = [0xA0; 32];
    let new_id = [0xB0; 32];
    let build = |old: [u8; 32], seq: u64, seed: [u8; 32]| {
        let mut fbb = FlatBufferBuilder::new();
        let o = fbb.create_vector(&old);
        let n = fbb.create_vector(&new_id);
        let p = fb::MigrationPointerPayload::create(
            &mut fbb,
            &fb::MigrationPointerPayloadArgs {
                old_node_id: Some(o),
                new_node_id: Some(n),
                seq,
                timestamp: NOW,
            },
        );
        fbb.finish_minimal(p);
        let payload = fbb.finished_data().to_vec();
        let sig = sign(&seed, SIG_LABEL_MIGRATION_POINTER, &payload);
        let mut fbb = FlatBufferBuilder::new();
        let pv = fbb.create_vector(&payload);
        let sv = fbb.create_vector(&sig);
        let smp = fb::SignedMigrationPointer::create(
            &mut fbb,
            &fb::SignedMigrationPointerArgs {
                payload: Some(pv),
                signature: Some(sv),
            },
        );
        fbb.finish_minimal(smp);
        fbb.finished_data().to_vec()
    };
    let check = |buf: &[u8], prev| {
        let smp = flatbuffers::root::<fb::SignedMigrationPointer>(buf).unwrap();
        verify_migration_pointer(smp, &recovery_pub, &old_id, prev)
    };
    assert_eq!(
        check(&build(old_id, 1, recovery_seed), None).unwrap(),
        new_id
    );
    assert!(matches!(
        check(&build([0xA1; 32], 1, recovery_seed), None),
        Err(DhtError::MigrationMismatch)
    ));
    assert!(matches!(
        check(&build(old_id, 2, recovery_seed), Some(2)),
        Err(DhtError::StaleSequence)
    ));
    assert!(matches!(
        check(&build(old_id, 0, recovery_seed), None),
        Err(DhtError::StaleSequence)
    ));
    assert!(matches!(
        check(&build(old_id, 1, [0x22; 32]), None),
        Err(DhtError::BadSignature)
    ));
}

/// L'adaptateur déduit le type d'entrée du `file_identifier` et l'expiration
/// du `timestamp` ; un payload sans identifiant connu est rejeté.
#[test]
fn inspect_envelope_reports_kind_timestamp_seq_and_expiry() {
    let pk = pub_of(&SEED);
    let s = inspect_envelope(&signed_user(&user_payload(&pk, 2, &pk, GOOD_Y, NOW))).unwrap();
    assert_eq!((s.kind, s.timestamp, s.seq), (EntryKind::User, NOW, None));
    assert_eq!(s.expires_at(), NOW + TTL_TEN_YEARS_S);
    let e = inspect_envelope(&signed_user(&emergency_payload(&pk, 9))).unwrap();
    assert_eq!((e.kind, e.seq), (EntryKind::Emergency, Some(9)));
    assert!(matches!(
        inspect_envelope(&build_envelope(b"pas un flatbuffer", &[0; 64])),
        Err(DhtError::WrongFileIdentifier) | Err(DhtError::Format(_))
    ));
}

fn dispersal_key() -> [u8; 32] {
    lookup_key(EntryKind::Dispersal, &pub_of(&SEED)).unwrap()
}

fn dispersal_envelope(ts: u64) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let key = fbb.create_vector(&pub_of(&SEED));
    let e = fb::DispersalEntry::create(
        &mut fbb,
        &fb::DispersalEntryArgs { sig_pub_dispersal: Some(key), timestamp: ts, ciphertext: None, node_proof: None },
    );
    fb::finish_dispersal_entry_buffer(&mut fbb, e);
    let p = fbb.finished_data().to_vec();
    build_envelope(&p, &sign(&SEED, EntryKind::Dispersal.signature_label(), &p))
}

/// `network.dht-directory#regles-de-verification-a-la-lecture` : un
/// `timestamp` en avance de plus d'un jour est refusé, un léger décalage
/// d'horloge ne l'est pas.
#[test]
fn entries_dated_in_the_future_are_refused_beyond_the_clock_tolerance() {
    let accept = |ts| accept_record(&dispersal_key(), &dispersal_envelope(ts), None, NOW, &fake_vdf);
    assert_eq!(accept(NOW).unwrap(), NOW + TTL_SIX_MONTHS_S);
    assert!(accept(NOW + CLOCK_TOLERANCE_S).is_ok());
    for ts in [NOW + CLOCK_TOLERANCE_S + 1, NOW + 600 * ONE_YEAR_S, u64::MAX] {
        assert!(matches!(accept(ts), Err(DhtError::FutureTimestamp)), "{ts}");
    }
}

/// Une entrée détenue et datée du futur ne bloque pas les suivantes.
#[test]
fn a_held_entry_dated_in_the_future_does_not_block_valid_ones() {
    let held = dispersal_envelope(NOW + 10 * ONE_YEAR_S);
    assert!(accept_record(&dispersal_key(), &dispersal_envelope(NOW), Some(&held), NOW, &fake_vdf).is_ok());
    let held = dispersal_envelope(NOW + 5);
    assert!(matches!(
        accept_record(&dispersal_key(), &dispersal_envelope(NOW), Some(&held), NOW, &fake_vdf),
        Err(DhtError::StaleTimestamp)
    ));
}

/// La durée de vie restante reste ajoutable à un instant, quelle que soit la
/// date reçue ou relue sur disque.
#[test]
fn remaining_life_is_bounded_by_the_longest_entry_life() {
    assert_eq!(remaining_life(NOW + 60, NOW).as_secs(), 60);
    assert_eq!(remaining_life(NOW - 60, NOW).as_secs(), 0);
    assert_eq!(remaining_life(u64::MAX, NOW).as_secs(), TTL_TEN_YEARS_S + CLOCK_TOLERANCE_S);
}

/// `network.dht-directory#lecture` : un pair peut rendre une ancienne version,
/// signée et valide ; la plus récente reçue est gardée.
#[test]
fn a_reading_keeps_the_freshest_valid_answer() {
    use s3m_protocol::dht::{dispersal_deletion_envelope, lookup_key, Reading};
    let seed = [0x31; 32];
    let key = lookup_key(EntryKind::Dispersal, &pub_of(&seed)).unwrap().to_vec();
    let at = |t: u64| dispersal_deletion_envelope(&seed, t);
    let (old, new, later) = (at(1_000), at(2_000), at(3_000));
    let other = dispersal_deletion_envelope(&[0x32; 32], 9_000);
    let mut r = Reading::new(key.clone());
    for (e, enough) in [(&old, false), (&other, false), (&new, false), (&old, false), (&new, true)] {
        assert_eq!(r.answer(e, 3_000, &fake_vdf), enough);
    }
    assert!(!r.waited());
    assert_eq!(r.best(), Some(new.clone()));
    // Copie locale : comparée, sans compter comme une réponse.
    let mut r = Reading::new(key.clone());
    assert!(!r.answer(&new, 3_000, &fake_vdf));
    assert!(!r.offer(&old, 3_000, &fake_vdf));
    assert!(r.offer(&later, 3_000, &fake_vdf));
    assert_eq!(r.best(), Some(later));
    assert_eq!(Reading::new(key).best(), None);
}
