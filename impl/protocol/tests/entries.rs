//! Construction des entrées DHT Node et User (`network.dht-directory`).

use s3m_core::vdf::VdfProof;
use s3m_protocol::dht::accept_record;
use s3m_protocol::phrase_history::{Event, Kind};
use s3m_protocol::entries::*;

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s)
        .verifying_key()
        .to_bytes()
}

fn proof() -> VdfProof {
    VdfProof {
        y: vec![1; 100],
        pi: vec![2; 100],
    }
}

#[test]
fn proof_cache_roundtrips() {
    let p = proof();
    let back = decode_proof(&encode_proof(&p)).unwrap();
    assert_eq!((back.y, back.pi), (p.y, p.pi));
    assert!(decode_proof(&[0]).is_none());
}

/// L'entrée Node est acceptée sous `pub_node` ; la VDF est vérifiée sur
/// `0x02 ‖ clé hybride du Nœud`.
#[test]
fn node_entry_is_accepted_with_proof_on_tagged_pub_node() {
    let seed = [5u8; 32];
    let env = node_entry_envelope(
        &seed,
        &NodeEntryParams {
            ip: "203.0.113.7",
            port: 4002,
            timestamp: 1_000,
            proof: &proof(),
            pub_node_recovery: &pk(&[6; 32]),
            snapshot_pointer: Some(b"pointeur"),
            addrs: &[],
            pub_node_announce: None,
            name: Some(" Nœud	de Paul "),
            config_ciphertext: None,
            migration_pointer: None,
        },
        &[1; 12],
    )
    .unwrap();
    assert_eq!(node_entry_name(&env).as_deref(), Some("Nœudde Paul"));
    let want = node_identity(&seed).unwrap();
    let ok = accept_record(&pk(&seed), &env, None, 1_000, &|id, _| Ok(*id == want));
    assert!(ok.is_ok(), "{ok:?}");
    assert!(accept_record(&pk(&seed), &env, None, 1_000, &|_, _| Ok(false)).is_err());
    // Casser Ed25519 ne suffit pas à remplacer une entrée détenue : la clé
    // hybride doit rester la même.
    let payload = {
        let e = flatbuffers::root::<s3m_protocol::fb::dht::DhtEnvelope>(&env).unwrap();
        e.payload().unwrap().bytes().to_vec()
    };
    let msg = s3m_protocol::dht::signed_message(s3m_protocol::dht::EntryKind::Node.signature_label(), &payload);
    let (theirs, ed) = (s3m_core::hybrid::sign(&[9; 32], &msg).unwrap(), ed25519_dalek::SigningKey::from_bytes(&seed));
    let half = ed25519_dalek::Signer::sign(&ed, &msg).to_bytes();
    let forged = [&pk(&seed)[..], &theirs[32..1984], &half, &theirs[2048..]].concat();
    let forged = s3m_protocol::dht::build_envelope(&payload, &forged);
    let e = accept_record(&pk(&seed), &forged, Some(&env), 1_000, &|_, _| Ok(true)).unwrap_err();
    assert!(matches!(e, s3m_protocol::dht::DhtError::BadSignature), "{e:?}");
    assert!(accept_record(&pk(&seed), &env, Some(&env), 1_000, &|_, _| Ok(true)).is_ok());
    let (addrs, direct) = node_entry_addrs(&env).unwrap();
    assert!(addrs.is_empty());
    assert_eq!(direct, Some(("203.0.113.7".to_string(), 4002)));
    let relayed =
        vec!["/ip4/198.51.100.1/tcp/4002/p2p/12D3KooWRelay/p2p-circuit/p2p/12D3KooWMe".to_string()];
    let env = node_entry_envelope(
        &seed,
        &NodeEntryParams {
            ip: "",
            port: 0,
            timestamp: 1_001,
            proof: &proof(),
            pub_node_recovery: &pk(&[6; 32]),
            snapshot_pointer: None,
            addrs: &relayed,
            pub_node_announce: None,
            name: None,
            config_ciphertext: None,
            migration_pointer: None,
        },
        &[1; 12],
    )
    .unwrap();
    assert_eq!(
        node_entry_addrs(&env).unwrap(),
        (relayed, None),
        "Nœud derrière un NAT"
    );
}

#[test]
fn user_entry_is_accepted_and_opens_with_the_user_key_only() {
    let (priv_user, pub_user) = ([7u8; 32], pk(&[7u8; 32]));
    let plain = UserPlain {
        fs_root_hash: [9; 32],
        encryption_salt: [3; 16],
        key_version: 1,
        attachments: vec![Attachment {
            node_id: [4; 32],
            salt: vec![5; 16],
            node_keys: vec![6; 1184],
            timestamp: 10,
            inactivity_detected_at: 0,
            node_label: "Maison".into(),
        }],
        pseudo: "Perso".into(),
        devices: vec![DeviceRec { device_id: [1; 16], peer_id: vec![2; 38], name: "PC bureau".into(), added_at: 5, updated_at: 6, deleted: false }],
        contacts: vec![
            ContactRec { user_id: [6; 32], pseudo: "Alice".into(), updated_at: 8, deleted: false },
            ContactRec { user_id: [7; 32], updated_at: 9, deleted: true, ..Default::default() },
        ],
        mass_change_threshold: 250,
        mass_change_threshold_at: 7,
        phrase_events: vec![
            Event { at: 5, kind: Kind::Created, device: [1; 16] },
            Event { at: 6, kind: Kind::Shown, device: [1; 16] },
            Event { at: 9, kind: Kind::Verified, device: [2; 16] },
        ],
    };
    let (key, env) =
        user_entry_envelope(&priv_user, &pub_user, 1_000, &proof(), &plain, &[2; 12]).unwrap();
    let want = user_identity(&priv_user, &pub_user).unwrap();
    assert!(accept_record(&key, &env, None, 1_000, &|id, _| Ok(*id == want)).is_ok());
    assert_eq!(open_user_entry(&priv_user, &env).unwrap(), plain);
    assert!(open_user_entry(&[8; 32], &env).is_err());
}

/// `network.dht-directory#cle-de-recherche` : la clé de recherche engage la clé
/// de signature, l'entrée d'un autre n'y est jamais acceptée.
#[test]
fn a_user_entry_signed_by_someone_else_is_refused_at_this_key() {
    let plain = UserPlain::default();
    let entry = |seed: u8, at| user_entry_envelope(&[seed; 32], &pk(&[seed; 32]), at, &proof(), &plain, &[2; 12]).unwrap();
    let ((key, mine), (_, other)) = (entry(7, 1_000), entry(8, 1_001));
    let accept = |env: &[u8], held: Option<&[u8]>| accept_record(&key, env, held, 2_000, &|_, _| Ok(true));
    assert!(accept(&mine, None).is_ok());
    assert!(accept(&other, None).is_err());
    assert!(accept(&other, Some(&mine)).is_err());
}

#[test]
fn device_lists_merge_by_latest_change() {
    let d = |id: u8, name: &str, at: u64| DeviceRec { device_id: [id; 16], name: name.into(), updated_at: at, added_at: id as u64, ..Default::default() };
    let m = merge_devices(&[d(1, "ancien", 1), d(2, "B", 5)], &[d(1, "PC", 3), d(3, "C", 2)]);
    assert_eq!(m.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), vec!["PC", "B", "C"]);
    let many: Vec<_> = (0..40).map(|i| d(i, "x", i as u64)).collect();
    assert_eq!(merge_devices(&many, &[]).len(), MAX_DEVICES);
}

fn contact(id: u8, pseudo: &str, at: u64) -> ContactRec {
    ContactRec { user_id: [id; 32], pseudo: pseudo.into(), updated_at: at, deleted: false }
}

fn mark(id: u8, at: u64) -> ContactRec {
    ContactRec { user_id: [id; 32], updated_at: at, deleted: true, ..Default::default() }
}

const OWN: [u8; 32] = [0xEE; 32];

#[test]
fn contact_lists_merge_the_same_way_on_every_device() {
    let merge = |a: &[ContactRec], b: &[ContactRec]| {
        let m = merge_contacts(a, b, &OWN, 100);
        assert_eq!(m, merge_contacts(b, a, &OWN, 100), "ordre des appareils sans effet");
        assert_eq!(m, merge_contacts(&m, a, &OWN, 100), "refaire la fusion ne change rien");
        assert_eq!(m, merge_contacts(&m, b, &OWN, 100));
        m
    };
    // Le plus récent gagne ; l'absent est ajouté.
    assert_eq!(merge(&[contact(1, "Vieux", 5), contact(2, "Bob", 1)], &[contact(1, "Neuf", 6)]), vec![contact(1, "Neuf", 6), contact(2, "Bob", 1)]);
    // Égalité : suppression, puis plus petit pseudo en octets.
    assert_eq!(merge(&[contact(1, "A", 5)], &[mark(1, 5)]), vec![mark(1, 5)]);
    assert_eq!(merge(&[contact(1, "b", 5)], &[contact(1, "Z", 5)]), vec![contact(1, "Z", 5)]);
    // Supprimé puis recréé.
    assert_eq!(merge(&[mark(1, 5)], &[contact(1, "A", 6)]), vec![contact(1, "A", 6)]);
    // Même pseudo sans casse : gardé par le plus récent, l'autre contact reste.
    assert_eq!(merge(&[contact(1, "Élo", 5)], &[contact(2, "élo", 6)]), vec![contact(1, "", 5), contact(2, "élo", 6)]);
    // Jamais soi-même, sans marque.
    assert_eq!(merge(&[contact(0xEE, "Moi", 5)], &[]), vec![]);
}

#[test]
fn a_deletion_mark_lasts_ninety_days() {
    let end = 5 + CONTACT_MARK_S;
    assert_eq!(CONTACT_MARK_S, 7_776_000);
    assert_eq!(merge_contacts(&[mark(1, 5)], &[contact(1, "A", 4)], &OWN, end), vec![mark(1, 5)]);
    assert_eq!(merge_contacts(&[mark(1, 5)], &[], &OWN, end + 1), vec![]);
}

#[test]
fn at_most_200_contacts_are_published_oldest_marks_dropped_first() {
    let mut list: Vec<_> = (0..195).map(|i| contact(i, "", 1)).collect();
    list.extend((0..10).map(|i| mark(200 + i, 10 + u64::from(i))));
    let out = published_contacts(&list);
    assert_eq!(out.len(), MAX_CONTACTS);
    assert_eq!(out.iter().filter(|c| !c.deleted).count(), 195);
    assert_eq!(out.iter().filter(|c| c.deleted).map(|c| c.updated_at).min(), Some(15));
}

#[test]
fn the_published_size_hides_the_number_of_contacts() {
    let (priv_user, pub_user) = ([7u8; 32], pk(&[7u8; 32]));
    let size = |n: usize, name: usize| {
        let contacts = (0..n).map(|i| contact(i as u8, &"x".repeat(name), 1)).collect();
        let plain = UserPlain { contacts, ..Default::default() };
        let env = user_entry_envelope(&priv_user, &pub_user, 1_000, &proof(), &plain, &[2; 12]).unwrap().1;
        assert_eq!(open_user_entry(&priv_user, &env).unwrap(), plain);
        env.len()
    };
    let empty = size(0, 0);
    // Sans contact ou avec quelques-uns : même taille, au-delà par pas de 4 Kio.
    assert_eq!(empty, size(10, 20));
    for n in 0..=MAX_CONTACTS {
        for name in [0, 1, 7, 64] {
            assert_eq!((size(n, name) - empty) % USER_PLAIN_BLOCK, 0, "{n} contacts, pseudo de {name}");
        }
    }
    // Le carnet plein tient dans un message de l'annuaire (64 Kio).
    assert!(size(MAX_CONTACTS, 64) < 48 * 1024);
}
