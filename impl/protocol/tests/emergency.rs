//! Invariants de `protocols.espace-secours` (partie commune).

use s3m_protocol::emergency::*;
use s3m_protocol::exchange::*;

fn manifest(base: u8, ts: u64, root: u8, partner: u8) -> Manifest {
    let p = [partner; 32];
    Manifest {
        user_id: [1; 32],
        partners: vec![Partner {
            node_id: p,
            ip: "192.0.2.1".into(),
            port: 4001,
        }],
        blocks: vec![([root; 32], p)],
        sizes: [([root; 32], 65_536)].into_iter().collect(),
        roots: vec![RootChange {
            timestamp: ts,
            new_root: [root; 32],
            encryption_salt: [7; 16],
            key_version: 1,
        }],
        base_fs_root_hash: [base; 32],
        timestamp: ts,
    }
}

#[test]
fn manifest_roundtrips_through_the_signed_encrypted_entry() {
    let k = [9; 32];
    let m = manifest(2, 10, 3, 4);
    let env = emergency_entry_envelope(&k, 5, 10, &[1; 12], &m).unwrap();
    assert_eq!(open_emergency_entry(&k, &env).unwrap(), (5, m));
    // Une autre clé d'attachement ne déchiffre rien.
    assert!(open_emergency_entry(&[8; 32], &env).is_err());
    // L'enveloppe est acceptée par la règle DHT (signature de sig_pub_emergency).
    let key = s3m_protocol::dht::emergency_dht_key(&k);
    assert!(s3m_protocol::dht::accept_record(&key, &env, None, 10, &|_, _| Ok(false)).is_ok());
    // Entrée valide d'un autre attachement, de séquence plus haute : refusée.
    let other = emergency_entry_envelope(&[8; 32], 6, 11, &[1; 12], &manifest(2, 11, 3, 4)).unwrap();
    assert!(s3m_protocol::dht::accept_record(&key, &other, Some(&env), 20, &|_, _| Ok(false)).is_err());
}

#[test]
fn merge_keeps_both_connectors_and_drops_a_stale_base() {
    let a = manifest(2, 10, 3, 4);
    let b = manifest(2, 20, 5, 6);
    let m = merge_manifest(Some(&a), &b);
    assert_eq!(m.partners.len(), 2);
    assert_eq!(m.blocks.len(), 2);
    assert_eq!(m.pending_root(&[2; 32]).unwrap().new_root, [5; 32]);
    assert_eq!(m.blocks_at(&[4; 32]), vec![[3; 32]]);
    assert!(
        m.pending_root(&[3; 32]).is_none(),
        "autre racine : rien à réconcilier"
    );
    // Entrée construite sur une autre racine : remplacée.
    let c = manifest(9, 30, 8, 4);
    assert_eq!(merge_manifest(Some(&m), &c), c);
}

#[test]
fn deposit_and_release_signatures_are_bound_to_their_inputs() {
    let sig_priv_user = [3; 32];
    let sig_pub_user = s3m_protocol::dht::signer_id(&sig_priv_user);
    let keys = emergency_keys(&[9; 32]).unwrap();
    let s = emergency_deposit_signature(&sig_priv_user, &keys.sig_pub, b"me", b"partner");
    assert!(verify_emergency_deposit(
        &sig_pub_user,
        &keys.sig_pub,
        b"me",
        b"partner",
        &s
    ));
    assert!(!verify_emergency_deposit(
        &sig_pub_user,
        &keys.sig_pub,
        b"thief",
        b"partner",
        &s
    ));
    assert!(!verify_emergency_deposit(
        &sig_pub_user,
        &[0; 32],
        b"me",
        b"partner",
        &s
    ));

    let Body::EmergencyRelease {
        emergency_pub,
        timestamp,
        hashes,
        signature,
    } = emergency_release(&keys.sig_priv, 42, &[[1; 32], [2; 32]])
    else {
        panic!()
    };
    assert_eq!(emergency_pub, keys.sig_pub.to_vec());
    assert!(verify_emergency_release(
        &emergency_pub,
        timestamp,
        &hashes,
        &signature
    ));
    assert!(!verify_emergency_release(
        &emergency_pub,
        43,
        &hashes,
        &signature
    ));
    assert!(!verify_emergency_release(
        &emergency_pub,
        timestamp,
        &hashes[..32],
        &signature
    ));
}

/// Suivi côté Connecteur (`protocols.espace-secours#suivi-connecteur`) :
/// blocs pas encore repris par le Nœud principal, par Nœud de secours,
/// avec leur volume ; la taille survit à la fusion et à l'aller-retour.
#[test]
fn blocks_not_taken_are_counted_per_rescue_node_with_their_size() {
    let mut m = manifest(2, 10, 3, 4);
    let q = [5; 32];
    m.partners.push(Partner {
        node_id: q,
        ip: String::new(),
        port: 0,
    });
    m.blocks.push(([6; 32], q));
    m.blocks.push(([8; 32], [4; 32]));
    m.sizes.insert([8; 32], 1000);
    // [6; 32] : taille inconnue (dépôt antérieur).
    let all = m.not_taken_by_partner(&|_| false);
    assert_eq!(all, vec![([4; 32], 2, 65_536 + 1000), (q, 1, 0)]);
    let some = m.not_taken_by_partner(&|h| *h == [3; 32] || *h == [6; 32]);
    assert_eq!(some, vec![([4; 32], 1, 1000)]);
    assert!(m.not_taken_by_partner(&|_| true).is_empty());
    let back = decode_manifest(&encode_manifest(&m)).unwrap();
    assert_eq!(back.sizes, m.sizes);
    let mut other = manifest(2, 11, 9, 4);
    other.sizes.insert([3; 32], 1);
    let merged = merge_manifest(Some(&m), &other);
    assert_eq!(merged.sizes.get(&[8; 32]), Some(&1000));
    assert_eq!(merged.sizes.get(&[3; 32]), Some(&65_536), "taille déjà connue gardée");
    assert_eq!(merged.sizes.get(&[9; 32]), Some(&65_536));
}
