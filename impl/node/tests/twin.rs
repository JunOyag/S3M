//! Identité dupliquée (`securite.incidents-compromissions#identite-dupliquee`) :
//! avertissement sur relecture de l'annuaire (plus de contrôle mDNS depuis
//! le 2026-11-30 : un Nœud configuré ne s'annonce pas sur le réseau local).

use s3m_node::publish::NodeEntryState;

#[test]
fn foreign_entry_under_our_key_warns_after_two_readbacks() {
    use s3m_core::vdf::VdfProof;
    use s3m_protocol::entries::{node_entry_envelope, NodeEntryParams};
    let seed = [0x43; 32];
    let pk = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let proof = VdfProof {
        y: vec![1; 100],
        pi: vec![2; 100],
    };
    let env = |addrs: &[String]| {
        node_entry_envelope(
            &seed,
            &NodeEntryParams {
                ip: "",
                port: 0,
                timestamp: 5,
                proof: &proof,
                pub_node_recovery: &pk,
                snapshot_pointer: None,
                addrs,
                pub_node_announce: None,
                name: None,
            },
            &[0; 12],
        )
        .unwrap()
    };
    let mine = env(&["/ip4/192.168.0.7/tcp/4001".to_string()]);
    let foreign = env(&["/ip4/192.168.0.8/tcp/4001".to_string()]);
    let mut s = NodeEntryState {
        last_envelope: Some(mine.clone()),
        published_addrs: vec!["/ip4/192.168.0.7/tcp/4001".into()],
        ..Default::default()
    };
    s.check_readback(&mine);
    assert!(s.twin_warning.is_none());
    s.check_readback(&foreign);
    assert!(s.twin_warning.is_none(), "une seule relecture : pas encore");
    s.check_readback(&foreign);
    assert!(s.twin_warning.is_some());
    s.check_readback(&mine);
    assert!(s.twin_warning.is_none(), "l'avertissement disparaît");
}
