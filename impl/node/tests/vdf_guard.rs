//! Coût du contrôle des preuves VDF (`network.vdf-identity#cout-du-controle`).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use s3m_core::vdf::VdfProof;
use s3m_node::vdf_guard::*;

#[test]
fn a_recognized_proof_is_checked_once_and_a_false_one_is_not_remembered() {
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    let v = remembering(Arc::new(move |_, p: &VdfProof| {
        count.fetch_add(1, Ordering::SeqCst);
        Ok(p.y[0] == 1)
    }));
    let proof = |b: u8| VdfProof { y: vec![b; 100], pi: vec![2; 100] };
    for _ in 0..5 {
        assert_eq!(v(&[2; 33], &proof(1)).ok(), Some(true));
    }
    assert_eq!(n.load(Ordering::SeqCst), 1);
    // Autre identité, autre preuve : contrôlées.
    v(&[3; 33], &proof(1)).unwrap();
    for _ in 0..2 {
        assert_eq!(v(&[2; 33], &proof(9)).ok(), Some(false));
    }
    assert_eq!(n.load(Ordering::SeqCst), 4);
}

#[test]
fn an_origin_sending_false_proofs_waits_for_the_next_minute() {
    let mut f = Failures::default();
    for _ in 0..FAILURES {
        assert!(f.allowed("8.8.8.8", 600));
        f.failed("8.8.8.8");
    }
    assert!(!f.allowed("8.8.8.8", 659));
    assert!(f.allowed("8.8.4.4", 659), "autre origine");
    assert!(f.allowed("8.8.8.8", 660));
    // Origine commune : plus large.
    for _ in 0..FAILURES {
        f.failed("~172.17.0.1");
    }
    assert!(f.allowed("~172.17.0.1", 660));
}
