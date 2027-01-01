//! Registres d'étiquettes — id `crypto.symmetric-suite` (spec V3).
//!
//! Invariants de la page (« Registre des étiquettes KDF », « AAD ») :
//! 1. **unicité globale** de chaque étiquette dans son registre ;
//! 2. **contenu exact** — les chaînes sont celles publiées par la page ;
//! 3. **immuabilité** — aucune étiquette retirée en V3 n'est réutilisée.

use std::collections::HashSet;

use s3m_core::labels::{
    AAD_CONTEXT_MASTER_KEY_WRAP, ALL_AAD_CONTEXTS, ALL_KDF_LABELS, ATTACHMENT_RECOVERY, NODE_CONFIG,
    BLOCK, CHILD_WRAP, CONNECTOR_AUTH, DHT_SIGNING, DISPERSAL_BLOCK, DISPERSAL_CONTENT, DISPERSAL_ORIGIN,
    DISPERSAL_SIGNING, ELEMENT, EMERGENCY_CONTENT, EMERGENCY_SIGNING, KDF_PREFIX, MASTER_KEY_WRAP,
    NODE_RECOVERY, NODE_SNAPSHOT, PHRASE_HISTORY, RETIRED_LABELS, ROOT_DESCRIPTOR, SHARE_CONTENT, SHARE_INVITE, SHARE_SIGNING,
    ROTATION_ENVELOPE, ROTATION_SECRET, ATTACH_HYBRID, KEM_ENCAPS, KEM_KEYGEN, MLDSA_KEYGEN,
};

#[test]
fn kdf_labels_are_globally_unique() {
    let set: HashSet<_> = ALL_KDF_LABELS.iter().collect();
    assert_eq!(set.len(), ALL_KDF_LABELS.len());
    assert!(ALL_KDF_LABELS.iter().all(|l| !l.is_empty()));
}

#[test]
fn aad_contexts_are_unique() {
    let set: HashSet<_> = ALL_AAD_CONTEXTS.iter().collect();
    assert_eq!(set.len(), ALL_AAD_CONTEXTS.len());
}

#[test]
fn retired_labels_are_never_reused() {
    for retired in RETIRED_LABELS {
        assert!(!ALL_KDF_LABELS.contains(&retired), "{retired}");
        assert_ne!(retired, KDF_PREFIX);
    }
}

#[test]
fn labels_match_the_spec_registry() {
    assert_eq!(KDF_PREFIX, "s3m/kdf/v1");
    let expected = [
        (KEM_KEYGEN, "mlkem768-keygen"),
        (KEM_ENCAPS, "mlkem768-encaps"),
        (ATTACH_HYBRID, "attach-hybrid"),
        (MLDSA_KEYGEN, "mldsa65-keygen"),
        (DISPERSAL_SIGNING, "dispersal-signing"),
        (DISPERSAL_CONTENT, "dispersal-content"),
        (DISPERSAL_BLOCK, "dispersal-block"),
        (DISPERSAL_ORIGIN, "dispersal-origin"),
        (EMERGENCY_CONTENT, "emergency-content"),
        (EMERGENCY_SIGNING, "emergency-signing"),
        (ATTACHMENT_RECOVERY, "attachment-recovery"),
        (ROOT_DESCRIPTOR, "root-descriptor"),
        (NODE_RECOVERY, "node-recovery"),
        (DHT_SIGNING, "dht-signing"),
        (BLOCK, "block"),
        (MASTER_KEY_WRAP, "master-key-wrap"),
        (CONNECTOR_AUTH, "connector-auth"),
        (NODE_SNAPSHOT, "node-snapshot"),
        (NODE_CONFIG, "node-config"),
        (PHRASE_HISTORY, "phrase-history"),
        (ELEMENT, "element"),
        (CHILD_WRAP, "child-wrap"),
        (SHARE_CONTENT, "share-content"),
        (SHARE_SIGNING, "share-signing"),
        (SHARE_INVITE, "share-invite-hybrid"),
        (ROTATION_ENVELOPE, "rotation-envelope-mixed"),
        (ROTATION_SECRET, "rotation-envelope-secret"),
    ];
    for (got, want) in expected {
        assert_eq!(got, want);
    }
    assert_eq!(ALL_KDF_LABELS.len(), 28);
    assert_eq!(AAD_CONTEXT_MASTER_KEY_WRAP, "master-key-wrap");
}
