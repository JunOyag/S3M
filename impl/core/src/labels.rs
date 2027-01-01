//! Registre des étiquettes de `crypto.symmetric-suite` (Phase 0, spec V3) —
//! source unique des chaînes du protocole. Réf. spec :
//! docs/03-crypto/symmetric-suite.md, sections « KDF — HKDF-SHA256 »,
//! « Registre des étiquettes KDF » et « AAD ».
//!
//! Deux registres distincts, mêmes règles d'unicité et d'immuabilité :
//!
//! 1. **Étiquettes KDF** : le `label` de la convention
//!    `info = KDF_PREFIX ‖ L(label) ‖ L(entrées publiques…)` (voir
//!    `symmetric_suite::kdf`). Une étiquette n'apparaît qu'une fois.
//! 2. **Contextes d'AAD** : qualifient un *chiffré*, jamais une dérivation.
//!
//! Une révision de la convention change `KDF_PREFIX` (`…/kdf/v2`), donc la
//! version de protocole. Unicité testée par `tests/labels.rs`.

/// Préfixe brut, en tête de tout `info` HKDF du protocole.
pub const KDF_PREFIX: &str = "s3m/kdf/v1";

/// `sig_priv_dispersal` — crypto.k-attach.
pub const DISPERSAL_SIGNING: &str = "dispersal-signing";
/// `K_dispersal_content` — crypto.k-dispersal.
pub const DISPERSAL_CONTENT: &str = "dispersal-content";
/// `K_dispersal_block` — crypto.k-dispersal.
pub const DISPERSAL_BLOCK: &str = "dispersal-block";
/// Preuve d'origine d'une fiche de dispersion — deploiement.disaster-recovery.
pub const DISPERSAL_ORIGIN: &str = "dispersal-origin";
/// `K_emergency_content` — protocols.espace-secours.
pub const EMERGENCY_CONTENT: &str = "emergency-content";
/// `sig_priv_emergency` — protocols.espace-secours.
pub const EMERGENCY_SIGNING: &str = "emergency-signing";
/// `K_self` — crypto.k-self.
pub const ATTACHMENT_RECOVERY: &str = "attachment-recovery";
/// `K_root` : descripteur scellé de la racine (`crypto.k-self#k-root`).
pub const ROOT_DESCRIPTOR: &str = "root-descriptor";
/// `K_node_self` — crypto.k-node-self.
pub const NODE_RECOVERY: &str = "node-recovery";
/// graine de `sig_priv_user` — network.dht-directory.
pub const DHT_SIGNING: &str = "dht-signing";
/// `K_elem` (clé d'élément) — crypto.k-block, protocols.partage.
pub const ELEMENT: &str = "element";
/// `K_block` — crypto.k-block.
pub const BLOCK: &str = "block";
/// `K_child_wrap` (clés des enfants d'un répertoire) — protocols.partage.
pub const CHILD_WRAP: &str = "child-wrap";
/// `K_share_content` — protocols.partage.
pub const SHARE_CONTENT: &str = "share-content";
/// graine de `sig_priv_share` — protocols.partage.
pub const SHARE_SIGNING: &str = "share-signing";
/// Clé hybride d'une invitation de partage — protocols.partage.
pub const SHARE_INVITE: &str = "share-invite-hybrid";
/// Clé d'une enveloppe de rotation — securite.incidents-compromissions.
pub const ROTATION_ENVELOPE: &str = "rotation-envelope-mixed";
/// Secret de l'ancienne phrase mêlé à cette clé — même page.
pub const ROTATION_SECRET: &str = "rotation-envelope-secret";
/// `K_wrap` — crypto.symmetric-suite.
pub const MASTER_KEY_WRAP: &str = "master-key-wrap";
/// Preuve d'authentification Connecteur → Nœud — protocols.echange-blocs.
pub const CONNECTOR_AUTH: &str = "connector-auth";
/// `K_node_snapshot` — deploiement.disaster-recovery § Snapshot.
pub const NODE_SNAPSHOT: &str = "node-snapshot";
/// Secret TOTP de l'administration à distance — deploiement.appairage-admin.
pub const ADMIN_TOTP: &str = "admin-totp";
/// `K_node_config` — deploiement.configuration-noeud.
pub const NODE_CONFIG: &str = "node-config";

/// Sceaux de l'historique d'affichage de la phrase — deploiement.packaging.
pub const PHRASE_HISTORY: &str = "phrase-history";

/// Graine ML-KEM-768 d'une identité (Nœud, Utilisateur) — agilite.k-attach-kem.
pub const KEM_KEYGEN: &str = "mlkem768-keygen";
/// Aléa d'encapsulation du Connecteur — agilite.k-attach-kem.
pub const KEM_ENCAPS: &str = "mlkem768-encaps";
/// `K_attach` hybride — agilite.k-attach-kem.
pub const ATTACH_HYBRID: &str = "attach-hybrid";
/// Graine ML-DSA-65 associée à une graine Ed25519 — agilite.signature-mldsa.
pub const MLDSA_KEYGEN: &str = "mldsa65-keygen";

/// Les 28 étiquettes KDF du registre — source du test d'unicité.
pub const ALL_KDF_LABELS: [&str; 28] = [
    PHRASE_HISTORY,
    DISPERSAL_ORIGIN,
    KEM_KEYGEN,
    KEM_ENCAPS,
    ATTACH_HYBRID,
    MLDSA_KEYGEN,
    ELEMENT,
    CHILD_WRAP,
    SHARE_CONTENT,
    SHARE_SIGNING,
    SHARE_INVITE,
    ROTATION_ENVELOPE,
    ROTATION_SECRET,
    DISPERSAL_SIGNING,
    DISPERSAL_CONTENT,
    DISPERSAL_BLOCK,
    EMERGENCY_CONTENT,
    EMERGENCY_SIGNING,
    ATTACHMENT_RECOVERY,
    ROOT_DESCRIPTOR,
    NODE_RECOVERY,
    DHT_SIGNING,
    BLOCK,
    MASTER_KEY_WRAP,
    CONNECTOR_AUTH,
    NODE_SNAPSHOT,
    ADMIN_TOTP,
    NODE_CONFIG,
];

/// Étiquettes retirées — jamais réutilisables (test `tests/labels.rs`).
pub const RETIRED_LABELS: [&str; 7] = [
    "attach",
    "dht-lookup",
    "share-invite",
    "rotation-envelope",
    "s3m/block/v1",
    "s3m/synthetic-nonce/v1",
    "s3m/master-key-wrap/v1",
];

/// Contexte AAD du wrap de `master_key` — suivi de
/// `u16(version_wrappée) ‖ u16(version_courante)`. (Les blocs n'ont pas de
/// contexte : leur AAD est l'en-tête de version seul.)
pub const AAD_CONTEXT_MASTER_KEY_WRAP: &str = "master-key-wrap";

/// Contextes d'AAD du registre distinct. Les libellés AAD des blobs DHT
/// (page network.dht-directory) y seront ajoutés par cette tâche.
pub const ALL_AAD_CONTEXTS: [&str; 1] = [AAD_CONTEXT_MASTER_KEY_WRAP];
