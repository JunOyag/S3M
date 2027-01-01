//! Annuaire DHT — id `network.dht-directory`, partie commune Nœud/Connecteur
//! (component `protocol`, spec V3). Réf. spec :
//! docs/01-network-dht/dht-directory.md. Aucune I/O : l'adaptateur réseau
//! (Kademlia) vit dans `impl/node` et `impl/connector`.
//!
//! - enveloppe signée : signature hybride (`agilite.signature-mldsa`) sur `L(libellé du type) ‖ payload`,
//!   octets exacts reçus, jamais réserialisés ;
//! - `file_identifier` par type, tag `key_algorithm`, preuve VDF (Node, User),
//!   expiration et séquences vérifiés avant de rendre une entrée ;
//! - blobs AEAD `nonce ‖ chiffré ‖ tag`, AAD = `L(libellé) ‖ u16be(1)` ;
//! - TTL en secondes et lissage des republications.

use flatbuffers::FlatBufferBuilder;
use s3m_core::symmetric_suite::{
    aead_open, aead_seal, canonical_encode, hash_sha256, AEAD_NONCE_LEN, AEAD_TAG_LEN,
};
use s3m_core::hybrid;
use s3m_core::vdf::{check_key_algorithm, VdfProof, KEY_ALGORITHM_HYBRID, TAGGED_IDENTITY_LEN};
use s3m_core::CoreError;
use thiserror::Error;

use crate::fb::dht;

/// « 6 mois » : durée de vie Node, DispersalManifest, EmergencyManifest.
pub const TTL_SIX_MONTHS_S: u64 = 15_552_000;
/// « 1 an » : republication de secours d'une entrée User sans écriture.
pub const ONE_YEAR_S: u64 = 31_536_000;
/// « 10 ans » : durée de vie User.
pub const TTL_TEN_YEARS_S: u64 = 315_360_000;
/// Message Kademlia au plus, enregistrement compris (`network.dht-directory`,
/// « Tailles ») : 16 Kio par défaut dans libp2p, trop peu pour les contacts.
pub const MAX_KAD_MESSAGE: usize = 64 * 1024;
/// Période de republication (« mensuelle »).
pub const REPUBLISH_PERIOD_S: u64 = 2_592_000;
/// Avance d'horloge tolérée sur le `timestamp` d'une entrée : 1 jour.
pub const CLOCK_TOLERANCE_S: u64 = 86_400;
/// Version de protocole portée par l'AAD des blobs (`schema_version`).
pub const SCHEMA_VERSION: u16 = 1;
/// Libellé de signature du pointeur de migration.
pub const SIG_LABEL_MIGRATION_POINTER: &str = "s3m/sig/migration-pointer/v1";

/// Erreurs de vérification d'une entrée DHT — chaque cause est distincte.
#[derive(Debug, Error)]
pub enum DhtError {
    #[error("buffer FlatBuffers invalide : {0}")]
    Format(&'static str),
    #[error("file_identifier inattendu pour ce type d'entrée")]
    WrongFileIdentifier,
    #[error("algorithme de clé non supporté (tag {0})")]
    UnsupportedKeyAlgorithm(u8),
    #[error("entrée écrite par un logiciel plus récent (tag {0}) : mise à jour de S3m nécessaire")]
    UnknownKeyAlgorithm(u8),
    #[error("tag incohérent entre l'identité VDF et l'enveloppe")]
    InconsistentKeyAlgorithm,
    #[error("signature invalide")]
    BadSignature,
    #[error("clé de recherche d'un autre signataire")]
    WrongKey,
    #[error("preuve VDF absente, mal formée ou invalide")]
    InvalidVdf,
    #[error("entrée expirée")]
    Expired,
    #[error("entrée datée du futur")]
    FutureTimestamp,
    #[error("séquence non strictement croissante")]
    StaleSequence,
    #[error("entrée plus ancienne que celle déjà détenue")]
    StaleTimestamp,
    #[error("pointeur de migration incohérent avec l'entrée qui le porte")]
    MigrationMismatch,
    #[error(transparent)]
    Core(#[from] CoreError),
}

/// Les quatre types d'entrée DHT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Node,
    User,
    Dispersal,
    Emergency,
    /// Alerte de compromission (`protocols.canal-noeud`).
    Alert,
    /// Pointeur d'un partage (`protocols.partage`).
    Share,
}

impl EntryKind {
    /// Libellé de signature (séparation de contexte uniforme, ❓3).
    pub fn signature_label(self) -> &'static str {
        match self {
            Self::Node => "s3m/sig/node-entry/v1",
            Self::User => "s3m/sig/user-entry/v1",
            Self::Dispersal => "s3m/sig/dispersal-entry/v1",
            Self::Emergency => "s3m/sig/emergency-entry/v1",
            Self::Alert => "s3m/sig/alert-entry/v1",
            Self::Share => "s3m/sig/share-entry/v1",
        }
    }

    /// Libellé AAD du blob chiffré porté par l'entrée.
    pub fn blob_aad_label(self) -> &'static str {
        match self {
            Self::Node => "dht-node-snapshot",
            Self::User => "dht-user-plaintext",
            Self::Dispersal => "dht-dispersal-root",
            Self::Emergency => "dht-emergency-manifest",
            // L'alerte est en clair : aucun blob chiffré.
            Self::Alert => "",
            Self::Share => "dht-share-pointer",
        }
    }

    /// `file_identifier` FlatBuffers du payload.
    pub fn file_identifier(self) -> &'static str {
        match self {
            Self::Node => dht::NODE_ENTRY_IDENTIFIER,
            Self::User => dht::USER_ENTRY_IDENTIFIER,
            Self::Dispersal => dht::DISPERSAL_ENTRY_IDENTIFIER,
            Self::Emergency => dht::EMERGENCY_ENTRY_IDENTIFIER,
            Self::Alert => dht::ALERT_ENTRY_IDENTIFIER,
            Self::Share => dht::SHARE_ENTRY_IDENTIFIER,
        }
    }

    /// Durée de vie de l'entrée, en secondes.
    pub fn ttl_seconds(self) -> u64 {
        match self {
            Self::User => TTL_TEN_YEARS_S,
            _ => TTL_SIX_MONTHS_S,
        }
    }
}

/// Message signé : `L(label) ‖ payload` (L = longueur u32 big-endian).
///
/// Le libellé est lié au réseau courant (`network.reseaux`) :
/// `s3m/<réseau>/sig/…`.
pub fn signed_message(label: &str, payload: &[u8]) -> Vec<u8> {
    let mut m = canonical_encode(&[s3m_core::network::tag(label).as_bytes()]);
    m.extend_from_slice(payload);
    m
}

/// Signe `payload` sous le libellé `label` avec la clé hybride tirée de `seed`
/// ([`hybrid::SIGNATURE_LEN`] octets, clé publique jointe).
pub fn sign(seed: &[u8; 32], label: &str, payload: &[u8]) -> Vec<u8> {
    hybrid::sign(seed, &signed_message(label, payload)).expect("toute graine de 32 o donne une clé hybride")
}

/// Identifiant (32 o) de la clé de signature tirée de `seed` : ce qui est
/// publié et comparé (`agilite.signature-mldsa#identifiant`).
pub fn signer_id(seed: &[u8; 32]) -> [u8; 32] {
    hybrid::signer_id(seed).expect("toute graine de 32 o donne une clé hybride")
}

/// Vérifie, sur les octets exacts reçus, la signature de la clé d'identifiant
/// `signer`.
pub fn verify_signature(signer: &[u8], label: &str, payload: &[u8], signature: &[u8]) -> Result<(), DhtError> {
    let id: [u8; 32] = signer.try_into().map_err(|_| DhtError::BadSignature)?;
    hybrid::verify(&id, &signed_message(label, payload), signature).map_err(|_| DhtError::BadSignature)
}

/// Vérifie la signature d'une identité (`node_id`, `user_id`) et rend
/// l'identifiant de sa clé hybride, à comparer à celui retenu au premier
/// contact (`agilite.signature-mldsa#identites`).
pub fn verify_identity(identity: &[u8], label: &str, payload: &[u8], signature: &[u8]) -> Result<[u8; 32], DhtError> {
    let id: [u8; 32] = identity.try_into().map_err(|_| DhtError::BadSignature)?;
    hybrid::verify_identity(&id, &signed_message(label, payload), signature).map_err(|_| DhtError::BadSignature)
}

/// AAD d'un blob DHT : `L(libellé) ‖ u16be(schema_version)`.
pub fn blob_aad(label: &str) -> Vec<u8> {
    let mut aad = canonical_encode(&[s3m_core::network::tag(label).as_bytes()]);
    aad.extend_from_slice(&SCHEMA_VERSION.to_be_bytes());
    aad
}

/// Chiffre un blob : `nonce ‖ chiffré ‖ tag`. `nonce` : 12 o aléatoires
/// tirés par l'appelant.
pub fn seal_blob(
    key: &[u8; 32],
    label: &str,
    nonce: &[u8; AEAD_NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, DhtError> {
    let mut out = nonce.to_vec();
    out.extend_from_slice(&aead_seal(key, nonce, &blob_aad(label), plaintext)?);
    Ok(out)
}

/// Ouvre un blob `nonce ‖ chiffré ‖ tag`.
pub fn open_blob(key: &[u8; 32], label: &str, blob: &[u8]) -> Result<Vec<u8>, DhtError> {
    if blob.len() < AEAD_NONCE_LEN + AEAD_TAG_LEN {
        return Err(DhtError::Format("blob trop court"));
    }
    let (nonce, sealed) = blob.split_at(AEAD_NONCE_LEN);
    Ok(aead_open(key, nonce, &blob_aad(label), sealed)?)
}

/// `offset_s = int_be(SHA-256(identifiant)) mod 2 592 000`.
pub fn republish_offset(identifier: &[u8]) -> u64 {
    let digest = hash_sha256(identifier);
    // Réduction modulaire octet par octet de l'entier big-endian de 256 bits.
    digest.iter().fold(0u64, |acc, &b| {
        ((acc << 8) | u64::from(b)) % REPUBLISH_PERIOD_S
    })
}

/// Prochain instant Unix `t ≥ now` tel que `t ≡ offset_s (mod 2 592 000)`.
pub fn next_republish_at(identifier: &[u8], now: u64) -> u64 {
    let offset = republish_offset(identifier);
    let base = now - now % REPUBLISH_PERIOD_S + offset;
    if base >= now {
        base
    } else {
        base + REPUBLISH_PERIOD_S
    }
}

/// Clé de recherche d'une entrée `kind` signée par la clé `signer` :
/// `SHA-256(signer ‖ rôle)`. Elle engage le signataire, personne d'autre ne
/// peut donc occuper la place d'une entrée. `None` pour un Nœud, cherché par
/// son `pub_node` (`#cle-de-recherche`).
pub fn lookup_key(kind: EntryKind, signer: &[u8; 32]) -> Option<[u8; 32]> {
    let role: &[u8] = match kind {
        EntryKind::Node => return None,
        EntryKind::User => return Some(s3m_core::keys::user_dht_key(signer)),
        EntryKind::Share => return Some(s3m_core::share::share_dht_key(signer)),
        EntryKind::Alert => return Some(alert_dht_key(signer)),
        EntryKind::Dispersal => b"dispersal",
        EntryKind::Emergency => b"emergency",
    };
    Some(hash_sha256(&[&signer[..], role].concat()))
}

/// L'entrée est-elle à sa place sous `key` ? Ne remplace pas
/// [`accept_record`] : signature, preuve et dates ne sont pas vérifiées.
pub fn in_place(key: &[u8], envelope: &[u8]) -> bool {
    let Ok(s) = inspect_envelope(envelope) else { return false };
    envelope_signer(envelope).is_some_and(|signer| lookup_key(s.kind, &signer).is_none_or(|k| key == k))
}

/// Clé de recherche du DispersalManifest, pour qui connaît `K_attach`.
pub fn dispersal_dht_key(k_attach: &[u8; 32]) -> [u8; 32] {
    let seed = s3m_core::k_attach::derive_sig_priv_dispersal(k_attach).expect("clé de 32 octets");
    lookup_key(EntryKind::Dispersal, &signer_id(&seed)).expect("type lié à son signataire")
}

/// Clé de recherche de l'EmergencyManifest, pour qui connaît `K_attach`.
pub fn emergency_dht_key(k_attach: &[u8; 32]) -> [u8; 32] {
    let keys = crate::emergency::emergency_keys(k_attach).expect("clé de 32 octets");
    lookup_key(EntryKind::Emergency, &keys.sig_pub).expect("type lié à son signataire")
}

/// Clé DHT d'une alerte : `SHA-256(pub_node_announce ‖ "alert")`.
pub fn alert_dht_key(pub_node_announce: &[u8]) -> [u8; 32] {
    hash_sha256(&[pub_node_announce, b"alert"].concat())
}

/// Sérialise une `DhtEnvelope` (tag 2).
pub fn build_envelope(payload: &[u8], signature: &[u8]) -> Vec<u8> {
    let mut fbb = FlatBufferBuilder::new();
    let p = fbb.create_vector(payload);
    let s = fbb.create_vector(signature);
    let env = dht::DhtEnvelope::create(
        &mut fbb,
        &dht::DhtEnvelopeArgs {
            key_algorithm: KEY_ALGORITHM_HYBRID,
            payload: Some(p),
            signature: Some(s),
        },
    );
    fbb.finish_minimal(env);
    fbb.finished_data().to_vec()
}

/// Contexte de vérification fourni par l'adaptateur.
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    /// Instant Unix courant (secondes).
    pub now: u64,
    /// Clé de recherche de l'entrée Node (`pub_node`) — requise pour `Node`.
    pub node_lookup_key: Option<&'a [u8; 32]>,
    /// Dernier `seq` détenu (EmergencyEntry), s'il y en a un.
    pub previous_seq: Option<u64>,
}

/// Vérificateur VDF injecté : `chiavdf` en production
/// (`s3m_core::vdf::verify_identity_proof`), un double en test.
pub type VdfVerifier<'a> =
    &'a dyn Fn(&[u8; TAGGED_IDENTITY_LEN], &VdfProof) -> Result<bool, CoreError>;

fn map_tag(e: CoreError) -> DhtError {
    match e {
        CoreError::UnsupportedKeyAlgorithm { tag } => DhtError::UnsupportedKeyAlgorithm(tag),
        CoreError::UnknownKeyAlgorithm { tag } => DhtError::UnknownKeyAlgorithm(tag),
        other => DhtError::Core(other),
    }
}

fn check_vdf(
    envelope_tag: u8,
    signer_key: &[u8],
    proof: Option<dht::VdfProof<'_>>,
    vdf: VdfVerifier<'_>,
) -> Result<(), DhtError> {
    let proof = proof.ok_or(DhtError::InvalidVdf)?;
    let identity: [u8; TAGGED_IDENTITY_LEN] = proof
        .identity()
        .ok_or(DhtError::InvalidVdf)?
        .bytes()
        .try_into()
        .map_err(|_| DhtError::InvalidVdf)?;
    check_key_algorithm(identity[0]).map_err(map_tag)?;
    if identity[0] != envelope_tag {
        return Err(DhtError::InconsistentKeyAlgorithm);
    }
    if &identity[1..] != signer_key {
        return Err(DhtError::InvalidVdf);
    }
    let p = VdfProof {
        y: proof.y().ok_or(DhtError::InvalidVdf)?.bytes().to_vec(),
        pi: proof.pi().ok_or(DhtError::InvalidVdf)?.bytes().to_vec(),
    };
    match vdf(&identity, &p) {
        Ok(true) => Ok(()),
        Ok(false) => Err(DhtError::InvalidVdf),
        Err(e) => Err(DhtError::Core(e)),
    }
}

/// `timestamp` en avance sur `now` de plus que la tolérance.
fn in_the_future(timestamp: u64, now: u64) -> bool {
    timestamp > now.saturating_add(CLOCK_TOLERANCE_S)
}

/// Durée de vie restante d'une entrée, bornée par la plus longue possible :
/// toujours ajoutable à un instant, quelle que soit l'expiration lue.
pub fn remaining_life(expires_at: u64, now: u64) -> std::time::Duration {
    std::time::Duration::from_secs(expires_at.saturating_sub(now).min(TTL_TEN_YEARS_S + CLOCK_TOLERANCE_S))
}

fn check_ttl(kind: EntryKind, timestamp: u64, now: u64) -> Result<(), DhtError> {
    if in_the_future(timestamp, now) {
        return Err(DhtError::FutureTimestamp);
    }
    if now > timestamp.saturating_add(kind.ttl_seconds()) {
        return Err(DhtError::Expired);
    }
    Ok(())
}

/// Vérifie une enveloppe reçue et rend les octets exacts du payload.
/// Ordre (page § Règles de vérification à la lecture) : `file_identifier`,
/// tag, signature, preuve VDF (Node, User) et cohérence du tag, expiration,
/// séquence (Emergency).
pub fn verify_envelope(
    envelope: &[u8],
    kind: EntryKind,
    ctx: &VerifyContext<'_>,
    vdf: VdfVerifier<'_>,
) -> Result<Vec<u8>, DhtError> {
    let env = flatbuffers::root::<dht::DhtEnvelope>(envelope)
        .map_err(|_| DhtError::Format("DhtEnvelope"))?;
    let payload = env
        .payload()
        .ok_or(DhtError::Format("payload absent"))?
        .bytes();
    let signature = env.signature().ok_or(DhtError::BadSignature)?.bytes();
    // Moins de 8 octets : la crate `flatbuffers` paniquerait.
    if payload.len() < 8 || !flatbuffers::buffer_has_identifier(payload, kind.file_identifier(), false) {
        return Err(DhtError::WrongFileIdentifier);
    }
    let tag = env.key_algorithm();
    check_key_algorithm(tag).map_err(map_tag)?;
    let label = kind.signature_label();
    match kind {
        EntryKind::Node => {
            let e = dht::root_as_node_entry(payload).map_err(|_| DhtError::Format("NodeEntry"))?;
            let key = ctx
                .node_lookup_key
                .ok_or(DhtError::Format("clé Node absente"))?;
            let signer = verify_identity(key, label, payload, signature)?;
            check_vdf(tag, &signer, e.vdf_proof(), vdf)?;
            check_ttl(kind, e.timestamp(), ctx.now)?;
        }
        EntryKind::User => {
            let e = dht::root_as_user_entry(payload).map_err(|_| DhtError::Format("UserEntry"))?;
            let key = e.sig_pub_user().ok_or(DhtError::BadSignature)?.bytes();
            verify_signature(key, label, payload, signature)?;
            check_vdf(tag, key, e.vdf_proof(), vdf)?;
            check_ttl(kind, e.timestamp(), ctx.now)?;
        }
        EntryKind::Dispersal => {
            let e = dht::root_as_dispersal_entry(payload)
                .map_err(|_| DhtError::Format("DispersalEntry"))?;
            let key = e.sig_pub_dispersal().ok_or(DhtError::BadSignature)?.bytes();
            verify_signature(key, label, payload, signature)?;
            check_ttl(kind, e.timestamp(), ctx.now)?;
        }
        EntryKind::Emergency => {
            let e = dht::root_as_emergency_entry(payload)
                .map_err(|_| DhtError::Format("EmergencyEntry"))?;
            let key = e.sig_pub_emergency().ok_or(DhtError::BadSignature)?.bytes();
            verify_signature(key, label, payload, signature)?;
            check_ttl(kind, e.timestamp(), ctx.now)?;
            if ctx.previous_seq.is_some_and(|prev| e.seq() <= prev) {
                return Err(DhtError::StaleSequence);
            }
        }
        EntryKind::Alert => {
            let e =
                dht::root_as_alert_entry(payload).map_err(|_| DhtError::Format("AlertEntry"))?;
            let key = e.pub_node_announce().ok_or(DhtError::BadSignature)?.bytes();
            verify_signature(key, label, payload, signature)?;
            check_ttl(kind, e.timestamp(), ctx.now)?;
        }
        EntryKind::Share => {
            let e =
                dht::root_as_share_entry(payload).map_err(|_| DhtError::Format("ShareEntry"))?;
            let key = e.sig_pub_share().ok_or(DhtError::BadSignature)?.bytes();
            verify_signature(key, label, payload, signature)?;
            check_ttl(kind, e.timestamp(), ctx.now)?;
            if ctx.previous_seq.is_some_and(|prev| e.seq() <= prev) {
                return Err(DhtError::StaleSequence);
            }
        }
    }
    Ok(payload.to_vec())
}

/// Résumé d'une enveloppe **non vérifiée** : type (déduit du
/// `file_identifier` du payload), `timestamp` et `seq` éventuel. Sert à
/// l'adaptateur DHT pour choisir la règle de vérification et la date
/// d'expiration ; ne remplace jamais [`verify_envelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeSummary {
    pub kind: EntryKind,
    pub timestamp: u64,
    pub seq: Option<u64>,
}

impl EnvelopeSummary {
    /// Instant Unix d'expiration : `timestamp + TTL du type`.
    pub fn expires_at(&self) -> u64 {
        self.timestamp.saturating_add(self.kind.ttl_seconds())
    }
}

/// Lit le type, le `timestamp` et le `seq` d'une enveloppe.
pub fn inspect_envelope(envelope: &[u8]) -> Result<EnvelopeSummary, DhtError> {
    let env = flatbuffers::root::<dht::DhtEnvelope>(envelope)
        .map_err(|_| DhtError::Format("DhtEnvelope"))?;
    let payload = env
        .payload()
        .ok_or(DhtError::Format("payload absent"))?
        .bytes();
    let has =
        |k: EntryKind| payload.len() >= 8 && flatbuffers::buffer_has_identifier(payload, k.file_identifier(), false);
    let bad = |what| move |_| DhtError::Format(what);
    let summary = if has(EntryKind::Node) {
        let e = dht::root_as_node_entry(payload).map_err(bad("NodeEntry"))?;
        (EntryKind::Node, e.timestamp(), None)
    } else if has(EntryKind::User) {
        let e = dht::root_as_user_entry(payload).map_err(bad("UserEntry"))?;
        (EntryKind::User, e.timestamp(), None)
    } else if has(EntryKind::Dispersal) {
        let e = dht::root_as_dispersal_entry(payload).map_err(bad("DispersalEntry"))?;
        (EntryKind::Dispersal, e.timestamp(), None)
    } else if has(EntryKind::Emergency) {
        let e = dht::root_as_emergency_entry(payload).map_err(bad("EmergencyEntry"))?;
        (EntryKind::Emergency, e.timestamp(), Some(e.seq()))
    } else if has(EntryKind::Alert) {
        let e = dht::root_as_alert_entry(payload).map_err(bad("AlertEntry"))?;
        (EntryKind::Alert, e.timestamp(), None)
    } else if has(EntryKind::Share) {
        let e = dht::root_as_share_entry(payload).map_err(bad("ShareEntry"))?;
        (EntryKind::Share, e.timestamp(), Some(e.seq()))
    } else {
        return Err(DhtError::WrongFileIdentifier);
    };
    Ok(EnvelopeSummary {
        kind: summary.0,
        timestamp: summary.1,
        seq: summary.2,
    })
}

/// Règle d'acceptation d'un enregistrement DHT, commune aux adaptateurs
/// Kademlia du Nœud et du Connecteur : déduit le type, vérifie l'enveloppe
/// pour la clé `key` (clé de recherche `pub_node` pour une entrée Node) et,
/// si `previous` est l'enregistrement déjà détenu, impose un `seq`
/// strictement croissant. Rend l'instant Unix d'expiration.
pub fn accept_record(
    key: &[u8],
    envelope: &[u8],
    previous: Option<&[u8]>,
    now: u64,
    vdf: VdfVerifier<'_>,
) -> Result<u64, DhtError> {
    let summary = inspect_envelope(envelope)?;
    // Clé de recherche liée à celle qui signe : une entrée valide d'un autre
    // n'est jamais acceptée à cette place. La signature elle-même (absente ou
    // tronquée comprise) est vérifiée plus bas.
    if envelope_signer(envelope).and_then(|s| lookup_key(summary.kind, &s)).is_some_and(|k| key != k) {
        return Err(DhtError::WrongKey);
    }
    let node_key: Option<[u8; 32]> = match summary.kind {
        EntryKind::Node => Some(key.try_into().map_err(|_| DhtError::Format("clé Node"))?),
        _ => None,
    };
    // La clé hybride d'un Nœud ne change que par un avis signé de l'ancienne :
    // casser Ed25519 ne suffit pas à remplacer l'entrée détenue.
    if let (Some(id), Some(p)) = (&node_key, previous) {
        let transition = crate::key_upgrade::current();
        if !same_or_successor(id, p, envelope, transition.as_ref(), now) {
            return Err(DhtError::BadSignature);
        }
    }
    // Une entrée détenue et datée du futur ne bloque pas les suivantes.
    let previous = previous
        .and_then(|p| inspect_envelope(p).ok())
        .filter(|p| p.kind == summary.kind && !in_the_future(p.timestamp, now));
    let previous_seq = previous.and_then(|p| p.seq);
    // Une entrée plus ancienne ne remplace jamais une plus récente (pas de
    // résurrection d'une entrée supprimée ou republiée).
    if previous.is_some_and(|p| p.seq.is_none() && summary.timestamp < p.timestamp) {
        return Err(DhtError::StaleTimestamp);
    }
    let ctx = VerifyContext {
        now,
        node_lookup_key: node_key.as_ref(),
        previous_seq,
    };
    verify_envelope(envelope, summary.kind, &ctx, vdf)?;
    Ok(summary.expires_at())
}

/// Lecture en cours d'une entrée. Un pair peut rendre une version signée mais
/// dépassée : la plus récente des réponses valides est gardée
/// (`network.dht-directory#lecture`).
pub struct Reading {
    key: Vec<u8>,
    best: Option<Vec<u8>>,
    answers: usize,
    first: Option<std::time::Instant>,
}

impl Reading {
    /// Réponses valides qui suffisent.
    pub const ENOUGH: usize = 3;
    /// Attente des suivantes après la première.
    pub const WAIT: std::time::Duration = std::time::Duration::from_millis(1_500);

    pub fn new(key: Vec<u8>) -> Self {
        Self { key, best: None, answers: 0, first: None }
    }

    pub fn key(&self) -> &[u8] {
        &self.key
    }

    /// Garde `envelope` si elle est valide et pas plus ancienne que la
    /// meilleure connue ; rend si elle l'est.
    pub fn offer(&mut self, envelope: &[u8], now: u64, vdf: VdfVerifier<'_>) -> bool {
        if self.best.as_deref() == Some(envelope) {
            return true;
        }
        let ok = accept_record(&self.key, envelope, self.best.as_deref(), now, vdf).is_ok();
        if ok {
            self.best = Some(envelope.to_vec());
        }
        ok
    }

    /// Réponse d'un pair ; `true` : il y en a assez.
    pub fn answer(&mut self, envelope: &[u8], now: u64, vdf: VdfVerifier<'_>) -> bool {
        if self.offer(envelope, now, vdf) {
            self.answers += 1;
            self.first.get_or_insert_with(std::time::Instant::now);
        }
        self.answers >= Self::ENOUGH
    }

    /// Première réponse reçue il y a [`Self::WAIT`] : ne plus attendre.
    pub fn waited(&self) -> bool {
        self.first.is_some_and(|t| t.elapsed() >= Self::WAIT)
    }

    /// La plus récente des entrées valides reçues.
    pub fn best(self) -> Option<Vec<u8>> {
        self.best
    }
}

/// `envelope` (entrée du Nœud `id`) vient-elle de la clé de l'entrée détenue
/// `previous`, ou de celle qui lui succède d'après un avis qu'elle porte
/// (`agilite.migration-vehicule#avis`) ? Sa signature reste à vérifier.
pub fn same_or_successor(
    id: &[u8; 32],
    previous: &[u8],
    envelope: &[u8],
    transition: Option<&crate::key_upgrade::Transition>,
    now: u64,
) -> bool {
    let (old, new) = (envelope_signer(previous), envelope_signer(envelope));
    if old == new {
        return true;
    }
    let (Some(old), Some(new)) = (old, new) else { return false };
    let list = flatbuffers::root::<dht::DhtEnvelope>(envelope)
        .ok()
        .and_then(|e| e.payload())
        .filter(|p| p.len() >= 8)
        .and_then(|p| dht::root_as_node_entry(p.bytes()).ok())
        .map(|e| crate::key_upgrade::SignedKeyUpgrade::read(e.key_upgrades()))
        .unwrap_or_default();
    crate::key_upgrade::successor(&list, id, &old, transition, now) == Some(new)
}

/// Clé hybride jointe à la signature d'une enveloppe, **non vérifiée**.
pub fn envelope_signer(envelope: &[u8]) -> Option<[u8; 32]> {
    hybrid::signer_of(flatbuffers::root::<dht::DhtEnvelope>(envelope).ok()?.signature()?.bytes())
}

/// Vérifie le `migration_pointer` d'une entrée Node : signature par
/// `pub_node_recovery` sous [`SIG_LABEL_MIGRATION_POINTER`], `old_node_id`
/// égal au `node_id` de l'entrée porteuse, `seq` strictement croissant.
/// Rend `new_node_id` (le Connecteur vérifie ensuite son entrée Node, un seul
/// saut automatique).
pub fn verify_migration_pointer(
    pointer: dht::SignedMigrationPointer<'_>,
    pub_node_recovery: &[u8],
    carrier_node_id: &[u8; 32],
    previous_seq: Option<u64>,
) -> Result<Vec<u8>, DhtError> {
    let payload = pointer
        .payload()
        .ok_or(DhtError::Format("payload absent"))?
        .bytes();
    let sig = pointer.signature().ok_or(DhtError::BadSignature)?.bytes();
    verify_signature(pub_node_recovery, SIG_LABEL_MIGRATION_POINTER, payload, sig)?;
    let p = flatbuffers::root::<dht::MigrationPointerPayload>(payload)
        .map_err(|_| DhtError::Format("MigrationPointerPayload"))?;
    if p.old_node_id().map(|v| v.bytes()) != Some(&carrier_node_id[..]) {
        return Err(DhtError::MigrationMismatch);
    }
    if p.seq() == 0 || previous_seq.is_some_and(|prev| p.seq() <= prev) {
        return Err(DhtError::StaleSequence);
    }
    Ok(p.new_node_id()
        .ok_or(DhtError::Format("new_node_id"))?
        .bytes()
        .to_vec())
}

/// Suppression explicite d'une entrée `DispersalManifest`
/// (`protocols.suppression-dispersal`) : `DispersalEntry` **sans blob
/// chiffré**, signée par `sig_priv_dispersal`, d'horodatage plus récent que
/// l'entrée supprimée. Réservée au Nœud.
pub fn dispersal_deletion_envelope(sig_priv_dispersal: &[u8; 32], timestamp: u64) -> Vec<u8> {
    let sig_pub = signer_id(sig_priv_dispersal);
    let mut fbb = FlatBufferBuilder::new();
    let key = fbb.create_vector(&sig_pub);
    let e = dht::DispersalEntry::create(
        &mut fbb,
        &dht::DispersalEntryArgs {
            sig_pub_dispersal: Some(key),
            timestamp,
            ciphertext: None,
            node_proof: None,
        },
    );
    dht::finish_dispersal_entry_buffer(&mut fbb, e);
    let payload = fbb.finished_data().to_vec();
    let sig = sign(
        sig_priv_dispersal,
        EntryKind::Dispersal.signature_label(),
        &payload,
    );
    build_envelope(&payload, &sig)
}

/// Vrai si l'enveloppe est une suppression explicite de DispersalManifest.
pub fn is_dispersal_deletion(envelope: &[u8]) -> bool {
    flatbuffers::root::<dht::DhtEnvelope>(envelope)
        .ok()
        .and_then(|e| e.payload())
        .and_then(|p| dht::root_as_dispersal_entry(p.bytes()).ok())
        .is_some_and(|e| e.ciphertext().is_none_or(|c| c.is_empty()))
}
