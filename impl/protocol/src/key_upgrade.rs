//! Changement d'algorithme sans changer d'identité
//! (`agilite.migration-vehicule`) : avis de changement de clé, signé par
//! l'ancienne et la nouvelle clé.
//!
//! Aucune transition n'est ouverte ([`current`]) : tout avis est refusé. Le
//! logiciel qui apprendra un nouvel algorithme y déclarera sa [`Transition`].

use flatbuffers::FlatBufferBuilder;

use crate::dht::DhtError;
use crate::exchange::Id;
use crate::fb::dht as fb;

/// Libellé des deux signatures de l'avis.
pub const SIG_LABEL_KEY_UPGRADE: &str = "s3m/sig/key-upgrade/v1";
/// Un avis reste accepté 6 mois après la bascule.
pub const GRACE_S: u64 = 15_552_000;
/// Avis lus par entrée ou par message, au plus.
pub const MAX_KEY_UPGRADES: usize = 4;

/// `KeyUpgradePayload`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyUpgrade {
    /// `node_id`, `user_id`, ou ancien identifiant d'une clé qui ne fait que
    /// signer.
    pub identity: Id,
    pub old_algorithm: u8,
    pub new_algorithm: u8,
    pub old_signer: Id,
    pub new_signer: Id,
}

/// `SignedKeyUpgrade`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedKeyUpgrade {
    pub payload: Vec<u8>,
    pub old_signature: Vec<u8>,
    pub new_signature: Vec<u8>,
}

/// Vérifie une signature : `(algorithme, identifiant de clé, libellé, octets,
/// signature)`.
pub type Check = fn(u8, &Id, &str, &[u8], &[u8]) -> bool;

/// Passage daté d'un algorithme au suivant.
#[derive(Debug, Clone, Copy)]
pub struct Transition {
    pub from: u8,
    pub to: u8,
    /// Jour J (secondes Unix).
    pub switch_at: u64,
    pub check: Check,
}

/// Transition connue de ce logiciel : aucune.
pub fn current() -> Option<Transition> {
    None
}

impl KeyUpgrade {
    /// Octets signés par les deux clés.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = FlatBufferBuilder::new();
        let identity = Some(b.create_vector(&self.identity));
        let old_signer = Some(b.create_vector(&self.old_signer));
        let new_signer = Some(b.create_vector(&self.new_signer));
        let p = fb::KeyUpgradePayload::create(
            &mut b,
            &fb::KeyUpgradePayloadArgs {
                identity,
                old_algorithm: self.old_algorithm,
                new_algorithm: self.new_algorithm,
                old_signer,
                new_signer,
            },
        );
        b.finish_minimal(p);
        b.finished_data().to_vec()
    }

    fn decode(payload: &[u8]) -> Result<Self, DhtError> {
        const BAD: DhtError = DhtError::Format("KeyUpgradePayload");
        // Moins de 8 octets : la crate `flatbuffers` paniquerait.
        if payload.len() < 8 {
            return Err(BAD);
        }
        let p = flatbuffers::root::<fb::KeyUpgradePayload>(payload).map_err(|_| BAD)?;
        let id = |v: Option<flatbuffers::Vector<'_, u8>>| -> Result<Id, DhtError> {
            v.ok_or(BAD)?.bytes().try_into().map_err(|_| BAD)
        };
        Ok(Self {
            identity: id(p.identity())?,
            old_algorithm: p.old_algorithm(),
            new_algorithm: p.new_algorithm(),
            old_signer: id(p.old_signer())?,
            new_signer: id(p.new_signer())?,
        })
    }
}

impl SignedKeyUpgrade {
    /// Avis portés par une entrée Node ou un message ([`MAX_KEY_UPGRADES`] au
    /// plus), **non vérifiés**.
    pub fn read(list: Option<flatbuffers::Vector<'_, flatbuffers::ForwardsUOffset<fb::SignedKeyUpgrade<'_>>>>) -> Vec<Self> {
        let bytes = |v: Option<flatbuffers::Vector<'_, u8>>| v.map(|v| v.bytes().to_vec()).unwrap_or_default();
        list.map(|l| {
            l.iter()
                .take(MAX_KEY_UPGRADES)
                .map(|u| Self {
                    payload: bytes(u.payload()),
                    old_signature: bytes(u.old_signature()),
                    new_signature: bytes(u.new_signature()),
                })
                .collect()
        })
        .unwrap_or_default()
    }
}

/// Vérifie un avis (`agilite.migration-vehicule#avis`) : `retained` est
/// l'identifiant de clé retenu pour `identity`. Rend la clé qui lui succède.
pub fn verify(
    signed: &SignedKeyUpgrade,
    identity: &Id,
    retained: &Id,
    transition: Option<&Transition>,
    now: u64,
) -> Result<Id, DhtError> {
    let t = transition.ok_or(DhtError::BadSignature)?;
    let u = KeyUpgrade::decode(&signed.payload)?;
    let expected = u.identity == *identity
        && u.old_signer == *retained
        && u.old_algorithm == t.from
        && u.new_algorithm == t.to
        && t.to > t.from;
    if !expected {
        return Err(DhtError::BadSignature);
    }
    if now >= t.switch_at.saturating_add(GRACE_S) {
        return Err(DhtError::Expired);
    }
    let ok = (t.check)(u.old_algorithm, &u.old_signer, SIG_LABEL_KEY_UPGRADE, &signed.payload, &signed.old_signature)
        && (t.check)(u.new_algorithm, &u.new_signer, SIG_LABEL_KEY_UPGRADE, &signed.payload, &signed.new_signature);
    ok.then_some(u.new_signer).ok_or(DhtError::BadSignature)
}

/// Clé qui succède à `retained` d'après le premier avis valide de `list`.
pub fn successor(list: &[SignedKeyUpgrade], identity: &Id, retained: &Id, transition: Option<&Transition>, now: u64) -> Option<Id> {
    list.iter().find_map(|u| verify(u, identity, retained, transition, now).ok())
}
