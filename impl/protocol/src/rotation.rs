//! Enveloppe de rotation (`securite.incidents-compromissions
//! #autres-appareils`) : nouvelle identité remise à un autre appareil par le
//! Nœud, qui ne peut ni la lire ni en fabriquer une. Le contenu chiffré
//! porte une signature de l'ancienne identité.

use s3m_core::rotation::{ephemeral_public, open_rotation, seal_rotation};
use s3m_core::CoreError;

use crate::dht::{sign, signer_id, verify_identity};
use crate::exchange::Id;

/// Étiquette de signature du contenu d'une enveloppe.
pub const SIG_LABEL_ROTATION_ENVELOPE: &str = "s3m/sig/rotation-envelope/v1";
/// Conservation des enveloppes par le Nœud (30 jours).
pub const ENVELOPE_TTL_S: u64 = 30 * 86_400;
/// Enveloppes au plus par rotation (appareils au plus par Utilisateur).
pub const MAX_ENVELOPES: usize = 32;
/// Tailles acceptées par le Nœud (o).
pub const MAX_PEER_ID: usize = 64;
/// nonce ‖ entropie ‖ sel ‖ appareil d'origine ‖ signature ‖ tag.
pub const CIPHERTEXT_LEN: usize = 12 + CONTENT_LEN + 16;
const CONTENT_LEN: usize = 32 + 16 + 16 + s3m_core::hybrid::SIGNATURE_LEN;

/// `RotationEnvelope` du protocole.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotationEnvelope {
    pub device_peer_id: Vec<u8>,
    pub ephemeral_pub: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Nouvelle identité transmise.
#[derive(Clone, PartialEq, Eq)]
pub struct NewIdentity {
    /// Entropie de la nouvelle phrase de 24 mots.
    pub entropy: [u8; 32],
    /// Sel du nouvel attachement.
    pub salt: [u8; 16],
    /// Appareil (`device_id`) qui a changé l'identité.
    pub from_device: [u8; 16],
}

impl RotationEnvelope {
    /// Forme acceptable par le Nœud (contenu illisible pour lui).
    pub fn well_formed(&self) -> bool {
        !self.device_peer_id.is_empty()
            && self.device_peer_id.len() <= MAX_PEER_ID
            && self.ephemeral_pub.len() == 32
            && self.ciphertext.len() == CIPHERTEXT_LEN
    }
}

/// Champs de taille fixe d'abord : lecture sans ambiguïté.
fn signed(old: &Id, new: &Id, eph: &Id, n: &NewIdentity, peer: &[u8]) -> Vec<u8> {
    [old.as_slice(), new, eph, &n.entropy, &n.salt, &n.from_device, peer].concat()
}

/// Appareil destinataire : clé publique Ed25519 et `PeerId` qui la porte.
pub struct Device<'a> {
    pub public: &'a Id,
    pub peer_id: &'a [u8],
}

/// Scelle `identity` (identifiant `new_user`) pour `device`, signée par
/// l'ancienne identité `old_priv`.
pub fn seal(
    old_priv: &[u8; 32],
    new_user: &Id,
    identity: &NewIdentity,
    device: &Device,
    ephemeral: &[u8; 32],
    nonce: &[u8; 12],
) -> Result<RotationEnvelope, CoreError> {
    let old = ed25519_dalek::SigningKey::from_bytes(old_priv).verifying_key().to_bytes();
    let eph = ephemeral_public(ephemeral);
    let sig = sign(old_priv, SIG_LABEL_ROTATION_ENVELOPE, &signed(&old, new_user, &eph, identity, device.peer_id));
    let content = [identity.entropy.as_slice(), &identity.salt, &identity.from_device, &sig].concat();
    Ok(RotationEnvelope {
        device_peer_id: device.peer_id.to_vec(),
        ephemeral_pub: eph.to_vec(),
        ciphertext: seal_rotation(device.public, device.peer_id, old_priv, ephemeral, nonce, &content)?,
    })
}

/// Ouvre l'enveloppe avec la clé locale de l'appareil et l'ancienne identité
/// `old_priv`, et vérifie que celle-ci l'a signée ; `user_of` : identifiant de
/// la phrase dont l'entropie est donnée.
pub fn open(
    device_priv: &[u8; 32],
    peer_id: &[u8],
    old_priv: &[u8; 32],
    env: &RotationEnvelope,
    user_of: impl Fn(&[u8; 32]) -> Option<Id>,
) -> Result<NewIdentity, CoreError> {
    let bad = || CoreError::AeadFailure;
    let eph: Id = env.ephemeral_pub.as_slice().try_into().map_err(|_| bad())?;
    let c = open_rotation(device_priv, peer_id, old_priv, &eph, &env.ciphertext)?;
    if c.len() != CONTENT_LEN {
        return Err(bad());
    }
    let n = NewIdentity {
        entropy: c[..32].try_into().map_err(|_| bad())?,
        salt: c[32..48].try_into().map_err(|_| bad())?,
        from_device: c[48..64].try_into().map_err(|_| bad())?,
    };
    let new = user_of(&n.entropy).ok_or_else(bad)?;
    let old = ed25519_dalek::SigningKey::from_bytes(old_priv).verifying_key().to_bytes();
    match verify_identity(&old, SIG_LABEL_ROTATION_ENVELOPE, &signed(&old, &new, &eph, &n, peer_id), &c[64..]) {
        Ok(s) if s == signer_id(old_priv) => Ok(n),
        _ => Err(bad()),
    }
}
