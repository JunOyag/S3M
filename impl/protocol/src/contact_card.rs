//! Code de contact `S3MC1:…` (`protocols.partage#code-de-contact`) :
//! identifiant d'un Utilisateur et clés publiques avec lesquelles on l'invite
//! à un partage. Sans I/O.
//!
//! ```text
//! corps = user_id (32 o) ‖ n (u8) ‖ n × (algorithme (u8) ‖ longueur (u16 BE) ‖ clé)
//! code  = corps ‖ Ed25519(priv_user, L("s3m/sig/contact-card/v1") ‖ corps) (64 o)
//! ```
//!
//! La liste permet de publier deux clés pendant un changement d'algorithme
//! (`agilite.migration-vehicule`) ; une clé inconnue est ignorée. Ed25519
//! suffit ici : la signature n'est utile qu'au moment de l'échange, et une clé
//! retenue n'est jamais remplacée par une autre du même algorithme.

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use s3m_core::hybrid::{user_kem_public, KEM_PUBLIC_LEN, KEY_ALGORITHM_HYBRID};
use s3m_core::identity_derivation::{base32_decode, base32_encode};
use s3m_core::CoreError;

use crate::dht::signed_message;
use crate::exchange::Id;

pub const SIG_LABEL_CONTACT_CARD: &str = "s3m/sig/contact-card/v1";
pub const CARD_PREFIX: &str = "S3MC1:";
/// Clés lues au plus, et taille d'un code au plus (o).
const MAX_KEYS: usize = 8;
pub const MAX_CARD: usize = 16 * 1024;

/// Contenu vérifié d'un code de contact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    pub user_id: Id,
    /// `(key_algorithm, clé publique)`.
    pub keys: Vec<(u8, Vec<u8>)>,
}

impl Card {
    /// Clé ML-KEM-768 du mode hybride ; erreur si ce logiciel n'en connaît
    /// aucune.
    pub fn kem(&self) -> Result<&[u8], String> {
        let k = self.keys.iter().find(|(a, _)| *a == KEY_ALGORITHM_HYBRID);
        k.map(|(_, k)| k.as_slice()).ok_or_else(|| "ce code de contact vient d'une version plus récente de S3m : mettez S3m à jour".into())
    }

    /// Une clé du même algorithme diffère de celle de `other` ? La clé se
    /// calcule depuis la phrase : pour un même identifiant, elle ne change pas.
    pub fn conflicts(&self, other: &Card) -> bool {
        self.keys.iter().any(|(a, k)| other.keys.iter().any(|(b, l)| a == b && k != l))
    }
}

/// Code de contact de l'Utilisateur, en octets.
pub fn own_card(priv_user: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
    Ok(build(priv_user, &[(KEY_ALGORITHM_HYBRID, user_kem_public(priv_user)?)]))
}

/// Code signé portant `keys`.
pub fn build(priv_user: &[u8; 32], keys: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let key = SigningKey::from_bytes(priv_user);
    let mut b = key.verifying_key().to_bytes().to_vec();
    b.push(u8::try_from(keys.len()).expect("peu de clés"));
    for (a, k) in keys {
        b.push(*a);
        b.extend(u16::try_from(k.len()).expect("clé de moins de 64 Kio").to_be_bytes());
        b.extend(k);
    }
    let sig = key.sign(&signed_message(SIG_LABEL_CONTACT_CARD, &b));
    b.extend(sig.to_bytes());
    b
}

/// Vérifie un code : signé par l'identifiant qu'il porte. `None` : illisible,
/// tronqué ou altéré.
pub fn open(card: &[u8]) -> Option<Card> {
    if card.len() > MAX_CARD {
        return None;
    }
    let (body, sig) = card.split_at(card.len().checked_sub(64)?);
    let (id, rest) = body.split_first_chunk::<32>()?;
    let sig = ed25519_dalek::Signature::from_slice(sig).ok()?;
    VerifyingKey::from_bytes(id).ok()?.verify_strict(&signed_message(SIG_LABEL_CONTACT_CARD, body), &sig).ok()?;
    let (&n, mut rest) = rest.split_first()?;
    let mut keys = Vec::new();
    for _ in 0..n {
        let (head, tail) = rest.split_first_chunk::<3>()?;
        let len = usize::from(u16::from_be_bytes([head[1], head[2]]));
        let k = tail.get(..len)?;
        let twice = keys.iter().any(|(a, _)| *a == head[0]);
        if twice || (head[0] == KEY_ALGORITHM_HYBRID && len != KEM_PUBLIC_LEN) {
            return None;
        }
        keys.push((head[0], k.to_vec()));
        rest = &tail[len..];
    }
    (rest.is_empty() && keys.len() <= MAX_KEYS).then_some(Card { user_id: *id, keys })
}

/// Texte à transmettre.
pub fn text(card: &[u8]) -> String {
    format!("{CARD_PREFIX}{}", base32_encode(card))
}

/// Caractères d'un code portés par chaque QR code : version 6 (41 × 41) avec la
/// correction L, encore lisible par une caméra de 720 lignes un peu floue.
const QR_PART: usize = 172;

/// Textes du QR code animé d'un code de contact
/// (`protocols.partage#qr-anime`) : `S3MQ1:<i>/<n>:<repère>:<morceau>`. Le
/// repère (fin de la signature) distingue deux codes ; l'intégrité vient de
/// la signature du code, vérifiée une fois réuni.
pub fn qr_parts(code: &str) -> Vec<String> {
    let mark = &code[code.len().saturating_sub(8)..];
    let n = code.len().div_ceil(QR_PART);
    (0..n).map(|i| format!("S3MQ1:{}/{n}:{mark}:{}", i + 1, &code[i * QR_PART..code.len().min((i + 1) * QR_PART)])).collect()
}

/// Octets d'un texte `S3MC1:…` (espaces et retours à la ligne ignorés) ;
/// `None` : ce n'est pas un code de contact.
pub fn from_text(text: &str) -> Option<Result<Vec<u8>, String>> {
    let t: String = text.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    let b = base32_decode(t.strip_prefix(CARD_PREFIX)?);
    Some(b.filter(|b| open(b).is_some()).ok_or_else(|| "code de contact incomplet ou altéré : copiez-le de nouveau en entier".into()))
}
