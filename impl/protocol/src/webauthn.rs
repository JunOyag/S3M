//! Vérification des clés de sécurité par le Nœud (`securite.mfa#verification`).
//! Ce module lit les structures WebAuthn ; les signatures sont vérifiées par
//! `ring`, le CBOR est lu par `ciborium`.

use ciborium::value::Value;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256,
};
use s3m_core::symmetric_suite::hash_sha256;

use crate::mfa::{from_base64url, Assertion, SecurityKey, MAX_CREDENTIAL_ID};

/// Seul nom accepté par les clés.
pub const RP_ID: &str = "localhost";
/// Taille maximale d'une réponse du navigateur (chaque champ).
const MAX_FIELD: usize = 16_384;
const FLAG_PRESENT: u8 = 0x01;
const FLAG_ATTESTED: u8 = 0x40;

/// Port exigé dans l'origine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port {
    /// API locale : son propre port.
    Exactly(u16),
    /// Canal distant : le Nœud ne connaît pas le port du Connecteur.
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WebauthnError {
    #[error("réponse de la clé de sécurité illisible")]
    Malformed,
    #[error("réponse de la clé de sécurité refusée : défi expiré ou différent")]
    Challenge,
    #[error("réponse de la clé de sécurité refusée : adresse du tableau de bord inattendue")]
    Origin,
    #[error("présence non confirmée sur la clé de sécurité")]
    NotPresent,
    #[error("type de clé de sécurité non pris en charge")]
    Algorithm,
    #[error("signature de la clé de sécurité invalide")]
    Signature,
    /// Compteur qui n'avance pas.
    #[error("cette clé de sécurité a peut-être été copiée : réponse refusée")]
    Cloned,
}
use WebauthnError as E;

/// Contrôle `clientDataJSON` : type, défi, origine.
fn check_client_data(json: &[u8], kind: &str, challenge: &[u8; 32], port: Port) -> Result<(), E> {
    if json.len() > MAX_FIELD {
        return Err(E::Malformed);
    }
    let v: serde_json::Value = serde_json::from_slice(json).map_err(|_| E::Malformed)?;
    let text = |k: &str| v.get(k).and_then(serde_json::Value::as_str).unwrap_or("");
    if text("type") != kind {
        return Err(E::Malformed);
    }
    if from_base64url(text("challenge")).as_deref() != Some(&challenge[..]) {
        return Err(E::Challenge);
    }
    if v.get("crossOrigin").and_then(serde_json::Value::as_bool) == Some(true) || !origin_ok(text("origin"), port) {
        return Err(E::Origin);
    }
    Ok(())
}

fn origin_ok(origin: &str, port: Port) -> bool {
    // Le navigateur omet le port 80.
    let actual = match origin.strip_prefix("http://localhost") {
        Some("") => Some(80),
        Some(rest) => rest
            .strip_prefix(':')
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok()),
        None => None,
    };
    match (actual, port) {
        (Some(a), Port::Exactly(p)) => a == p,
        (Some(_), Port::Any) => true,
        (None, _) => false,
    }
}

/// Contrôle l'en-tête des données de la clé ; rend `(drapeaux, compteur, suite)`.
fn auth_data(d: &[u8]) -> Result<(u8, u32, &[u8]), E> {
    if d.len() < 37 || d.len() > MAX_FIELD {
        return Err(E::Malformed);
    }
    if d[..32] != hash_sha256(RP_ID.as_bytes()) {
        return Err(E::Origin);
    }
    let flags = d[32];
    if flags & FLAG_PRESENT == 0 {
        return Err(E::NotPresent);
    }
    Ok((flags, u32::from_be_bytes(d[33..37].try_into().expect("4 octets")), &d[37..]))
}

/// Clé publique COSE prise en charge.
enum PublicKey {
    Es256(Vec<u8>),
    Ed25519(Vec<u8>),
    Rs256 { n: Vec<u8>, e: Vec<u8> },
}

impl PublicKey {
    fn parse(cose: &[u8]) -> Result<Self, E> {
        let v: Value = ciborium::from_reader(cose).map_err(|_| E::Malformed)?;
        let map = v.as_map().ok_or(E::Malformed)?;
        let get = |k: i64| map.iter().find(|(x, _)| x.as_integer().is_some_and(|i| i == k.into())).map(|(_, v)| v);
        let int = |k: i64| get(k).and_then(Value::as_integer).and_then(|i| i64::try_from(i).ok());
        let raw = |k: i64| get(k).and_then(Value::as_bytes).cloned().ok_or(E::Malformed);
        match (int(1), int(3), int(-1)) {
            // EC2, ES256, P-256.
            (Some(2), Some(-7), Some(1)) => {
                let (x, y) = (raw(-2)?, raw(-3)?);
                if x.len() != 32 || y.len() != 32 {
                    return Err(E::Malformed);
                }
                Ok(Self::Es256([&[4u8][..], &x, &y].concat()))
            }
            // OKP, EdDSA, Ed25519.
            (Some(1), Some(-8), Some(6)) => {
                let x = raw(-2)?;
                if x.len() != 32 {
                    return Err(E::Malformed);
                }
                Ok(Self::Ed25519(x))
            }
            // RSA, RS256 (`-1` : module).
            (Some(3), Some(-257), None) => Ok(Self::Rs256 { n: raw(-1)?, e: raw(-2)? }),
            _ => Err(E::Algorithm),
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), E> {
        match self {
            Self::Es256(p) => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, p).verify(message, signature),
            Self::Ed25519(p) => UnparsedPublicKey::new(&ED25519, p).verify(message, signature),
            Self::Rs256 { n, e } => {
                // `ring` refuse un module précédé de zéros.
                let n = &n[n.iter().position(|b| *b != 0).unwrap_or(n.len())..];
                RsaPublicKeyComponents { n, e: &e[..] }.verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
            }
        }
        .map_err(|_| E::Signature)
    }
}

/// Enregistrement (`webauthn.create`) : clé nouvelle, sans nom ni date.
/// L'attestation du fabricant est ignorée.
pub fn register(
    attestation_object: &[u8],
    client_data_json: &[u8],
    challenge: &[u8; 32],
    port: Port,
) -> Result<SecurityKey, E> {
    check_client_data(client_data_json, "webauthn.create", challenge, port)?;
    if attestation_object.len() > MAX_FIELD {
        return Err(E::Malformed);
    }
    let v: Value = ciborium::from_reader(attestation_object).map_err(|_| E::Malformed)?;
    let data = v
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| k.as_text() == Some("authData")))
        .and_then(|(_, v)| v.as_bytes())
        .ok_or(E::Malformed)?;
    let (flags, sign_count, rest) = auth_data(data)?;
    if flags & FLAG_ATTESTED == 0 || rest.len() < 18 {
        return Err(E::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
    let credential_id = rest.get(18..18 + len).ok_or(E::Malformed)?;
    if len == 0 || len > MAX_CREDENTIAL_ID {
        return Err(E::Malformed);
    }
    // La clé COSE est suivie d'extensions facultatives : seule sa longueur est retenue.
    let cose = &rest[18 + len..];
    let mut left = cose;
    ciborium::from_reader::<Value, _>(&mut left).map_err(|_| E::Malformed)?;
    let cose = &cose[..cose.len() - left.len()];
    PublicKey::parse(cose)?;
    Ok(SecurityKey { credential_id: credential_id.to_vec(), public_key: cose.to_vec(), sign_count, ..Default::default() })
}

/// Réponse à un défi (`webauthn.get`) ; rend le nouveau compteur, à garder.
pub fn verify(key: &SecurityKey, a: &Assertion, challenge: &[u8; 32], port: Port) -> Result<u32, E> {
    check_client_data(&a.client_data_json, "webauthn.get", challenge, port)?;
    let (_, count, _) = auth_data(&a.authenticator_data)?;
    let message = [&a.authenticator_data[..], &hash_sha256(&a.client_data_json)].concat();
    PublicKey::parse(&key.public_key)?.verify(&message, &a.signature)?;
    if (count != 0 || key.sign_count != 0) && count <= key.sign_count {
        return Err(E::Cloned);
    }
    Ok(count)
}

/// Clé de sécurité logicielle : essais seulement.
#[cfg(feature = "soft-authenticator")]
pub mod soft {
    use super::*;
    use crate::mfa::base64url;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    enum Signer {
        Es256(EcdsaKeyPair),
        Ed25519(Ed25519KeyPair),
    }

    pub struct SoftKey {
        signer: Signer,
        pub credential_id: Vec<u8>,
        pub count: u32,
        /// Drapeaux de présence.
        pub flags: u8,
        pub rp_id: String,
    }

    fn client_data(kind: &str, challenge: &[u8; 32], origin: &str) -> Vec<u8> {
        serde_json::json!({ "type": kind, "challenge": base64url(challenge), "origin": origin, "crossOrigin": false })
            .to_string()
            .into_bytes()
    }

    impl SoftKey {
        fn with(signer: Signer) -> Self {
            let mut id = vec![0u8; 32];
            getrandom::getrandom(&mut id).expect("aléa");
            Self { signer, credential_id: id, count: 0, flags: FLAG_PRESENT, rp_id: RP_ID.into() }
        }

        pub fn es256() -> Self {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("clé");
            Self::with(Signer::Es256(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng).expect("clé"),
            ))
        }

        pub fn ed25519() -> Self {
            let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("clé");
            Self::with(Signer::Ed25519(Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("clé")))
        }

        fn cose(&self) -> Vec<u8> {
            let int = |i: i64| Value::Integer(i.into());
            let map = match &self.signer {
                Signer::Es256(k) => {
                    let p = k.public_key().as_ref();
                    vec![
                        (int(1), int(2)),
                        (int(3), int(-7)),
                        (int(-1), int(1)),
                        (int(-2), Value::Bytes(p[1..33].to_vec())),
                        (int(-3), Value::Bytes(p[33..].to_vec())),
                    ]
                }
                Signer::Ed25519(k) => vec![
                    (int(1), int(1)),
                    (int(3), int(-8)),
                    (int(-1), int(6)),
                    (int(-2), Value::Bytes(k.public_key().as_ref().to_vec())),
                ],
            };
            let mut out = Vec::new();
            ciborium::into_writer(&Value::Map(map), &mut out).expect("CBOR");
            out
        }

        fn header(&self, flags: u8) -> Vec<u8> {
            let mut d = hash_sha256(self.rp_id.as_bytes()).to_vec();
            d.push(flags);
            d.extend_from_slice(&self.count.to_be_bytes());
            d
        }

        /// `(attestationObject, clientDataJSON)`.
        pub fn create(&self, challenge: &[u8; 32], origin: &str) -> (Vec<u8>, Vec<u8>) {
            let mut d = self.header(self.flags | FLAG_ATTESTED);
            d.extend_from_slice(&[0; 16]);
            d.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
            d.extend_from_slice(&self.credential_id);
            d.extend_from_slice(&self.cose());
            let text = |s: &str| Value::Text(s.into());
            let v = Value::Map(vec![
                (text("fmt"), text("none")),
                (text("attStmt"), Value::Map(vec![])),
                (text("authData"), Value::Bytes(d)),
            ]);
            let mut out = Vec::new();
            ciborium::into_writer(&v, &mut out).expect("CBOR");
            (out, client_data("webauthn.create", challenge, origin))
        }

        /// Répond à un défi ; le compteur avance.
        pub fn get(&mut self, nonce: &[u8], challenge: &[u8; 32], origin: &str) -> Assertion {
            self.count += 1;
            let authenticator_data = self.header(self.flags);
            let client_data_json = client_data("webauthn.get", challenge, origin);
            let m = [&authenticator_data[..], &hash_sha256(&client_data_json)].concat();
            let signature = match &self.signer {
                Signer::Es256(k) => k.sign(&SystemRandom::new(), &m).expect("signature").as_ref().to_vec(),
                Signer::Ed25519(k) => k.sign(&m).as_ref().to_vec(),
            };
            Assertion {
                nonce: nonce.to_vec(),
                credential_id: self.credential_id.clone(),
                authenticator_data,
                client_data_json,
                signature,
            }
        }
    }
}
