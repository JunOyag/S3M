//! Clés de sécurité FIDO2 / WebAuthn (`securite.mfa`) : forme commune au
//! Nœud et au Connecteur.

use flatbuffers::{FlatBufferBuilder, WIPOffset};
use serde::{Deserialize, Serialize};

use crate::fb::exchange as fbx;
use crate::fb::node as fbn;
use s3m_core::symmetric_suite::{canonical_encode, hash_sha256};

/// Clés au plus par Utilisateur, et pour l'opérateur du Nœud.
pub const MAX_KEYS: usize = 8;
/// Taille maximale d'un identifiant WebAuthn.
pub const MAX_CREDENTIAL_ID: usize = 1_023;

/// Octets en hexadécimal dans le JSON.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(b: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(b))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        hex::decode(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// Clé de sécurité enregistrée (`node.SecurityKey`) : aucun secret.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SecurityKey {
    #[serde(with = "hex_bytes")]
    pub credential_id: Vec<u8>,
    /// Clé publique COSE.
    #[serde(with = "hex_bytes")]
    pub public_key: Vec<u8>,
    #[serde(default)]
    pub sign_count: u32,
    pub name: String,
    #[serde(default)]
    pub added_at: u64,
}

impl SecurityKey {
    pub(crate) fn to_fb<'b>(&self, b: &mut FlatBufferBuilder<'b>) -> WIPOffset<fbn::SecurityKey<'b>> {
        let id = b.create_vector(&self.credential_id);
        let pk = b.create_vector(&self.public_key);
        let name = b.create_string(&self.name);
        fbn::SecurityKey::create(
            b,
            &fbn::SecurityKeyArgs {
                credential_id: Some(id),
                public_key: Some(pk),
                sign_count: self.sign_count,
                name: Some(name),
                added_at: self.added_at,
            },
        )
    }

    /// `None` : clé sans identifiant ou sans clé publique, ou hors limites.
    pub(crate) fn from_fb(k: &fbn::SecurityKey<'_>) -> Option<Self> {
        let credential_id = k.credential_id()?.bytes().to_vec();
        let public_key = k.public_key()?.bytes().to_vec();
        if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID || public_key.is_empty() {
            return None;
        }
        Some(Self {
            credential_id,
            public_key,
            sign_count: k.sign_count(),
            name: crate::pseudo::sanitize(k.name().unwrap_or("")),
            added_at: k.added_at(),
        })
    }
}

/// Clé présentée à l'écran.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyInfo {
    pub credential_id: Vec<u8>,
    pub name: String,
    pub added_at: u64,
}

impl From<&SecurityKey> for KeyInfo {
    fn from(k: &SecurityKey) -> Self {
        Self { credential_id: k.credential_id.clone(), name: k.name.clone(), added_at: k.added_at }
    }
}

/// Réponse d'une clé de sécurité à un défi (`SecurityKeyAssertion`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Assertion {
    #[serde(with = "hex_bytes")]
    pub nonce: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub credential_id: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub authenticator_data: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub client_data_json: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
}

impl Assertion {
    pub(crate) fn to_fb<'b>(&self, b: &mut FlatBufferBuilder<'b>) -> WIPOffset<fbx::SecurityKeyAssertion<'b>> {
        let nonce = b.create_vector(&self.nonce);
        let id = b.create_vector(&self.credential_id);
        let data = b.create_vector(&self.authenticator_data);
        let client = b.create_vector(&self.client_data_json);
        let sig = b.create_vector(&self.signature);
        fbx::SecurityKeyAssertion::create(
            b,
            &fbx::SecurityKeyAssertionArgs {
                nonce: Some(nonce),
                credential_id: Some(id),
                authenticator_data: Some(data),
                client_data_json: Some(client),
                signature: Some(sig),
            },
        )
    }
}

/// Opération d'un Utilisateur autorisée par une clé.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MfaOperation {
    AddKey,
    RemoveKey,
    SetTotp,
    RemoveMfa,
    Rotate,
    Purge,
}

impl MfaOperation {
    const ALL: [(Self, fbx::MfaOperation, &'static str); 6] = [
        (Self::AddKey, fbx::MfaOperation::AddKey, "AddKey"),
        (Self::RemoveKey, fbx::MfaOperation::RemoveKey, "RemoveKey"),
        (Self::SetTotp, fbx::MfaOperation::SetTotp, "SetTotp"),
        (Self::RemoveMfa, fbx::MfaOperation::RemoveMfa, "RemoveMfa"),
        (Self::Rotate, fbx::MfaOperation::Rotate, "Rotate"),
        (Self::Purge, fbx::MfaOperation::Purge, "Purge"),
    ];

    pub(crate) fn to_fb(self) -> fbx::MfaOperation {
        Self::ALL.iter().find(|x| x.0 == self).expect("table complète").1
    }

    pub(crate) fn from_fb(o: fbx::MfaOperation) -> Option<Self> {
        Self::ALL.iter().find(|x| x.1 == o).map(|x| x.0)
    }

    /// Nom porté par le défi.
    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|x| x.0 == self).expect("table complète").2
    }
}

/// Empreinte des paramètres d'une opération.
pub fn binding(params: &[u8]) -> [u8; 32] {
    hash_sha256(params)
}

/// Champ du code dans les formulaires des tableaux de bord.
pub const CODE_FIELD: &str = "code 2FA";
/// Champ de la réponse d'une clé de sécurité ([`Assertion`]).
pub const ASSERTION_FIELD: &str = "assertion";
/// Champ du nom d'une clé à enregistrer.
pub const KEY_NAME_FIELD: &str = "nom de la clé";
/// Opération « connexion à distance », sans paramètre.
pub const LOGIN: &str = "login";
/// Enregistrement d'une clé : seul son nom est couvert par le défi.
pub const ADD_KEY_ACTION: &str = "add_security_key";

/// Empreinte des paramètres d'une action du tableau de bord du Nœud : JSON
/// canonique (clés triées), sans le facteur d'authentification ni les mots de
/// la preuve de la phrase.
pub fn action_binding(name: &str, values: &serde_json::Value) -> [u8; 32] {
    fn sorted(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(m) => {
                let m: std::collections::BTreeMap<_, _> = m.iter().map(|(k, v)| (k.clone(), sorted(v))).collect();
                serde_json::Value::Object(m.into_iter().collect())
            }
            serde_json::Value::Array(a) => a.iter().map(sorted).collect(),
            v => v.clone(),
        }
    }
    let mut v = values.clone();
    crate::phrase_proof::strip_answers(&mut v);
    if let Some(m) = v.as_object_mut() {
        m.remove(CODE_FIELD);
        m.remove(ASSERTION_FIELD);
        if name == ADD_KEY_ACTION {
            m.retain(|k, _| k == KEY_NAME_FIELD);
        }
    }
    binding(sorted(&v).to_string().as_bytes())
}

/// Défi remis à la page, qui le présente à la clé. `credentials` : clés
/// acceptées (réponse à un défi) ou déjà enregistrées (enregistrement).
pub fn browser_challenge(challenge: &[u8; 32], nonce: &[u8], credentials: &[Vec<u8>]) -> serde_json::Value {
    serde_json::json!({
        "challenge": base64url(challenge),
        "nonce": hex::encode(nonce),
        "credentials": credentials.iter().map(|c| base64url(c)).collect::<Vec<_>>(),
    })
}

/// Réponse d'une clé dans les valeurs d'une action, s'il y en a une.
pub fn assertion_of(values: &serde_json::Value) -> Result<Option<Assertion>, String> {
    match values.get(ASSERTION_FIELD) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(a) => serde_json::from_value(a.clone()).map(Some).map_err(|_| "réponse de la clé de sécurité illisible".into()),
    }
}

/// Clé à enregistrer, telle que la page l'envoie.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Registration {
    #[serde(with = "hex_bytes")]
    pub nonce: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub attestation_object: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub client_data_json: Vec<u8>,
}

impl Registration {
    /// `(clé, nom choisi)`.
    pub fn of(values: &serde_json::Value) -> Result<(Self, String), String> {
        let r = serde_json::from_value(values.clone()).map_err(|_| "réponse de la clé de sécurité illisible".to_string())?;
        Ok((r, key_name(values)?))
    }
}

/// Entrée de `formats` du nom d'une clé : contrôlé par la page avant de
/// demander les mots de la phrase.
pub fn key_name_format() -> serde_json::Value {
    serde_json::json!({
        "regexp": format!(r"^(?=.*\S).{{1,{}}}$", crate::pseudo::MAX_NAME_BYTES),
        "erreur": format!("donnez un nom à cette clé, {} caractères au plus (par exemple « clé USB du bureau »)", crate::pseudo::MAX_NAME_BYTES),
        "vide": false,
    })
}

/// Nom choisi pour une clé, exigé.
pub fn key_name(values: &serde_json::Value) -> Result<String, String> {
    let n = crate::pseudo::sanitize(values.get(KEY_NAME_FIELD).and_then(|v| v.as_str()).unwrap_or(""));
    if n.is_empty() {
        return Err("donnez un nom à cette clé (par exemple « clé USB du bureau »)".into());
    }
    Ok(n)
}

/// Défi présenté à la clé (`securite.mfa#verification`). `pub_user` : vide
/// pour l'opérateur du Nœud.
pub fn challenge(pub_node: &[u8; 32], pub_user: &[u8], operation: &str, binding: &[u8; 32], nonce: &[u8]) -> [u8; 32] {
    let mut m = canonical_encode(&[
        s3m_core::network::tag("s3m/mfa/challenge/v1").as_bytes(),
        pub_node,
        pub_user,
        operation.as_bytes(),
        binding,
    ]);
    m.extend_from_slice(nonce);
    hash_sha256(&m)
}

/// Défi en base64url sans complément, forme attendue du navigateur.
pub fn base64url(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// Lit une réponse du navigateur : base64url, complément toléré.
pub fn from_base64url(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}
