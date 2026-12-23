//! Configuration du Nœud chiffrée (`deploiement.configuration-noeud`) : clair
//! publié dans l'entrée Node (`network.NodeConfigBackup`) et fichier local des
//! secrets, sous la même clé `K_node_config` et deux libellés AAD distincts.

use flatbuffers::FlatBufferBuilder;
use s3m_core::k_node_self::derive_k_node_config;
use serde::{Deserialize, Serialize};

use crate::dht::{open_blob, seal_blob, DhtError};
use crate::fb::dht as fbd;
use crate::mfa::{SecurityKey, MAX_KEYS};

/// Libellé AAD de `config_ciphertext`.
pub const PUBLISHED_AAD: &str = "dht-node-config";
/// Libellé AAD du fichier local des secrets.
pub const LOCAL_AAD: &str = "node-local-secrets";
/// Le clair publié est complété jusqu'à un multiple de cette taille.
pub const PADDING: usize = 4_096;
/// Taille maximale du clair publié, complément compris.
pub const MAX_CLEAR: usize = 16_384;

/// Configuration publiée du Nœud.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Réglages publiés de `node.json` (objet JSON).
    pub settings_json: String,
    pub updated_at: u64,
    #[serde(default)]
    pub totp_disabled: bool,
    #[serde(default)]
    pub security_keys: Vec<SecurityKey>,
}

/// `u32be(longueur) ‖ NodeConfigBackup ‖ zéros` ; `None` au-delà de
/// [`MAX_CLEAR`].
pub fn encode(c: &NodeConfig) -> Option<Vec<u8>> {
    let mut b = FlatBufferBuilder::new();
    let settings = b.create_string(&c.settings_json);
    let keys: Vec<_> = c.security_keys.iter().take(MAX_KEYS).map(|k| k.to_fb(&mut b)).collect();
    let keys = b.create_vector(&keys);
    let o = fbd::NodeConfigBackup::create(
        &mut b,
        &fbd::NodeConfigBackupArgs {
            settings_json: Some(settings),
            updated_at: c.updated_at,
            totp_disabled: c.totp_disabled,
            security_keys: Some(keys),
        },
    );
    b.finish_minimal(o);
    let table = b.finished_data();
    let len = (4 + table.len()).next_multiple_of(PADDING);
    if len > MAX_CLEAR {
        return None;
    }
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&(table.len() as u32).to_be_bytes());
    out.extend_from_slice(table);
    out.resize(len, 0);
    Some(out)
}

pub fn decode(clear: &[u8]) -> Result<NodeConfig, DhtError> {
    let bad = DhtError::Format("NodeConfigBackup");
    let Some((len, rest)) = clear.split_first_chunk::<4>() else {
        return Err(bad);
    };
    let Some(table) = rest.get(..u32::from_be_bytes(*len) as usize) else {
        return Err(bad);
    };
    // Lecture par décalages alignés : copie, car `table` commence à l'octet 4.
    let table = table.to_vec();
    let Ok(c) = flatbuffers::root::<fbd::NodeConfigBackup>(&table) else {
        return Err(bad);
    };
    Ok(NodeConfig {
        settings_json: c.settings_json().unwrap_or("{}").to_string(),
        updated_at: c.updated_at(),
        totp_disabled: c.totp_disabled(),
        security_keys: c
            .security_keys()
            .into_iter()
            .flatten()
            .filter_map(|k| SecurityKey::from_fb(&k))
            .take(MAX_KEYS)
            .collect(),
    })
}

/// `config_ciphertext` de l'entrée Node ; `None` : configuration trop grande.
pub fn seal(priv_node: &[u8; 32], c: &NodeConfig, nonce: &[u8; 12]) -> Result<Option<Vec<u8>>, DhtError> {
    let Some(clear) = encode(c) else {
        return Ok(None);
    };
    seal_blob(&derive_k_node_config(priv_node)?, PUBLISHED_AAD, nonce, &clear).map(Some)
}

/// Configuration portée par l'enveloppe (déjà vérifiée) de l'entrée Node ;
/// `Ok(None)` : entrée sans configuration.
pub fn open_node_entry_config(priv_node: &[u8; 32], envelope: &[u8]) -> Result<Option<NodeConfig>, DhtError> {
    let env = flatbuffers::root::<fbd::DhtEnvelope>(envelope).map_err(|_| DhtError::Format("DhtEnvelope"))?;
    let payload = env.payload().ok_or(DhtError::Format("payload"))?;
    let e = fbd::root_as_node_entry(payload.bytes()).map_err(|_| DhtError::Format("NodeEntry"))?;
    let Some(blob) = e.config_ciphertext() else {
        return Ok(None);
    };
    decode(&open_blob(&derive_k_node_config(priv_node)?, PUBLISHED_AAD, blob.bytes())?).map(Some)
}

/// Chiffre le fichier local des secrets.
pub fn seal_local(priv_node: &[u8; 32], clear: &[u8], nonce: &[u8; 12]) -> Result<Vec<u8>, DhtError> {
    seal_blob(&derive_k_node_config(priv_node)?, LOCAL_AAD, nonce, clear)
}

/// Ouvre le fichier local des secrets.
pub fn open_local(priv_node: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, DhtError> {
    open_blob(&derive_k_node_config(priv_node)?, LOCAL_AAD, blob)
}
