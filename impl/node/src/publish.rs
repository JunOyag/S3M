//! Publication de l'entrée DHT Node — id `network.dht-directory` (partie
//! node). Réf. spec : docs/01-network-dht/dht-directory.md.
//!
//! La preuve VDF de l'identité `0x00 ‖ pub_node` est calculée une seule
//! fois dans un fil dédié (≈ 30 s à 1,5 min) puis conservée sur disque ;
//! l'entrée est publiée dès qu'elle est prête, puis republiée à l'échéance
//! lissée (`next_republish_at(pub_node, …)`) ou si l'adresse change.
//! Le `NodeSnapshotPointer` (snapshot du NodeManifest, `snapshot_engine`)
//! est chiffré sous `K_node_self` ; tout nouveau pointeur republie l'entrée.

use crate::schedule::{Job, Wait, Why};
use std::path::Path;

use s3m_core::vdf::{generate_identity_proof, VdfProof};
use s3m_protocol::dht::next_republish_at;
use s3m_protocol::entries::{
    decode_proof, encode_proof, node_entry_envelope, node_identity, NodeEntryParams,
};

use s3m_protocol::node_config::{self, NodeConfig};

use crate::dht_directory::DhtNode;

/// État de l'entrée Node (dashboard).
#[derive(Debug, Clone, Default)]
pub struct NodeEntryState {
    pub proof_ready: bool,
    pub proof_error: Option<String>,
    pub published_at: Option<u64>,
    pub next_republish: u64,
    pub published_addr: Option<(String, u16)>,
    /// Multiaddrs publiées (`network.traversee-nat`).
    pub published_addrs: Vec<String>,
    pub published_snapshot: Option<Vec<u8>>,
    /// Dernière enveloppe publiée (jointe aux propositions de partenariat).
    pub last_envelope: Option<Vec<u8>>,
    pub last_error: Option<String>,
    /// Nom du Nœud à publier (`deploiement.pseudos`) et celui publié.
    pub name: Option<String>,
    pub published_name: Option<String>,
    /// Clé d'annonce à publier (`protocols.canal-noeud`) et celle publiée.
    pub announce: Option<[u8; 32]>,
    pub published_announce: Option<[u8; 32]>,
    /// Configuration à publier (`deploiement.configuration-noeud`) et celle publiée.
    pub config: Option<NodeConfig>,
    pub published_config: Option<NodeConfig>,
    /// Pointeur vers le Nœud de remplacement à publier, et celui publié.
    pub replacement: Option<Vec<u8>>,
    pub published_replacement: Option<Vec<u8>>,
    /// Entrée sous notre clé, non publiée par nous et aux adresses
    /// différentes, relue de suite (`securite.incidents-compromissions#identite-dupliquee`).
    pub foreign_seen: u32,
    pub twin_warning: Option<String>,
}

impl NodeEntryState {
    /// Relecture de l'entrée sous notre clé : avertissement à la deuxième
    /// relecture de suite d'une entrée étrangère.
    pub fn check_readback(&mut self, env: &[u8]) {
        let mine = self.last_envelope.as_deref() == Some(env);
        let foreign = !mine
            && s3m_protocol::entries::node_entry_addrs(env).is_some_and(|(addrs, _)| {
                !addrs.is_empty() && addrs.iter().all(|a| !self.published_addrs.contains(a))
            });
        if foreign {
            self.foreign_seen += 1;
            if self.foreign_seen >= 2 {
                self.twin_warning = Some(
                    "Une autre entrée de l'annuaire porte l'identité de ce Nœud avec d'autres adresses : \
                     un autre Nœud utilise peut-être la même phrase (dossier copié ?). \
                     Si ce n'est qu'un ancien emplacement de ce Nœud, l'avertissement disparaîtra."
                        .into(),
                );
            }
        } else {
            self.foreign_seen = 0;
            self.twin_warning = None;
        }
    }
}

/// Preuve VDF en cache, ou calculée (bloquant, dans un fil dédié) puis
/// enregistrée.
pub async fn ensure_proof(cache: &Path, identity: [u8; 33]) -> Result<VdfProof, String> {
    if let Some(p) = std::fs::read(cache).ok().and_then(|b| decode_proof(&b)) {
        return Ok(p);
    }
    let proof = tokio::task::spawn_blocking(move || generate_identity_proof(&identity))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("preuve VDF : {e}"))?;
    let tmp = cache.with_extension("tmp");
    std::fs::write(&tmp, encode_proof(&proof)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, cache).map_err(|e| e.to_string())?;
    Ok(proof)
}

/// Preuve de l'identité Node.
pub async fn ensure_node_proof(cache: &Path, priv_node: &[u8; 32]) -> Result<VdfProof, String> {
    ensure_proof(cache, node_identity(priv_node).map_err(|e| e.to_string())?).await
}

/// Publie l'entrée Node si elle est due ; met `state` à jour.
#[allow(clippy::too_many_arguments)]
pub async fn publish_if_due(
    dht: &DhtNode,
    priv_node: &[u8; 32],
    pub_node: &[u8; 32],
    pub_node_recovery: &[u8; 32],
    addr: (String, u16),
    proof: &VdfProof,
    snapshot: Option<Vec<u8>>,
    state: &std::sync::Mutex<NodeEntryState>,
    now: u64,
) {
    publish_entry(
        dht,
        priv_node,
        pub_node,
        pub_node_recovery,
        Some(addr),
        Vec::new(),
        proof,
        snapshot,
        state,
        now,
    )
    .await
}

/// Comme [`publish_if_due`], avec l'adresse directe facultative (Nœud
/// derrière un NAT) et la liste des multiaddrs joignables.
#[allow(clippy::too_many_arguments)]
pub async fn publish_entry(
    dht: &DhtNode,
    priv_node: &[u8; 32],
    pub_node: &[u8; 32],
    pub_node_recovery: &[u8; 32],
    direct: Option<(String, u16)>,
    addrs: Vec<String>,
    proof: &VdfProof,
    snapshot: Option<Vec<u8>>,
    state: &std::sync::Mutex<NodeEntryState>,
    now: u64,
) {
    let addr = direct.unwrap_or_default();
    let due = {
        let s = state.lock().unwrap();
        s.published_at.is_none()
            || now >= s.next_republish
            || s.published_addr.as_ref() != Some(&addr)
            || s.published_addrs != addrs
            || s.published_snapshot != snapshot
            || s.published_announce != s.announce
            || s.published_name != s.name
            || s.published_config != s.config
            || s.published_replacement != s.replacement
    };
    let (announce, name, config, replacement) = {
        let s = state.lock().unwrap();
        (s.announce, s.name.clone(), s.config.clone(), s.replacement.clone())
    };
    crate::schedule::wait(Job::NodeEntry, Wait::NotDue);
    if !due {
        return;
    }
    let span = crate::schedule::enter(Job::NodeEntry, now, Why::Due);
    let nonce = || {
        let mut n = [0u8; 12];
        getrandom::getrandom(&mut n).expect("CSPRNG du système");
        n
    };
    let config_ciphertext = config
        .as_ref()
        .and_then(|c| node_config::seal(priv_node, c, &nonce()).ok().flatten());
    let env = node_entry_envelope(
        priv_node,
        &NodeEntryParams {
            ip: &addr.0,
            port: addr.1,
            timestamp: now,
            proof,
            pub_node_recovery,
            snapshot_pointer: snapshot.as_deref(),
            addrs: &addrs,
            pub_node_announce: announce.as_ref(),
            name: name.as_deref(),
            config_ciphertext: config_ciphertext.as_deref(),
            migration_pointer: replacement.as_deref(),
        },
        &nonce(),
    );
    let result = match env {
        Err(e) => Err(e.to_string()),
        Ok(env) => dht
            .put(pub_node.to_vec(), env.clone())
            .await
            .map(|_| env)
            .map_err(|e| e.to_string()),
    };
    span.ok(u32::from(result.is_ok()));
    let mut s = state.lock().unwrap();
    match result {
        Ok(env) => {
            s.last_envelope = Some(env);
            s.published_at = Some(now);
            s.next_republish = next_republish_at(pub_node, now + 1);
            s.published_addr = Some(addr);
            s.published_addrs = addrs;
            s.published_snapshot = snapshot;
            s.published_announce = announce;
            s.published_name = name;
            s.published_config = config;
            s.published_replacement = replacement;
            s.last_error = None;
        }
        Err(e) => {
            span.error(&e);
            s.last_error = Some(e);
        }
    }
}
