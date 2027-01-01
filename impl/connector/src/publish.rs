//! Publication de l'entrée DHT User — id `network.dht-directory` (partie
//! connector), et restauration de la racine depuis la DHT
//! (`deploiement.disaster-recovery`, partie connector). Réf. spec :
//! docs/01-network-dht/dht-directory.md, docs/07-deploiement/disaster-recovery.md.
//!
//! - Preuve VDF de `0x00 ‖ sig_pub_user` calculée une fois (fil dédié),
//!   conservée sur disque.
//! - Publication réactive : à chaque nouvelle racine validée par le Nœud, à
//!   chaque changement des contacts, appareils, noms ou seuil, et au
//!   démarrage ; horodatage strictement croissant. L'entrée en place est
//!   relue et fusionnée juste avant (`deploiement.contacts#fusion`).
//! - Nouvel appareil : la racine (hash, sel, version) est relue dans
//!   l'entrée User — la seule phrase de récupération suffit.

use std::path::Path;

use s3m_core::keys::derive_user_dht_key;
use s3m_core::vdf::{generate_identity_proof, VdfProof};
use s3m_protocol::entries::{
    decode_proof, encode_proof, merge_contacts, merge_devices, merge_mass_change, open_user_entry,
    published_contacts, user_entry_envelope, user_identity, UserPlain, MAX_CONTACTS,
};
use s3m_protocol::phrase_history::merge as merge_phrase_events;

use crate::dht_directory::DhtClient;

/// État de l'entrée User (dashboard).
#[derive(Debug, Clone, Default)]
pub struct UserEntryState {
    pub dht_connected: bool,
    pub proof_ready: bool,
    pub proof_error: Option<String>,
    pub published_root: Option<[u8; 32]>,
    pub published_at: Option<u64>,
    pub last_timestamp: u64,
    /// Dernier contenu publié (`comparable`).
    pub published: Option<UserPlain>,
    /// Il manque à l'entrée relue un changement de cet appareil (publiée par
    /// un autre au même moment) : à republier.
    pub outdated: bool,
    pub restored_from_dht: bool,
    pub last_error: Option<String>,
}

/// Preuve VDF en cache, valable pour cette identité seulement (une rotation
/// d'identité en exige une nouvelle). Sans étiquette, l'identité de la preuve
/// est inconnue : à recalculer.
pub fn cached_user_proof(cache: &Path, priv_user: &[u8; 32], pub_user: &[u8; 32]) -> Option<VdfProof> {
    let identity = user_identity(priv_user, pub_user).ok()?;
    let tag = std::fs::read_to_string(cache.with_extension("id")).ok()?;
    if tag.trim() != hex::encode(identity) {
        return None;
    }
    decode_proof(&std::fs::read(cache).ok()?)
}

/// Preuve VDF de l'identité User, en cache ou calculée puis enregistrée.
pub async fn ensure_user_proof(
    cache: &Path,
    priv_user: &[u8; 32],
    pub_user: &[u8; 32],
) -> Result<VdfProof, String> {
    let identity = user_identity(priv_user, pub_user).map_err(|e| e.to_string())?;
    if let Some(p) = cached_user_proof(cache, priv_user, pub_user) {
        return Ok(p);
    }
    let proof = tokio::task::spawn_blocking(move || generate_identity_proof(&identity))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("preuve VDF : {e}"))?;
    let tmp = cache.with_extension("tmp");
    std::fs::write(&tmp, encode_proof(&proof)).map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, cache).map_err(|e| e.to_string())?;
    let _ = std::fs::write(cache.with_extension("id"), hex::encode(identity));
    Ok(proof)
}

/// Entrée User publiée (vérifiée par le client DHT), déchiffrée.
pub async fn read_user_entry(
    client: &DhtClient,
    priv_user: &[u8; 32],
    pub_user: &[u8; 32],
) -> Option<UserPlain> {
    Some(read_dated_user_entry(client, priv_user, pub_user).await?.1)
}

/// Comme [`read_user_entry`], précédée de son horodatage.
async fn read_dated_user_entry(
    client: &DhtClient,
    priv_user: &[u8; 32],
    pub_user: &[u8; 32],
) -> Option<(u64, UserPlain)> {
    let key = derive_user_dht_key(priv_user, pub_user).ok()?;
    let env = client.get(key.to_vec()).await.ok()??;
    let at = s3m_protocol::dht::inspect_envelope(&env).ok()?.timestamp;
    Some((at, open_user_entry(priv_user, &env).ok()?))
}

/// Contenu sans ce qui varie d'un appareil à l'autre ou d'un tour à l'autre
/// (dates du rattachement), pour décider d'une publication.
fn comparable(p: &UserPlain) -> UserPlain {
    let mut p = p.clone();
    p.contacts = published_contacts(&p.contacts);
    for a in &mut p.attachments {
        (a.timestamp, a.inactivity_detected_at) = (0, 0);
    }
    p
}

/// Manque-t-il à l'entrée `entry` un appareil, un contact ou un seuil plus
/// récent de `mine` ? Ce que l'entrée a en plus ne compte pas : deux
/// appareils ne se republient donc pas l'un après l'autre sans fin.
pub fn lacks(entry: &UserPlain, mine: &UserPlain) -> bool {
    let device = |d: &s3m_protocol::entries::DeviceRec| {
        !entry.devices.iter().any(|e| e.device_id == d.device_id && e.updated_at >= d.updated_at)
    };
    let contact = |c: &s3m_protocol::entries::ContactRec| {
        !entry.contacts.iter().any(|e| e == c || (e.user_id == c.user_id && e.updated_at > c.updated_at))
    };
    mine.devices.iter().any(device)
        || mine.mass_change_threshold_at > entry.mass_change_threshold_at
        || merge_phrase_events(&entry.phrase_events, &mine.phrase_events) != entry.phrase_events
        // Carnet trop grand pour être publié entier : il manque toujours des
        // contacts, sans que republier y change rien.
        || (mine.contacts.len() <= MAX_CONTACTS && mine.contacts.iter().any(contact))
}

/// Publie l'entrée User si son contenu a changé depuis la dernière
/// publication (ou si rien n'a encore été publié). Rend l'entrée d'un autre
/// appareil lue et fusionnée au passage, à reprendre dans la copie locale.
pub async fn publish_if_changed(
    client: &DhtClient,
    priv_user: &[u8; 32],
    pub_user: &[u8; 32],
    proof: &VdfProof,
    plain: &UserPlain,
    state: &std::sync::Mutex<UserEntryState>,
    now: u64,
) -> Option<UserPlain> {
    let mine = comparable(plain);
    let first = {
        let s = state.lock().unwrap();
        if s.published_at.is_some() && !s.outdated && s.published.as_ref() == Some(&mine) {
            return None;
        }
        s.published_at.is_none()
    };
    let current = read_dated_user_entry(client, priv_user, pub_user).await;
    let mut out = plain.clone();
    let mut kept_root = false;
    if let Some((_, cur)) = &current {
        out.devices = merge_devices(&plain.devices, &cur.devices);
        out.contacts = published_contacts(&merge_contacts(&plain.contacts, &cur.contacts, pub_user, now));
        (out.mass_change_threshold, out.mass_change_threshold_at) = merge_mass_change(
            (plain.mass_change_threshold, plain.mass_change_threshold_at),
            (cur.mass_change_threshold, cur.mass_change_threshold_at),
        );
        out.phrase_events = merge_phrase_events(&plain.phrase_events, &cur.phrase_events);
        // Espace local neuf (nouvel appareil, changement de Nœud) : ne jamais
        // remplacer une racine publiée par la racine vide, ce qui ferait perdre
        // la trace des fichiers aux autres appareils. De même, une racine
        // inchangée ici cède à celle qu'un autre appareil a publiée depuis.
        let empty = plain.fs_root_hash == [0; 32];
        let unchanged = state.lock().unwrap().published_root == Some(plain.fs_root_hash);
        if cur.fs_root_hash != [0; 32] && cur.fs_root_hash != plain.fs_root_hash && (empty || unchanged) {
            kept_root = empty;
            (out.fs_root_hash, out.encryption_salt, out.key_version) =
                (cur.fs_root_hash, cur.encryption_salt, cur.key_version);
        }
        // Un autre appareil a déjà publié la même chose.
        let same = {
            let lists = |p: &UserPlain| UserPlain {
                devices: vec![],
                contacts: vec![],
                mass_change_threshold: 0,
                mass_change_threshold_at: 0,
                phrase_events: vec![],
                ..comparable(p)
            };
            lists(cur) == lists(&out) && !lacks(cur, &out)
        };
        if same && !first {
            let mut s = state.lock().unwrap();
            s.published_root = Some(plain.fs_root_hash);
            s.published = Some(mine);
            s.outdated = false;
            s.last_error = None;
            return current.map(|c| c.1);
        }
    }
    out.contacts = published_contacts(&out.contacts);
    let ts = {
        let seen = current.as_ref().map_or(0, |c| c.0 + 1);
        now.max(state.lock().unwrap().last_timestamp + 1).max(seen)
    };
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).expect("CSPRNG du système");
    let result = match user_entry_envelope(priv_user, pub_user, ts, proof, &out, &nonce) {
        Err(e) => Err(e.to_string()),
        Ok((key, env)) => client
            .put(key.to_vec(), env)
            .await
            .map_err(|e| e.to_string()),
    };
    let mut s = state.lock().unwrap();
    match result {
        Ok(()) => {
            s.published_root = Some(plain.fs_root_hash);
            s.published = Some(mine);
            s.outdated = false;
            s.published_at = Some(now);
            s.last_timestamp = ts;
            s.last_error = kept_root.then(|| {
                "racine locale vide : racine publiée conservée (fichiers d'un autre appareil)".into()
            });
        }
        Err(e) => s.last_error = Some(e),
    }
    current.map(|c| c.1)
}
