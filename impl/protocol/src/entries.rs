//! Construction des entrées DHT Node et User — id `network.dht-directory`,
//! partie commune, sans I/O. Réf. spec : docs/01-network-dht/dht-directory.md,
//! docs/01-network-dht/vdf-identity.md.
//!
//! La preuve VDF porte sur l'identité marquée `0x00 ‖ pub_node` (Node) ou
//! `0x00 ‖ sig_pub_user` (User) ; elle est calculée une fois (≈ 30 s à
//! 1,5 min) puis réutilisée à chaque republication.

use flatbuffers::{FlatBufferBuilder, WIPOffset};
use s3m_core::k_node_self::derive_k_node_self;
use s3m_core::k_self::derive_k_self;
use s3m_core::keys::{derive_sig_priv_user, derive_user_dht_key};
use s3m_core::vdf::{tagged_identity, VdfProof, KEY_ALGORITHM_HYBRID};
use s3m_core::CoreError;

use crate::dht::{build_envelope, open_blob, seal_blob, sign, signer_id, DhtError, EntryKind};
use crate::fb::dht as fb;
use crate::phrase_history::{merge, Event, Kind, MAX_EVENTS};

/// Identité marquée dont la preuve VDF accompagne l'entrée Node.
pub fn node_identity(priv_node: &[u8; 32]) -> Result<[u8; 33], CoreError> {
    tagged_identity(KEY_ALGORITHM_HYBRID, &signer_id(priv_node))
}

/// Identité marquée dont la preuve VDF accompagne l'entrée User.
pub fn user_identity(priv_user: &[u8; 32], pub_user: &[u8; 32]) -> Result<[u8; 33], CoreError> {
    let sig_priv = derive_sig_priv_user(priv_user, pub_user)?;
    tagged_identity(KEY_ALGORITHM_HYBRID, &signer_id(&sig_priv))
}

/// Sérialisation compacte d'une preuve (cache local) : `u16be(|y|) ‖ y ‖ π`.
pub fn encode_proof(p: &VdfProof) -> Vec<u8> {
    let mut out = (p.y.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&p.y);
    out.extend_from_slice(&p.pi);
    out
}

pub fn decode_proof(b: &[u8]) -> Option<VdfProof> {
    let n = u16::from_be_bytes(b.get(..2)?.try_into().ok()?) as usize;
    Some(VdfProof {
        y: b.get(2..2 + n)?.to_vec(),
        pi: b.get(2 + n..)?.to_vec(),
    })
}

fn proof_fb<'a>(
    b: &mut FlatBufferBuilder<'a>,
    identity: &[u8; 33],
    p: &VdfProof,
) -> WIPOffset<fb::VdfProof<'a>> {
    let id = b.create_vector(identity);
    let y = b.create_vector(&p.y);
    let pi = b.create_vector(&p.pi);
    fb::VdfProof::create(
        b,
        &fb::VdfProofArgs {
            identity: Some(id),
            y: Some(y),
            pi: Some(pi),
        },
    )
}

/// Entrée Node publiée sous la clé `pub_node`.
pub struct NodeEntryParams<'a> {
    pub ip: &'a str,
    pub port: u16,
    pub timestamp: u64,
    pub proof: &'a VdfProof,
    pub pub_node_recovery: &'a [u8; 32],
    /// `NodeSnapshotPointer` sérialisé (chiffré ici sous `K_node_self`).
    pub snapshot_pointer: Option<&'a [u8]>,
    /// Multiaddrs joignables, directes d'abord puis via relais
    /// (`network.traversee-nat`).
    pub addrs: &'a [String],
    /// Clé d'annonce, hors seed (`protocols.canal-noeud`).
    pub pub_node_announce: Option<&'a [u8; 32]>,
    /// Nom du Nœud (`deploiement.pseudos`), nettoyé à l'encodage.
    pub name: Option<&'a str>,
    /// Configuration du Nœud, déjà chiffrée ([`crate::node_config::seal`]).
    pub config_ciphertext: Option<&'a [u8]>,
    /// `SignedMigrationPointer` sérialisé : Nœud de remplacement
    /// (`securite.incidents-compromissions`).
    pub migration_pointer: Option<&'a [u8]>,
}

/// Enveloppe signée de l'entrée Node.
pub fn node_entry_envelope(
    priv_node: &[u8; 32],
    p: &NodeEntryParams<'_>,
    nonce: &[u8; 12],
) -> Result<Vec<u8>, DhtError> {
    let blob = match p.snapshot_pointer {
        Some(ptr) => Some(seal_blob(
            &derive_k_node_self(priv_node)?,
            EntryKind::Node.blob_aad_label(),
            nonce,
            ptr,
        )?),
        None => None,
    };
    let mut b = FlatBufferBuilder::new();
    let proof = proof_fb(&mut b, &node_identity(priv_node)?, p.proof);
    let ip = b.create_string(p.ip);
    let rec = b.create_vector(p.pub_node_recovery);
    let ct = blob.map(|x| b.create_vector(&x));
    let addrs: Vec<_> = p.addrs.iter().map(|a| b.create_string(a)).collect();
    let addrs = b.create_vector(&addrs);
    let announce = p.pub_node_announce.map(|k| b.create_vector(k));
    let name = p
        .name
        .map(crate::pseudo::sanitize)
        .filter(|n| !n.is_empty())
        .map(|n| b.create_string(&n));
    let config = p.config_ciphertext.map(|c| b.create_vector(c));
    let pointer = match p.migration_pointer {
        Some(x) => {
            let bad = DhtError::Format("SignedMigrationPointer");
            let t = flatbuffers::root::<fb::SignedMigrationPointer>(x).map_err(|_| bad)?;
            let payload = t.payload().map(|v| b.create_vector(v.bytes()));
            let signature = t.signature().map(|v| b.create_vector(v.bytes()));
            Some(fb::SignedMigrationPointer::create(&mut b, &fb::SignedMigrationPointerArgs { payload, signature }))
        }
        None => None,
    };
    let e = fb::NodeEntry::create(
        &mut b,
        &fb::NodeEntryArgs {
            ip: Some(ip),
            port: p.port,
            timestamp: p.timestamp,
            vdf_proof: Some(proof),
            pub_node_recovery: Some(rec),
            migration_pointer: pointer,
            snapshot_ciphertext: ct,
            addrs: Some(addrs),
            pub_node_announce: announce,
            name,
            config_ciphertext: config,
            key_upgrades: None,
        },
    );
    fb::finish_node_entry_buffer(&mut b, e);
    let payload = b.finished_data().to_vec();
    Ok(build_envelope(
        &payload,
        &sign(priv_node, EntryKind::Node.signature_label(), &payload),
    ))
}

/// Attachement (User, Node) publié dans l'entrée User.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attachment {
    pub node_id: [u8; 32],
    /// Sel seul (16 o).
    pub salt: Vec<u8>,
    /// Clé ML-KEM du Nœud (`agilite.k-attach-kem#re-derivation`).
    pub node_keys: Vec<u8>,
    pub timestamp: u64,
    pub inactivity_detected_at: u64,
    /// Nom donné au Nœud par l'Utilisateur (`deploiement.pseudos`).
    pub node_label: String,
}

/// Appareil de l'Utilisateur (`DeviceRecord`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceRec {
    pub device_id: [u8; 16],
    pub peer_id: Vec<u8>,
    pub name: String,
    pub added_at: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub deleted: bool,
}

/// Appareils au plus dans l'entrée User.
pub const MAX_DEVICES: usize = 32;

/// Fusion de deux listes d'appareils : la modification la plus récente de
/// chaque appareil l'emporte ; 32 au plus, les plus récemment modifiés.
pub fn merge_devices(a: &[DeviceRec], b: &[DeviceRec]) -> Vec<DeviceRec> {
    let mut out: Vec<DeviceRec> = Vec::new();
    for d in a.iter().chain(b) {
        match out.iter_mut().find(|x| x.device_id == d.device_id) {
            Some(x) if d.updated_at > x.updated_at => *x = d.clone(),
            Some(_) => {}
            None => out.push(d.clone()),
        }
    }
    out.sort_by_key(|d| std::cmp::Reverse(d.updated_at));
    out.truncate(MAX_DEVICES);
    out.sort_by_key(|d| d.added_at);
    out
}

/// Contact de l'Utilisateur (`ContactRecord`, `deploiement.contacts`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactRec {
    pub user_id: [u8; 32],
    /// Pseudo choisi par l'Utilisateur ; vide : aucun (toujours vide pour
    /// une marque de suppression).
    pub pseudo: String,
    pub updated_at: u64,
    /// Marque de suppression.
    pub deleted: bool,
}

/// Contacts au plus dans l'entrée User, marques comprises.
pub const MAX_CONTACTS: usize = 200;
/// Durée de vie d'une marque de suppression : 90 jours.
pub const CONTACT_MARK_S: u64 = 90 * 86_400;
/// Le clair de l'entrée User est complété jusqu'à un multiple de cette taille.
pub const USER_PLAIN_BLOCK: usize = 4096;

/// Fusion de deux carnets (`deploiement.contacts#fusion`), contact par
/// contact : la version la plus récente l'emporte ; à égalité la suppression,
/// puis le plus petit pseudo en octets. `own` (l'identité elle-même) et les
/// marques de plus de 90 jours sont retirés. Un pseudo (sans casse) ne reste
/// qu'au contact le plus récent. Résultat trié par `user_id`, le même quel
/// que soit l'ordre des fusions.
pub fn merge_contacts(a: &[ContactRec], b: &[ContactRec], own: &[u8; 32], now: u64) -> Vec<ContactRec> {
    use std::cmp::Reverse;
    let mut all: Vec<ContactRec> = a.iter().chain(b).filter(|c| c.user_id != *own).cloned().collect();
    for c in all.iter_mut().filter(|c| c.deleted) {
        c.pseudo.clear();
    }
    all.sort_by(|x, y| {
        (x.user_id, Reverse(x.updated_at), !x.deleted, &x.pseudo)
            .cmp(&(y.user_id, Reverse(y.updated_at), !y.deleted, &y.pseudo))
    });
    all.dedup_by(|x, kept| x.user_id == kept.user_id);
    all.retain(|c| !c.deleted || now <= c.updated_at.saturating_add(CONTACT_MARK_S));
    let mut recent: Vec<usize> = (0..all.len()).filter(|i| !all[*i].pseudo.is_empty()).collect();
    recent.sort_by_key(|i| (Reverse(all[*i].updated_at), all[*i].user_id));
    let mut taken = std::collections::HashSet::new();
    for i in recent {
        if !taken.insert(all[i].pseudo.to_lowercase()) {
            all[i].pseudo.clear();
        }
    }
    all
}

/// Contacts à publier : [`MAX_CONTACTS`] au plus, les contacts avant les
/// marques, les plus récents d'abord ; triés par `user_id`.
pub fn published_contacts(list: &[ContactRec]) -> Vec<ContactRec> {
    let mut out = list.to_vec();
    out.sort_by_key(|c| (c.deleted, std::cmp::Reverse(c.updated_at), c.user_id));
    out.truncate(MAX_CONTACTS);
    out.sort_by_key(|c| c.user_id);
    out
}

/// Contenu chiffré de l'entrée User (`UserEntryPlaintext`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UserPlain {
    pub fs_root_hash: [u8; 32],
    pub encryption_salt: [u8; 16],
    pub key_version: u16,
    pub attachments: Vec<Attachment>,
    /// Pseudo de l'identité (`deploiement.pseudos`).
    pub pseudo: String,
    /// Appareils nommés (`securite.incidents-compromissions#nouvel-appareil`).
    pub devices: Vec<DeviceRec>,
    /// Contacts et marques de suppression (`deploiement.contacts`).
    pub contacts: Vec<ContactRec>,
    /// Seuil de modification massive commun aux appareils
    /// (`protocols.historique-versions#seuil`) ; 0 : 100.
    pub mass_change_threshold: u32,
    /// Dernière modification du seuil : la plus récente l'emporte.
    pub mass_change_threshold_at: u64,
    /// Historique de la phrase (`deploiement.packaging#historique-phrase`).
    pub phrase_events: Vec<Event>,
}

/// Clair de l'entrée User, complété par des zéros (`padding`) jusqu'au
/// multiple de [`USER_PLAIN_BLOCK`] supérieur : la taille publiée ne révèle
/// pas le nombre de contacts (`deploiement.contacts#taille`).
fn encode_user_plain(u: &UserPlain) -> Vec<u8> {
    let bare = build_user_plain(u, 0);
    let mut target = bare.len().next_multiple_of(USER_PLAIN_BLOCK);
    let mut pad = target - bare.len();
    // L'alignement FlatBuffers peut décaler la taille de quelques octets.
    loop {
        let out = build_user_plain(u, pad);
        match out.len().cmp(&target) {
            std::cmp::Ordering::Equal => return out,
            std::cmp::Ordering::Less => pad += target - out.len(),
            std::cmp::Ordering::Greater if pad >= out.len() - target => pad -= out.len() - target,
            std::cmp::Ordering::Greater => {
                target += USER_PLAIN_BLOCK;
                pad += target - out.len();
            }
        }
    }
}

fn build_user_plain(u: &UserPlain, padding: usize) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let recs: Vec<_> = u
        .attachments
        .iter()
        .map(|a| {
            let n = b.create_vector(&a.node_id);
            let s = b.create_vector(&a.salt);
            let k = b.create_vector(&a.node_keys);
            let label = crate::pseudo::sanitize(&a.node_label);
            let label = (!label.is_empty()).then(|| b.create_string(&label));
            fb::AttachmentRecord::create(
                &mut b,
                &fb::AttachmentRecordArgs {
                    node_id: Some(n),
                    salt: Some(s),
                    timestamp: a.timestamp,
                    inactivity_detected_at: a.inactivity_detected_at,
                    node_keys: Some(k),
                    node_label: label,
                },
            )
        })
        .collect();
    let recs = b.create_vector(&recs);
    let root = b.create_vector(&u.fs_root_hash);
    let salt = b.create_vector(&u.encryption_salt);
    let pseudo = crate::pseudo::sanitize(&u.pseudo);
    let pseudo = (!pseudo.is_empty()).then(|| b.create_string(&pseudo));
    let devs: Vec<_> = u
        .devices
        .iter()
        .take(MAX_DEVICES)
        .map(|d| {
            let id = b.create_vector(&d.device_id);
            let peer = b.create_vector(&d.peer_id);
            let name = crate::pseudo::sanitize(&d.name);
            let name = (!name.is_empty()).then(|| b.create_string(&name));
            fb::DeviceRecord::create(
                &mut b,
                &fb::DeviceRecordArgs {
                    device_id: Some(id),
                    peer_id: Some(peer),
                    name,
                    added_at: d.added_at,
                    updated_at: d.updated_at,
                    deleted: d.deleted,
                },
            )
        })
        .collect();
    let devices = (!devs.is_empty()).then(|| b.create_vector(&devs));
    let contacts: Vec<_> = u
        .contacts
        .iter()
        .take(MAX_CONTACTS)
        .map(|c| {
            let id = b.create_vector(&c.user_id);
            let name = if c.deleted { String::new() } else { crate::pseudo::sanitize(&c.pseudo) };
            let name = (!name.is_empty()).then(|| b.create_string(&name));
            fb::ContactRecord::create(
                &mut b,
                &fb::ContactRecordArgs { user_id: Some(id), pseudo: name, updated_at: c.updated_at, deleted: c.deleted },
            )
        })
        .collect();
    let contacts = (!contacts.is_empty()).then(|| b.create_vector(&contacts));
    let events: Vec<_> = u
        .phrase_events
        .iter()
        .take(MAX_EVENTS)
        .map(|e| {
            let id = b.create_vector(&e.device);
            fb::PhraseEvent::create(&mut b, &fb::PhraseEventArgs { at: e.at, kind: e.kind as u8, device_id: Some(id) })
        })
        .collect();
    let events = (!events.is_empty()).then(|| b.create_vector(&events));
    let padding = b.create_vector(&vec![0u8; padding]);
    let p = fb::UserEntryPlaintext::create(
        &mut b,
        &fb::UserEntryPlaintextArgs {
            fs_root_hash: Some(root),
            encryption_salt: Some(salt),
            key_version: u.key_version,
            attachments: Some(recs),
            master_key_chain: None,
            schema_version: 1,
            pseudo,
            contacts,
            padding: Some(padding),
            devices,
            mass_change_threshold: u.mass_change_threshold,
            mass_change_threshold_at: u.mass_change_threshold_at,
            phrase_events: events,
        },
    );
    b.finish_minimal(p);
    b.finished_data().to_vec()
}

/// `(clé DHT, enveloppe)` de l'entrée User.
pub fn user_entry_envelope(
    priv_user: &[u8; 32],
    pub_user: &[u8; 32],
    timestamp: u64,
    proof: &VdfProof,
    plain: &UserPlain,
    nonce: &[u8; 12],
) -> Result<([u8; 32], Vec<u8>), DhtError> {
    let sig_priv = derive_sig_priv_user(priv_user, pub_user)?;
    let sig_pub = signer_id(&sig_priv);
    let blob = seal_blob(
        &derive_k_self(priv_user)?,
        EntryKind::User.blob_aad_label(),
        nonce,
        &encode_user_plain(plain),
    )?;
    let mut b = FlatBufferBuilder::new();
    let key = b.create_vector(&sig_pub);
    let pr = proof_fb(
        &mut b,
        &tagged_identity(KEY_ALGORITHM_HYBRID, &sig_pub)?,
        proof,
    );
    let ct = b.create_vector(&blob);
    let e = fb::UserEntry::create(
        &mut b,
        &fb::UserEntryArgs {
            sig_pub_user: Some(key),
            timestamp,
            vdf_proof: Some(pr),
            ciphertext: Some(ct),
        },
    );
    fb::finish_user_entry_buffer(&mut b, e);
    let payload = b.finished_data().to_vec();
    let env = build_envelope(
        &payload,
        &sign(&sig_priv, EntryKind::User.signature_label(), &payload),
    );
    Ok((derive_user_dht_key(priv_user, pub_user)?, env))
}

/// Déchiffre l'entrée User (enveloppe déjà vérifiée).
pub fn open_user_entry(priv_user: &[u8; 32], envelope: &[u8]) -> Result<UserPlain, DhtError> {
    let env = flatbuffers::root::<fb::DhtEnvelope>(envelope)
        .map_err(|_| DhtError::Format("DhtEnvelope"))?;
    let e = fb::root_as_user_entry(env.payload().ok_or(DhtError::Format("payload"))?.bytes())
        .map_err(|_| DhtError::Format("UserEntry"))?;
    let clear = open_blob(
        &derive_k_self(priv_user)?,
        EntryKind::User.blob_aad_label(),
        e.ciphertext()
            .ok_or(DhtError::Format("ciphertext"))?
            .bytes(),
    )?;
    let p = flatbuffers::root::<fb::UserEntryPlaintext>(&clear)
        .map_err(|_| DhtError::Format("UserEntryPlaintext"))?;
    let arr32 = |v: Option<flatbuffers::Vector<'_, u8>>| -> Result<[u8; 32], DhtError> {
        v.and_then(|x| x.bytes().try_into().ok())
            .ok_or(DhtError::Format("32 o"))
    };
    Ok(UserPlain {
        fs_root_hash: arr32(p.fs_root_hash())?,
        encryption_salt: p
            .encryption_salt()
            .and_then(|x| x.bytes().try_into().ok())
            .ok_or(DhtError::Format("encryption_salt"))?,
        key_version: p.key_version(),
        attachments: p
            .attachments()
            .map(|v| {
                v.iter()
                    .map(|a| {
                        Ok(Attachment {
                            node_id: arr32(a.node_id())?,
                            salt: a.salt().map(|s| s.bytes().to_vec()).unwrap_or_default(),
                            node_keys: a.node_keys().map(|s| s.bytes().to_vec()).unwrap_or_default(),
                            timestamp: a.timestamp(),
                            inactivity_detected_at: a.inactivity_detected_at(),
                            node_label: crate::pseudo::sanitize(a.node_label().unwrap_or_default()),
                        })
                    })
                    .collect::<Result<Vec<_>, DhtError>>()
            })
            .transpose()?
            .unwrap_or_default(),
        pseudo: crate::pseudo::sanitize(p.pseudo().unwrap_or_default()),
        devices: p
            .devices()
            .map(|v| {
                v.iter()
                    .filter_map(|d| {
                        Some(DeviceRec {
                            device_id: d.device_id()?.bytes().try_into().ok()?,
                            peer_id: d.peer_id().map(|x| x.bytes().to_vec()).unwrap_or_default(),
                            name: crate::pseudo::sanitize(d.name().unwrap_or_default()),
                            added_at: d.added_at(),
                            updated_at: d.updated_at(),
                            deleted: d.deleted(),
                        })
                    })
                    .take(MAX_DEVICES)
                    .collect()
            })
            .unwrap_or_default(),
        contacts: p
            .contacts()
            .map(|v| {
                v.iter()
                    .filter_map(|c| {
                        let deleted = c.deleted();
                        Some(ContactRec {
                            user_id: c.user_id()?.bytes().try_into().ok()?,
                            pseudo: if deleted { String::new() } else { crate::pseudo::sanitize(c.pseudo().unwrap_or_default()) },
                            updated_at: c.updated_at(),
                            deleted,
                        })
                    })
                    .take(MAX_CONTACTS)
                    .collect()
            })
            .unwrap_or_default(),
        mass_change_threshold: p.mass_change_threshold(),
        mass_change_threshold_at: p.mass_change_threshold_at(),
        // Ligne d'une sorte inconnue : ignorée.
        phrase_events: merge(
            &p.phrase_events()
                .into_iter()
                .flatten()
                .filter_map(|e| {
                    Some(Event {
                        at: e.at(),
                        kind: Kind::from_code(e.kind())?,
                        device: e.device_id()?.bytes().try_into().ok()?,
                    })
                })
                .collect::<Vec<_>>(),
            &[],
        ),
    })
}

/// Seuil de modification massive par défaut
/// (`protocols.historique-versions#seuil`).
pub const MASS_CHANGE_DEFAULT: u32 = 100;
/// Seuil le plus bas que l'Utilisateur peut régler.
pub const MASS_CHANGE_MIN: u32 = 10;

/// Seuil en vigueur pour une valeur publiée (0 : défaut ; jamais sous le
/// minimum).
pub fn mass_change_threshold(published: u32) -> u32 {
    if published == 0 {
        MASS_CHANGE_DEFAULT
    } else {
        published.max(MASS_CHANGE_MIN)
    }
}

/// Fusion du seuil entre appareils : `(valeur, date)` la plus récente.
pub fn merge_mass_change(mine: (u32, u64), published: (u32, u64)) -> (u32, u64) {
    if published.1 > mine.1 {
        published
    } else {
        mine
    }
}

/// `(multiaddrs du champ addrs, (ip, port) direct)` d'une entrée Node.
pub type NodeAddrs = (Vec<String>, Option<(String, u16)>);

/// Adresses publiées par une entrée Node (enveloppe déjà vérifiée).
pub fn node_entry_addrs(envelope: &[u8]) -> Option<NodeAddrs> {
    let env = flatbuffers::root::<fb::DhtEnvelope>(envelope).ok()?;
    let e = fb::root_as_node_entry(env.payload()?.bytes()).ok()?;
    let addrs = e
        .addrs()
        .map(|v| v.iter().map(str::to_string).collect())
        .unwrap_or_default();
    let direct = e
        .ip()
        .filter(|i| !i.is_empty())
        .map(|i| (i.to_string(), e.port()));
    Some((addrs, direct))
}

/// Clé d'annonce publiée par une entrée Node (enveloppe déjà vérifiée).
pub fn node_entry_announce(envelope: &[u8]) -> Option<[u8; 32]> {
    let env = flatbuffers::root::<fb::DhtEnvelope>(envelope).ok()?;
    let e = fb::root_as_node_entry(env.payload()?.bytes()).ok()?;
    e.pub_node_announce()?.bytes().try_into().ok()
}

/// Nom publié par une entrée Node (enveloppe déjà vérifiée), nettoyé.
pub fn node_entry_name(envelope: &[u8]) -> Option<String> {
    let env = flatbuffers::root::<fb::DhtEnvelope>(envelope).ok()?;
    let e = fb::root_as_node_entry(env.payload()?.bytes()).ok()?;
    Some(crate::pseudo::sanitize(e.name()?)).filter(|n| !n.is_empty())
}
