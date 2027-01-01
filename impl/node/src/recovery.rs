//! Restauration d'un Nœud depuis sa seule seed — id
//! `deploiement.disaster-recovery` (partie node), étapes 2 à 4. Réf. spec :
//! docs/07-deploiement/disaster-recovery.md.
//!
//! 1. Lecture de sa propre entrée DHT Node, déchiffrement du pointeur de
//!    snapshot (`K_node_self`).
//! 2. Reconstruction du snapshot depuis k fragments chez les partenaires,
//!    déchiffrement (`K_node_snapshot`) : Utilisateurs, partenaires (solde
//!    accordé), liste noire. Adresses des partenaires relues dans leurs
//!    propres entrées DHT Node.
//! 3. Pour chaque Utilisateur : `K_attach` recalculé, entrée
//!    DispersalManifest, parcours de l'arbre d'index, reconstruction de
//!    chaque bloc de données depuis la parité — la copie locale intégrale
//!    est retrouvée, et l'état de dispersion avec elle.
//!
//! La racine courante de chaque Utilisateur n'est pas dans le NodeManifest :
//! sa prochaine validation (`CommitRoot`) est acceptée telle quelle
//! (`NodeService::adopt_next_root`).

use std::collections::HashMap;
use std::sync::Mutex;

use libp2p::multiaddr::Protocol;
use libp2p::{identity, Multiaddr, PeerId};
use s3m_core::erasure::{padding_block, reconstruct_data};
use s3m_core::k_attach::derive_k_attach_as_node;
use s3m_core::k_dispersal::derive_k_dispersal_content;
use s3m_core::symmetric_suite::hash_sha256;
use s3m_core::version::CURRENT_HEADER;
use s3m_protocol::dht::dispersal_dht_key;
use s3m_protocol::dispersal::{
    decode_index_node, decode_manifest, encode_index_node, IndexNodeDesc, encode_root_pointer, open_dispersal_entry, published_by, Id, PartnerDesc,
    StripeDesc,
};
use s3m_protocol::exchange::{Body, Request, Response};
use s3m_protocol::fb::dht as fbd;
use s3m_protocol::index::open_index_node;
use s3m_protocol::snapshot::{
    decode_manifest as decode_snapshot, encode_pointer, open_node_entry_pointer, open_snapshot,
};

use crate::chunk_store::Space;
use crate::dht_directory::DhtNode;
use crate::dispersal_engine::{DispersalState, EngineConfig, StripeRec, UserDispersal};
use crate::exchange::{BlockServer, NodeService, UserAccount};

/// Bilan d'une restauration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoveryReport {
    pub users: usize,
    pub partners: usize,
    pub stripes: usize,
    pub blocks: usize,
    pub errors: Vec<String>,
}

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn peer_of(node_id: &Id) -> Option<PeerId> {
    let pk = identity::ed25519::PublicKey::try_from_bytes(node_id).ok()?;
    Some(identity::PublicKey::from(pk).to_peer_id())
}

/// `ip/port` d'une entrée DHT Node (enveloppe vérifiée).
fn ip_port(envelope: &[u8]) -> Option<(String, u16)> {
    let env = flatbuffers::root::<fbd::DhtEnvelope>(envelope).ok()?;
    let e = fbd::root_as_node_entry(env.payload()?.bytes()).ok()?;
    Some((e.ip()?.to_string(), e.port()))
}

/// Adresse d'échange de blocs d'un Nœud : son entrée DHT, sinon la table.
async fn resolve_addr(
    dht: &DhtNode,
    node_id: &Id,
    fallback: Option<&PartnerDesc>,
) -> Option<String> {
    if let Some(env) = dht.get(node_id.to_vec()).await.ok().flatten() {
        if let Some(a) = crate::exchange::entry_multiaddrs(node_id, &env)
            .into_iter()
            .next()
        {
            return Some(a);
        }
    }
    let (ip, port) = match dht
        .get(node_id.to_vec())
        .await
        .ok()
        .flatten()
        .and_then(|e| ip_port(&e))
    {
        Some(x) => x,
        None => fallback.map(|p| (p.ip.clone(), p.port))?,
    };
    let ip: std::net::IpAddr = ip.parse().ok()?;
    let mut a = Multiaddr::empty();
    a.push(match ip {
        std::net::IpAddr::V4(v) => Protocol::Ip4(v),
        std::net::IpAddr::V6(v) => Protocol::Ip6(v),
    });
    a.push(Protocol::Tcp(port));
    a.push(Protocol::P2p(peer_of(node_id)?));
    Some(a.to_string())
}

struct Fetcher<'a> {
    server: &'a BlockServer,
    dht: &'a DhtNode,
    addrs: &'a Mutex<HashMap<Id, String>>,
    coef: usize,
    /// Partenaires vus dans les tables des catalogues (adresses de repli).
    seen: Mutex<HashMap<Id, PartnerDesc>>,
    /// Autorisation présentée aux partenaires : aucune (fragments de ce
    /// Nœud) ou déléguée (migration : fragments de l'ancien Nœud).
    credential: Option<s3m_protocol::exchange::Credential>,
}

impl Fetcher<'_> {
    async fn addr(&self, node: &Id, desc: Option<&PartnerDesc>) -> Option<Multiaddr> {
        if let Some(a) = self.addrs.lock().unwrap().get(node) {
            return a.parse().ok();
        }
        let a = resolve_addr(self.dht, node, desc).await?;
        self.addrs.lock().unwrap().insert(*node, a.clone());
        a.parse().ok()
    }

    /// k blocs de données d'un stripe, depuis la parité (hash vérifié).
    async fn data(&self, s: &StripeDesc, table: &[PartnerDesc]) -> Result<Vec<Vec<u8>>, String> {
        {
            let mut seen = self.seen.lock().unwrap();
            for p in table {
                seen.entry(p.node_id).or_insert_with(|| p.clone());
            }
        }
        let k = s.k as usize;
        let mut shards: Vec<Option<Vec<u8>>> = vec![None; k * (1 + self.coef)];
        let mut have = 0;
        for b in &s.blocks {
            if (b.index as usize) < k && b.is_padding {
                shards[b.index as usize] = Some(padding_block());
                have += 1;
            }
        }
        for b in s.blocks.iter().filter(|b| b.index as usize >= k) {
            if have >= k {
                break;
            }
            let Some(p) = table.iter().find(|p| p.partner_id == b.partner_id) else {
                continue;
            };
            let Some(addr) = self.addr(&p.node_id, Some(p)).await else {
                continue;
            };
            let req = Request {
                credential: self.credential.clone(),
                body: Body::FetchFragment {
                    hash: b.hash.to_vec(),
                },
            };
            if let Ok(Response::BlockData(d)) = self.server.request(addr, req).await {
                if hash_sha256(&d) == b.hash && (b.index as usize) < shards.len() {
                    shards[b.index as usize] = Some(d);
                    have += 1;
                }
            }
        }
        reconstruct_data(shards, k, self.coef)
            .map_err(|e| format!("stripe {}… : {e}", &hx(&s.stripe_id)[..12]))
    }
}

/// Enregistrement d'état d'un stripe relu.
/// Stripe repris du catalogue seul : hashes des blocs de données lus dans
/// le descripteur.
fn record_desc(s: &StripeDesc, table: &[PartnerDesc]) -> StripeRec {
    let k = s.k as usize;
    let mut rec = record(s, table, &[]);
    rec.data = vec![String::new(); k];
    for b in s.blocks.iter().filter(|b| (b.index as usize) < k) {
        rec.data[b.index as usize] = hx(&b.hash);
    }
    rec
}

fn record(s: &StripeDesc, table: &[PartnerDesc], data: &[Vec<u8>]) -> StripeRec {
    let k = s.k as usize;
    let node_of = |pid: u16| {
        table
            .iter()
            .find(|p| p.partner_id == pid)
            .map(|p| hx(&p.node_id))
            .unwrap_or_default()
    };
    let mut padding = vec![false; k];
    for b in s.blocks.iter().filter(|b| (b.index as usize) < k) {
        padding[b.index as usize] = b.is_padding;
    }
    StripeRec {
        id: hx(&s.stripe_id),
        data: data.iter().map(|d| hx(&hash_sha256(d))).collect(),
        padding,
        parity: s
            .blocks
            .iter()
            .filter(|b| b.index as usize >= k)
            .map(|b| (b.index, hx(&b.hash), node_of(b.partner_id)))
            .collect(),
        salt: s.encryption_salt.map(|x| hx(&x)),
    }
}

/// Accès au réseau d'une restauration.
pub struct Net<'a> {
    pub server: &'a BlockServer,
    pub dht: &'a DhtNode,
    pub cfg: &'a EngineConfig,
    pub addrs: &'a Mutex<HashMap<Id, String>>,
}

impl Net<'_> {
    fn fetcher(&self) -> Fetcher<'_> {
        Fetcher {
            server: self.server,
            dht: self.dht,
            addrs: self.addrs,
            coef: self.cfg.coef,
            seen: Mutex::new(HashMap::new()),
            credential: None,
        }
    }
}

/// Étapes 3 à 5 : sauvegarde du Nœud (snapshot du NodeManifest). Rend les
/// Utilisateurs `(id, sel)` restaurés, `None` si aucune sauvegarde n'est
/// publiée pour cette seed.
pub async fn restore_snapshot(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &mut DispersalState,
    net: &Net<'_>,
    now: u64,
) -> Result<Option<(Vec<(Id, Vec<u8>)>, usize)>, String> {
    let (priv_node, pub_node) = {
        let s = service.lock().unwrap();
        (s.priv_node(), s.node_id())
    };
    let Some(env) = net
        .dht
        .get(pub_node.to_vec())
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let Some(pointer) = open_node_entry_pointer(&priv_node, &env).map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let f = net.fetcher();
    let frames = f.data(&pointer.stripe, &pointer.partners).await?;
    let manifest = decode_snapshot(
        &open_snapshot(&priv_node, &pointer.salt, &frames).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    {
        let mut s = service.lock().unwrap();
        for p in &manifest.partners {
            // Quota négocié repris ; la confiance repart de sa valeur initiale.
            let st = s.partners.entry(p.node_id).or_default();
            if st.quota == 0 {
                st.quota = p.allowance;
            }
        }
        for u in &manifest.users {
            // Racine sauvegardée et son descripteur : un appareil neuf
            // retrouve ses fichiers ; le Connecteur qui en a une plus
            // récente l'impose toujours (adoption).
            let root: [u8; 32] = u.root.as_slice().try_into().unwrap_or([0; 32]);
            // Repris à sa reconnexion juste avant cette lecture : son compte a le
            // quota par défaut, la sauvegarde rétablit le sien.
            let provisional = s.adopt_next_root.contains(&u.user_id);
            let a = s.users.entry(u.user_id).or_insert_with(|| UserAccount {
                salt: u.salt.clone(),
                quota_bytes: u.quota_bytes,
                used_bytes: 0,
                root,
            });
            if provisional {
                a.quota_bytes = u.quota_bytes;
                if a.root == [0; 32] {
                    a.root = root;
                }
            }
            if !u.root_seal.is_empty() {
                s.root_seals.insert(u.user_id, u.root_seal.clone());
            }
            // Ancien sel encore reconnu (`securite.rotation-attachement#transition`).
            if !u.previous_salt.is_empty() {
                s.salts.previous.entry(hex::encode(u.user_id)).or_insert(crate::salt_rotation::Previous {
                    salt: hex::encode(&u.previous_salt),
                    at: u.salt_rotated_at,
                });
            }
            s.adopt_next_root.insert(u.user_id);
            // 2FA et opérations différées (`securite.incidents-compromissions#2fa`).
            if let (Some(m), false) = (twofa_of(u), s.twofa.contains_key(&u.user_id)) {
                s.twofa.insert(u.user_id, m);
            }
            if !u.pending.is_empty() && !s.pending_ops.contains_key(&u.user_id) {
                s.pending_ops.insert(u.user_id, u.pending.iter().filter_map(crate::user2fa::from_snap).collect());
            }
        }
    }
    for (n, at, why) in &manifest.blacklist {
        state.upkeep.blacklist.insert(hx(n), (*at, why.clone()));
    }
    for p in &manifest.partners {
        f.addr(&p.node_id, None).await;
    }
    state.snapshot.pointer = Some(hx(&encode_pointer(&pointer)));
    let rec = record(&pointer.stripe, &pointer.partners, &frames);
    count_hosted(service, std::slice::from_ref(&rec));
    // Remplissage déjà déposé (état de dispersion conservé) : compté aussi,
    // sinon le Nœud croit de la place chez des partenaires pleins.
    {
        let mut s = service.lock().unwrap();
        for (p, v) in &state.upkeep.fillers {
            if let Some(st) = hex::decode(p)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .and_then(|id| s.partners.get_mut(&id))
            {
                st.ledger.hosted_for_partner += v.len() as u64;
            }
        }
    }
    state.snapshot.stripe = Some(rec);
    state.snapshot.last_at = now;
    // Fragments d'avant la perte inconnus du moteur : réconciliation
    // avec chaque partenaire dès le prochain entretien (première passe).
    state.upkeep.reconciled.clear();
    state.upkeep.first_pass = manifest.partners.iter().map(|p| hx(&p.node_id)).collect();
    Ok(Some((
        manifest
            .users
            .iter()
            // Ajouté par l'opérateur, jamais venu : rien à restaurer.
            .filter(|u| !u.salt.is_empty())
            .map(|u| (u.user_id, u.salt.clone()))
            .collect(),
        manifest.partners.len(),
    )))
}

/// Fragments confiés à chaque partenaire, recomptés depuis des stripes.
fn count_hosted(service: &crate::service_lock::ServiceLock<NodeService>, recs: &[StripeRec]) {
    let mut s = service.lock().unwrap();
    for rec in recs {
        for (_, _, p) in &rec.parity {
            if let Some(st) = hex::decode(p)
                .ok()
                .and_then(|v| <[u8; 32]>::try_from(v).ok())
                .map(|id| s.partners.entry(id).or_default())
            {
                st.ledger.hosted_for_partner += 1;
            }
        }
    }
}

/// Étape 6 : copie locale intégrale d'un Utilisateur (déjà dans
/// `service.users`) depuis la parité. Les blocs reçus entre-temps restent en
/// attente de dispersion. Rend `(stripes, blocs)`.
pub async fn restore_user(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &mut DispersalState,
    net: &Net<'_>,
    user: Id,
    salt: &[u8],
    now: u64,
) -> Result<(usize, usize), String> {
    let priv_node = service.lock().unwrap().priv_node();
    let f = net.fetcher();
    let (mut d, blocks) = recover_user(service, &f, &priv_node, user, salt, true, now).await?;
    // Adresses des partenaires des catalogues (entrée DHT, sinon tables).
    let seen: Vec<PartnerDesc> = f.seen.lock().unwrap().values().cloned().collect();
    for p in &seen {
        f.addr(&p.node_id, Some(p)).await;
    }
    let recs: Vec<StripeRec> = d.stripes.iter().chain(&d.index).cloned().collect();
    count_hosted(service, &recs);
    if let Some(old) = state.users.remove(&hx(&user)) {
        d.pending = old.pending;
        d.pending_since = old.pending_since;
    }
    let stripes = d.stripes.len();
    state.users.insert(hx(&user), d);
    Ok((stripes, blocks))
}

/// Migration (`protocols.migration-noeud#reconstruction`) : blocs de
/// `user` absents d'ici, reconstruits depuis la parité de l'**ancien** Nœud
/// (pointeur de racine et `K_dispersal_content` transmis par le Connecteur,
/// fragments lus sous sa délégation de secours), mis en attente de
/// dispersion. Rend `(hashes des blocs de données du catalogue, blocs
/// reconstruits)`.
pub async fn rebuild_from_catalogue(
    service: &crate::service_lock::ServiceLock<NodeService>,
    net: &Net<'_>,
    user: Id,
    pointer: &s3m_protocol::dispersal::RootPointer,
    kdc: &[u8; 32],
    delegation: s3m_protocol::exchange::Delegation,
    now: u64,
) -> Result<(Vec<Id>, usize), String> {
    let mut f = net.fetcher();
    f.credential = Some(s3m_protocol::exchange::Credential::Delegated(delegation));
    let res = recover_from(service, &f, user, pointer, kdc, DataMode::Migrate, now).await;
    service.lock().unwrap().rebuild.remove(&user);
    let (d, blocks) = res?;
    let hashes = d
        .stripes
        .iter()
        .flat_map(|s| s.data.iter().zip(s.padding.iter().chain(std::iter::repeat(&false))))
        .filter(|(_, pad)| !**pad)
        .filter_map(|(h, _)| hex::decode(h).ok()?.try_into().ok())
        .collect();
    Ok((hashes, blocks))
}

/// Reprise de l'état de dispersion en cours
/// (`protocols.dispersion-transactionnelle#reprise-catalogue`), gardée avec
/// l'état pour survivre à un redémarrage.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ResumeState {
    pub started_at: u64,
    /// Utilisateurs (hex) restant à reprendre.
    pub users: Vec<String>,
    /// Liste noire et sauvegarde du Nœud reprises (ou absentes).
    pub snapshot_done: bool,
    pub stripes: usize,
    /// Début signalé au journal.
    pub announced: bool,
}

/// Délai au-delà duquel un Utilisateur non repris est redispersé.
pub const RESUME_TIMEOUT_S: u64 = 600;

/// Reprend la dispersion d'un Utilisateur depuis son catalogue publié,
/// blocs déjà sur place : stripes et arbre du catalogue, blocs hors
/// catalogue laissés en attente. Rend le nombre de stripes repris (`None` :
/// aucun catalogue publié).
pub async fn resume_user(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &mut DispersalState,
    net: &Net<'_>,
    user: Id,
    salt: &[u8],
    now: u64,
) -> Result<Option<usize>, String> {
    let priv_node = service.lock().unwrap().priv_node();
    let f = net.fetcher();
    let res = recover_user(service, &f, &priv_node, user, salt, false, now).await;
    service.lock().unwrap().rebuild.remove(&user);
    let (mut d, _) = res?;
    if d.pointer.is_none() {
        return Ok(None); // aucun catalogue publié
    }
    let seen: Vec<PartnerDesc> = f.seen.lock().unwrap().values().cloned().collect();
    for p in &seen {
        f.addr(&p.node_id, Some(p)).await;
    }
    let known: std::collections::HashSet<&String> = d.stripes.iter().flat_map(|s| s.data.iter()).collect();
    if let Some(old) = state.users.remove(&hx(&user)) {
        d.pending = old.pending.into_iter().filter(|h| !known.contains(h)).collect();
        d.pending_since = old.pending_since;
    }
    let stripes = d.stripes.len();
    state.users.insert(hx(&user), d);
    Ok(Some(stripes))
}

/// Snapshot publié : pointeur, trames et contenu ; `None` : aucun.
async fn read_snapshot(
    service: &crate::service_lock::ServiceLock<NodeService>,
    net: &Net<'_>,
) -> Result<Option<(s3m_protocol::snapshot::SnapshotPointer, Vec<Vec<u8>>, s3m_protocol::snapshot::SnapshotDesc)>, String> {
    let (priv_node, pub_node) = {
        let s = service.lock().unwrap();
        (s.priv_node(), s.node_id())
    };
    let Some(env) = net.dht.get(pub_node.to_vec()).await.map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let Some(pointer) = open_node_entry_pointer(&priv_node, &env).map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    let frames = net.fetcher().data(&pointer.stripe, &pointer.partners).await?;
    let clear = open_snapshot(&priv_node, &pointer.salt, &frames).map_err(|e| e.to_string())?;
    let manifest = decode_snapshot(&clear).map_err(|e| e.to_string())?;
    Ok(Some((pointer, frames, manifest)))
}

/// Rend aux Utilisateurs le MFA gardé par le snapshot, après la perte des
/// secrets locaux (`deploiement.configuration-noeud#disque`) ; un Utilisateur
/// absent du snapshot reste refusé. Rend le nombre de MFA repris.
pub async fn resume_mfa(
    service: &crate::service_lock::ServiceLock<NodeService>,
    net: &Net<'_>,
) -> Result<Option<usize>, String> {
    let Some((_, _, manifest)) = read_snapshot(service, net).await? else {
        return Ok(None);
    };
    let mut s = service.lock().unwrap();
    let mut n = 0;
    for u in &manifest.users {
        if s.twofa_unknown.remove(&u.user_id) {
            if let Some(t) = twofa_of(u) {
                s.twofa.insert(u.user_id, t);
                n += 1;
            }
        }
    }
    Ok(Some(n))
}

/// MFA d'un Utilisateur du snapshot.
fn twofa_of(u: &s3m_protocol::snapshot::SnapUser) -> Option<crate::user2fa::TwoFa> {
    (!u.twofa_secret.is_empty() || !u.security_keys.is_empty()).then(|| crate::user2fa::TwoFa {
        keys: u.security_keys.clone(),
        secret: hex::encode(&u.twofa_secret),
        recovery: u.twofa_recovery.chunks(32).map(hex::encode).collect(),
        last_step: u.twofa_last_step,
        ..Default::default()
    })
}

/// Reprise : liste noire et sauvegarde du Nœud depuis la DHT. `false` :
/// aucune sauvegarde publiée.
pub async fn resume_snapshot(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &mut DispersalState,
    net: &Net<'_>,
    now: u64,
) -> Result<bool, String> {
    let Some((pointer, frames, manifest)) = read_snapshot(service, net).await? else {
        return Ok(false);
    };
    for (n, at, why) in &manifest.blacklist {
        state.upkeep.blacklist.insert(hx(n), (*at, why.clone()));
    }
    state.snapshot.pointer = Some(hx(&encode_pointer(&pointer)));
    state.snapshot.stripe = Some(record(&pointer.stripe, &pointer.partners, &frames));
    state.snapshot.last_at = now;
    Ok(true)
}

/// Reprise à la reconnexion : vrai si une fiche de dispersion publiée par ce
/// Nœud existe pour cet Utilisateur sous `K_attach(ce Nœud, Utilisateur, sel)`.
/// Sa preuve d'origine montre qu'il était rattaché à ce Nœud ; la signature
/// seule ne dit rien, l'Utilisateur peut la produire.
pub async fn was_attached(
    service: &crate::service_lock::ServiceLock<NodeService>,
    dht: &DhtNode,
    user: &Id,
    salt: &[u8],
) -> Result<bool, String> {
    let priv_node = service.lock().unwrap().priv_node();
    let k_attach = derive_k_attach_as_node(&priv_node, user, salt).map_err(|e| e.to_string())?;
    let Some(env) = dht
        .get(dispersal_dht_key(&k_attach).to_vec())
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    Ok(published_by(&priv_node, &env) && open_dispersal_entry(&k_attach, &env).is_ok())
}

/// Restaure le Nœud depuis le réseau en une fois (sauvegarde puis chaque
/// Utilisateur).
pub async fn recover(
    service: &crate::service_lock::ServiceLock<NodeService>,
    state: &mut DispersalState,
    server: &BlockServer,
    dht: &DhtNode,
    cfg: &EngineConfig,
    addrs: &Mutex<HashMap<Id, String>>,
    now: u64,
) -> Result<RecoveryReport, String> {
    let net = Net {
        server,
        dht,
        cfg,
        addrs,
    };
    let (users, partners) = restore_snapshot(service, state, &net, now)
        .await?
        .ok_or("aucune sauvegarde publiée pour cette seed")?;
    let mut report = RecoveryReport {
        users: users.len(),
        partners,
        ..Default::default()
    };
    for (u, salt) in users {
        match restore_user(service, state, &net, u, &salt, now).await {
            Ok((s, b)) => {
                report.stripes += s;
                report.blocks += b;
            }
            Err(e) => report.errors.push(format!("{}… : {e}", &hx(&u)[..16])),
        }
    }
    Ok(report)
}

/// Origine d'un Utilisateur à restaurer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum UserOrigin {
    /// Listé dans la sauvegarde du Nœud.
    Snapshot,
    /// Repris à sa reconnexion (fiche de dispersion retrouvée).
    Reconnect,
}

/// Restauration d'un Utilisateur (étape 6).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UserRestore {
    pub salt: String,
    pub origin: UserOrigin,
    pub done_at: Option<u64>,
    pub stripes: usize,
    pub blocks: usize,
    pub tries: u32,
    pub error: Option<String>,
}

/// Issue des étapes 3 à 5.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SnapshotOutcome {
    Restored {
        users: usize,
        partners: usize,
    },
    /// Aucune sauvegarde publiée : Nœud neuf.
    Absent,
}

/// Issue de la reprise des réglages publiés (étape 3).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ConfigOutcome {
    Restored {
        /// Réglages inconnus ou invalides.
        ignored: usize,
    },
    /// Entrée sans configuration (publiée par une version antérieure).
    Absent,
    Unreadable,
}

/// Délai sans entrée Node trouvée (Nœuds joints) avant de tenir le Nœud
/// pour neuf (`deploiement.disaster-recovery` § Restauration automatique).
pub const ABSENT_AFTER_S: u64 = 600;

/// État persistant de la restauration automatique (`restore.json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RestoreState {
    pub started_at: u64,
    /// Étape 2 : premier instant où des Nœuds ont été joints.
    pub peers_at: Option<u64>,
    /// Entrée Node introuvable depuis (Nœuds joints).
    pub absent_since: Option<u64>,
    /// Étape 3 : réglages publiés du Nœud ; `None` : entrée pas encore lue.
    #[serde(default)]
    pub config: Option<ConfigOutcome>,
    /// Étapes 3 à 5.
    pub snapshot: Option<SnapshotOutcome>,
    pub snapshot_at: Option<u64>,
    /// Étape 6 : par Utilisateur (hex).
    pub users: std::collections::BTreeMap<String, UserRestore>,
    pub last_error: Option<String>,
    pub completed_at: Option<u64>,
    /// Reprises à la reconnexion seulement (installation existante) :
    /// jamais gelé.
    #[serde(default)]
    pub reconnect_only: bool,
}

impl RestoreState {
    /// Erreur de l'étape en cours.
    pub fn error(&self) -> Option<&str> {
        if self.frozen() {
            return self.last_error.as_deref();
        }
        self.users.values().filter(|u| u.done_at.is_none()).find_map(|u| u.error.as_deref())
    }

    /// Nœud gelé (aucune publication) : sauvegarde pas encore reprise.
    pub fn frozen(&self) -> bool {
        !self.reconnect_only && self.snapshot.is_none()
    }

    /// Utilisateurs dont la copie locale reste à reconstruire.
    pub fn pending_users(&self) -> Vec<(Id, Vec<u8>)> {
        self.users
            .iter()
            .filter(|(_, u)| u.done_at.is_none())
            .filter_map(|(id, u)| {
                Some((
                    hex::decode(id).ok()?.try_into().ok()?,
                    hex::decode(&u.salt).ok()?,
                ))
            })
            .collect()
    }

    pub fn add_user(&mut self, user: &Id, salt: &[u8], origin: UserOrigin) {
        self.users.entry(hx(user)).or_insert(UserRestore {
            salt: hx(salt),
            origin,
            done_at: None,
            stripes: 0,
            blocks: 0,
            tries: 0,
            error: None,
        });
        self.completed_at = None;
    }

    /// Tout est restauré : marque la fin.
    pub fn check_complete(&mut self, now: u64) {
        if !self.frozen()
            && self.users.values().all(|u| u.done_at.is_some())
            && self.completed_at.is_none()
        {
            self.completed_at = Some(now);
        }
    }
}

/// Avancement d'une reconstruction (temps réel, non persisté).
#[derive(Debug, Clone, Default)]
pub struct Rebuild {
    /// Stripes de données à reconstruire (connu après lecture de l'index).
    pub total: usize,
    pub done: usize,
    pub blocks: usize,
    pub bytes: u64,
    /// Début (secondes Unix, horloge murale) et index encore en lecture.
    pub started: u64,
    pub reading_index: bool,
    pub index_read: usize,
}

fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
async fn recover_user(
    service: &crate::service_lock::ServiceLock<NodeService>,
    f: &Fetcher<'_>,
    priv_node: &[u8; 32],
    user: Id,
    salt: &[u8],
    fetch_data: bool,
    now: u64,
) -> Result<(UserDispersal, usize), String> {
    let k_attach = derive_k_attach_as_node(priv_node, &user, salt).map_err(|e| e.to_string())?;
    let kdc = derive_k_dispersal_content(&k_attach).map_err(|e| e.to_string())?;
    let Some(env) = f
        .dht
        .get(dispersal_dht_key(&k_attach).to_vec())
        .await
        .map_err(|e| e.to_string())?
    else {
        return Ok((UserDispersal::default(), 0)); // rien encore dispersé pour cet Utilisateur
    };
    if !published_by(priv_node, &env) {
        return Err("fiche de dispersion : origine refusée".into());
    }
    let pointer = open_dispersal_entry(&k_attach, &env).map_err(|e| e.to_string())?;
    let mode = if fetch_data { DataMode::Restore } else { DataMode::CatalogueOnly };
    recover_from(service, f, user, &pointer, &kdc, mode, now).await
}

/// Ce que devient chaque stripe de données du catalogue.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DataMode {
    /// Reprise : blocs déjà sur place, catalogue seul.
    CatalogueOnly,
    /// Restauration : blocs reconstruits, état de dispersion repris.
    Restore,
    /// Migration : blocs absents reconstruits et mis en attente de
    /// dispersion vers les partenaires de ce Nœud.
    Migrate,
}

/// Parcours d'un catalogue de dispersion (pointeur de racine et
/// `K_dispersal_content` donnés).
async fn recover_from(
    service: &crate::service_lock::ServiceLock<NodeService>,
    f: &Fetcher<'_>,
    user: Id,
    pointer: &s3m_protocol::dispersal::RootPointer,
    kdc: &[u8; 32],
    mode: DataMode,
    now: u64,
) -> Result<(UserDispersal, usize), String> {
    let kdc = *kdc;
    let mut d = UserDispersal::default();
    let root = crate::usage::attribute(user, f.data(&pointer.root_stripe, &pointer.partners)).await?;
    let clear = open_index_node(&kdc, &pointer.salt, &CURRENT_HEADER, &root[0])
        .map_err(|e| e.to_string())?;
    let manifest = decode_manifest(&clear).map_err(|e| e.to_string())?;
    let table = manifest.partners.clone();
    let mut index = vec![record(&pointer.root_stripe, &pointer.partners, &root)];
    let mut level = vec![manifest.root];
    let mut blocks = 0;
    service.lock().unwrap().rebuild.insert(
        user,
        Rebuild { started: wall(), reading_index: true, ..Default::default() },
    );
    // 1. Index d'abord (peu de stripes) : le total est alors connu.
    // Lecture niveau par niveau : l'arbre persistant reprend les groupes
    // tels qu'ils sont publiés (`protocols.index-adaptatif#copy-on-write`).
    let digest = |n: &IndexNodeDesc| hx(&hash_sha256(&encode_index_node(n)));
    let mut tree = crate::dispersal_engine::IndexTree {
        partner_ids: table.iter().map(|p| (hx(&p.node_id), p.partner_id)).collect(),
        next_partner_id: table.iter().map(|p| p.partner_id).max().unwrap_or(0),
        ..Default::default()
    };
    // `(nœud, uid, stripe qui le porte)` ; la racine n'a ni uid ni stripe.
    let mut frontier: Vec<(IndexNodeDesc, u64, String)> = Vec::new();
    let mut top_down: Vec<Vec<crate::dispersal_engine::TreeNode>> = Vec::new();
    let mut leaves = Vec::new();
    let root_node = level.pop().ok_or("catalogue sans racine")?;
    let mut current = vec![(root_node, 0u64, String::new())];
    loop {
        if current.iter().all(|(n, _, _)| n.is_leaf) {
            let mut seen: HashMap<String, usize> = HashMap::new();
            let mut nodes = Vec::new();
            for (n, uid, stripe) in current {
                let dg = digest(&n);
                let mut members = Vec::new();
                for s in n.entries {
                    let sid = hx(&s.stripe_id);
                    let c = seen.entry(sid.clone()).or_default();
                    *c += 1;
                    members.push(if *c == 1 { sid } else { format!("{sid}#{c}") });
                    leaves.push(s);
                }
                if uid != 0 {
                    nodes.push(crate::dispersal_engine::TreeNode { uid, members, digest: dg, stripe });
                }
            }
            if !nodes.is_empty() {
                top_down.push(nodes);
            }
            break;
        }
        let mut nodes = Vec::new();
        for (n, uid, stripe) in current {
            let dg = digest(&n);
            let mut members = Vec::new();
            for s in n.entries {
                let data = crate::usage::attribute(user, f.data(&s, &table)).await?;
                let salt = s.encryption_salt.ok_or("stripe d'index sans sel")?;
                let clear = open_index_node(&kdc, &salt, &CURRENT_HEADER, &data[0])
                    .map_err(|e| e.to_string())?;
                let rec = record(&s, &table, &data);
                tree.next_uid += 1;
                members.push(tree.next_uid.to_string());
                frontier.push((decode_index_node(&clear).map_err(|e| e.to_string())?, tree.next_uid, rec.id.clone()));
                index.push(rec);
                if let Some(r) = service.lock().unwrap().rebuild.get_mut(&user) {
                    r.index_read += 1;
                }
            }
            if uid != 0 {
                nodes.push(crate::dispersal_engine::TreeNode { uid, members, digest: dg, stripe });
            }
        }
        if !nodes.is_empty() {
            top_down.push(nodes);
        }
        current = std::mem::take(&mut frontier);
    }
    top_down.reverse();
    tree.levels = top_down;
    d.tree = tree;
    if let Some(r) = service.lock().unwrap().rebuild.get_mut(&user) {
        r.total = leaves.len();
        r.reading_index = false;
    }
    // 2. Données, stripe par stripe (reprise : blocs déjà sur place,
    // stripes repris du catalogue seul).
    {
        for s in leaves {
            if mode == DataMode::CatalogueOnly {
                d.stripes.push(record_desc(&s, &table));
                continue;
            }
            if mode == DataMode::Migrate {
                let sv = service.lock().unwrap();
                let present = s
                    .blocks
                    .iter()
                    .filter(|b| (b.index as usize) < s.k as usize && !b.is_padding)
                    .all(|b| sv.store.get(Space::UserBlock, &b.hash).is_some_and(|(o, _)| o == user));
                drop(sv);
                if present {
                    d.stripes.push(record_desc(&s, &table));
                    continue;
                }
            }
            let data = crate::usage::attribute(user, f.data(&s, &table)).await?;
            {
                for (i, b) in data.iter().enumerate() {
                    if s.blocks
                        .iter()
                        .any(|x| x.index as usize == i && x.is_padding)
                    {
                        continue;
                    }
                    let h = hash_sha256(b);
                    let mut sv = service.lock().unwrap();
                    if mode == DataMode::Migrate {
                        if !sv.store.contains(&h) {
                            sv.put_user_block(&user, b).map_err(|e| e.to_string())?;
                            blocks += 1;
                        }
                        continue;
                    }
                    // Reprise après un échec : jamais compté deux fois.
                    let fresh = !sv.store.contains(&h);
                    sv.store
                        .put(Space::UserBlock, &user, &h, b)
                        .map_err(|e| e.to_string())?;
                    if let Some(acc) = sv.users.get_mut(&user).filter(|_| fresh) {
                        acc.used_bytes += b.len() as u64;
                    }
                    if let Some(r) = sv.rebuild.get_mut(&user) {
                        r.blocks += 1;
                        r.bytes += b.len() as u64;
                    }
                    blocks += 1;
                }
                d.stripes.push(record(&s, &table, &data));
                if let Some(r) = service.lock().unwrap().rebuild.get_mut(&user) {
                    r.done += 1;
                }
            }
        }
    }
    index.rotate_left(1); // racine en dernier
    d.index = index;
    d.pointer = Some(hx(&encode_root_pointer(pointer)));
    d.published_at = now;
    d.next_republish = now;
    Ok((d, blocks))
}
