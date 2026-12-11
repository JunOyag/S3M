//! Mesures du Connecteur (`protocols.mesures-flux#connecteur`) : lien vers
//! chaque Nœud hôte (latence, débit, volumes), latence vers les partenaires
//! mesurée par l'audit et la lecture de secours, dépôts chez les Nœuds de
//! secours ; derniers `UsageReport` reçus des Nœuds hôtes, dont le dernier
//! est gardé sur disque (sans historiques) pour l'affichage hors ligne.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use libp2p::PeerId;
use serde::{Deserialize, Serialize};

use s3m_protocol::exchange::{Body, Credential, MigrationRole, PartnerUsage, Request, UsageReport};
use s3m_protocol::usage::{Flow, Latency, Series};

/// Ce que mesure une requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Requête à un Nœud hôte (`UserCredential`).
    Host,
    /// `Challenge` ou `FetchFragment` chez un partenaire : sa latence et
    /// les volumes échangés directement avec lui.
    Partner,
    /// `EmergencyPut` : dépôt chez un Nœud de secours.
    Rescue,
    Other,
}

impl Kind {
    pub fn of(req: &Request) -> Self {
        match (&req.credential, &req.body) {
            (_, Body::EmergencyPut { .. }) => Kind::Rescue,
            (Some(Credential::User { .. }), _) => Kind::Host,
            (Some(Credential::Rescue { .. }), Body::Challenge { .. } | Body::FetchFragment { .. }) => Kind::Partner,
            _ => Kind::Other,
        }
    }
}

/// `node_id` (clé Ed25519) d'un `PeerId`.
pub fn node_id_of(peer: &PeerId) -> Option<[u8; 32]> {
    let mh = peer.as_ref();
    if mh.code() != 0 {
        return None;
    }
    libp2p::identity::PublicKey::try_decode_protobuf(mh.digest())
        .ok()?
        .try_into_ed25519()
        .ok()
        .map(|k| k.to_bytes())
}

/// Lien de cet appareil avec un Nœud hôte.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinkTrack {
    /// `up` : vers le Nœud ; `down` : depuis le Nœud.
    pub flow: Flow,
    pub latency: Latency,
}

/// Mesures de cet appareil, persistées dans le répertoire de l'identité.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Meter {
    pub links: BTreeMap<String, LinkTrack>,
    pub partner_latency: BTreeMap<String, Latency>,
    pub rescue_up: BTreeMap<String, Series>,
    /// Volumes échangés directement avec chaque partenaire.
    #[serde(default)]
    pub partner_flow: BTreeMap<String, Flow>,
    /// Dernier rapport de chaque Nœud hôte, gardé sur disque.
    #[serde(default)]
    pub known: BTreeMap<String, KnownReport>,
    /// Dernier `UsageReport` de chaque Nœud hôte : `(instant, rapport)`.
    #[serde(skip)]
    pub reports: BTreeMap<String, (u64, UsageReport)>,
    /// Nœuds qui ignorent `GetUsage` (version antérieure : `Malformed`).
    #[serde(skip)]
    pub unsupported: BTreeSet<String>,
}

impl Meter {
    /// Une requête terminée : octets envoyés et reçus, aller-retour (ms) si
    /// elle a abouti.
    pub fn record(&mut self, node: &[u8; 32], kind: Kind, now: u64, sent: u64, got: u64, rtt_ms: Option<u32>) {
        let k = hex::encode(node);
        match kind {
            Kind::Host => {
                let l = self.links.entry(k).or_default();
                l.flow.record(now, sent, got);
                if let Some(ms) = rtt_ms {
                    l.latency.observe(now, ms);
                }
            }
            Kind::Partner => {
                self.partner_flow.entry(k.clone()).or_default().record(now, sent, got);
                if let Some(ms) = rtt_ms {
                    self.partner_latency.entry(k).or_default().observe(now, ms);
                }
            }
            Kind::Rescue => {
                self.rescue_up.entry(k).or_insert_with(Series::volume).add(now, sent);
            }
            Kind::Other => {}
        }
    }

    /// Rapport reçu d'un Nœud hôte : gardé en mémoire et, sans ses
    /// historiques, sur disque.
    pub fn remember(&mut self, node: &str, now: u64, r: UsageReport) {
        self.known.insert(node.to_string(), KnownReport::of(now, &r));
        self.reports.insert(node.to_string(), (now, r));
    }

    /// Dernier rapport connu d'un Nœud hôte : `(instant, rapport)`, celui
    /// de cette exécution sinon celui gardé sur disque.
    pub fn last_report(&self, node: &str) -> Option<(u64, UsageReport)> {
        self.reports.get(node).cloned().or_else(|| self.known.get(node).map(|k| (k.at, k.report())))
    }

    pub fn host_latency(&self, node: &[u8; 32]) -> u32 {
        self.links.get(&hex::encode(node)).map_or(0, |l| l.latency.ms)
    }

    /// Effacement : Nœuds hôtes quittés et Nœuds de secours sans activité ni
    /// bloc non repris (`pending`).
    pub fn prune(&mut self, now: u64, hosts: &[[u8; 32]], pending: &BTreeSet<String>) {
        let hosts: BTreeSet<String> = hosts.iter().map(hex::encode).collect();
        self.links.retain(|k, l| hosts.contains(k) || !l.flow.is_zero(now));
        self.reports.retain(|k, _| hosts.contains(k));
        self.known.retain(|k, _| hosts.contains(k));
        let partners: BTreeSet<String> = self
            .known
            .values()
            .flat_map(|r| r.partners.iter().map(|p| p.node_id.clone()))
            .collect();
        self.partner_flow.retain(|k, f| partners.contains(k) || !f.is_zero(now));
        self.rescue_up.retain(|k, s| pending.contains(k) || !s.is_zero(now));
    }

    pub fn path(dir: &Path) -> PathBuf {
        dir.join("usage.json")
    }

    pub fn load(dir: &Path) -> Self {
        std::fs::read(Self::path(dir))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let p = Self::path(dir);
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, p)
    }
}

/// Dernier rapport d'un Nœud hôte, sans historiques
/// (`protocols.mesures-flux#connecteur`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownReport {
    pub at: u64,
    pub maintenance: bool,
    /// `none`, `moving_out` ou `moving_in`.
    pub migration: String,
    pub device_ip: String,
    pub device_country: String,
    pub used_blocks: u64,
    pub quota_blocks: u64,
    pub dispersed_blocks: u64,
    pub undispersed_blocks: u64,
    pub partners: Vec<KnownPartner>,
}

/// Partenaire d'un `KnownReport`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownPartner {
    pub node_id: String,
    pub name: String,
    pub country: String,
    pub reachable: bool,
    pub latency_ms: u32,
    pub fragments: u64,
    pub up_24h: u64,
    pub down_24h: u64,
}

impl KnownReport {
    pub fn of(at: u64, r: &UsageReport) -> Self {
        KnownReport {
            at,
            maintenance: r.maintenance,
            migration: match r.migration {
                MigrationRole::None => "none",
                MigrationRole::MovingOut => "moving_out",
                MigrationRole::MovingIn => "moving_in",
            }
            .into(),
            device_ip: r.device_ip.clone(),
            device_country: r.device_country.clone(),
            used_blocks: r.used_blocks,
            quota_blocks: r.quota_blocks,
            dispersed_blocks: r.dispersed_blocks,
            undispersed_blocks: r.undispersed_blocks,
            partners: r
                .partners
                .iter()
                .map(|p| KnownPartner {
                    node_id: hex::encode(p.node_id),
                    name: p.name.clone(),
                    country: p.country.clone(),
                    reachable: p.reachable,
                    latency_ms: p.latency_ms,
                    fragments: p.fragments,
                    up_24h: p.up_24h,
                    down_24h: p.down_24h,
                })
                .collect(),
        }
    }

    /// Le rapport, sans historiques ni débits ni Nœuds de secours.
    pub fn report(&self) -> UsageReport {
        UsageReport {
            maintenance: self.maintenance,
            migration: match self.migration.as_str() {
                "moving_out" => MigrationRole::MovingOut,
                "moving_in" => MigrationRole::MovingIn,
                _ => MigrationRole::None,
            },
            device_ip: self.device_ip.clone(),
            device_country: self.device_country.clone(),
            used_blocks: self.used_blocks,
            quota_blocks: self.quota_blocks,
            dispersed_blocks: self.dispersed_blocks,
            undispersed_blocks: self.undispersed_blocks,
            partners: self
                .partners
                .iter()
                .filter_map(|p| {
                    Some(PartnerUsage {
                        node_id: <[u8; 32]>::try_from(hex::decode(&p.node_id).ok()?).ok()?,
                        name: p.name.clone(),
                        country: p.country.clone(),
                        reachable: p.reachable,
                        latency_ms: p.latency_ms,
                        fragments: p.fragments,
                        up_24h: p.up_24h,
                        down_24h: p.down_24h,
                        ..Default::default()
                    })
                })
                .collect(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: [u8; 32] = [3; 32];

    #[test]
    fn kinds_follow_credential_and_body() {
        let user = Some(Credential::User { user_id: vec![1; 32], proof: vec![2; 32] });
        assert_eq!(Kind::of(&Request { credential: user.clone(), body: Body::ListRoots }), Kind::Host);
        let put = Body::EmergencyPut { data: vec![] };
        assert_eq!(Kind::of(&Request { credential: None, body: put }), Kind::Rescue);
        assert_eq!(Kind::of(&Request { credential: None, body: Body::ListRoots }), Kind::Other);
    }

    #[test]
    fn host_link_partner_latency_and_rescue_deposits() {
        let mut m = Meter::default();
        m.record(&N, Kind::Host, 1_000, 100, 65_600, Some(40));
        m.record(&N, Kind::Host, 1_001, 100, 0, None);
        assert_eq!(m.host_latency(&N), 40);
        let l = &m.links[&hex::encode(N)];
        assert_eq!((l.flow.up.total(1_001), l.flow.down.total(1_001)), (200, 65_600));
        m.record(&[4; 32], Kind::Partner, 1_002, 80, 40, Some(120));
        assert_eq!(m.partner_latency[&hex::encode([4; 32])], Latency { ms: 120, at: 1_002 });
        // Sans réponse : pas de mesure de latence (« jamais mesurée »).
        m.record(&[5; 32], Kind::Partner, 1_002, 80, 0, None);
        assert!(!m.partner_latency.contains_key(&hex::encode([5; 32])));
        m.record(&[6; 32], Kind::Rescue, 1_003, 65_700, 30, Some(10));
        assert_eq!(m.rescue_up[&hex::encode([6; 32])].total(1_003), 65_700);
    }

    #[test]
    fn prune_drops_idle_rescue_nodes_and_left_hosts() {
        let mut m = Meter::default();
        m.record(&[6; 32], Kind::Rescue, 0, 10, 0, None);
        m.record(&N, Kind::Host, 0, 10, 0, None);
        m.prune(86_400, &[], &BTreeSet::new());
        assert!(m.rescue_up.is_empty() && m.links.is_empty());
    }

    #[test]
    fn last_report_survives_a_restart_without_histories() {
        let dir = std::env::temp_dir().join(format!("p2p-usage-known-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let k = hex::encode(N);
        let partner = PartnerUsage { node_id: [4; 32], name: "P".into(), fragments: 7, reachable: true, up_history: Some(Default::default()), ..Default::default() };
        let r = UsageReport { used_blocks: 3, quota_blocks: 10, migration: MigrationRole::MovingOut, partners: vec![partner], ..Default::default() };
        let mut m = Meter::default();
        m.remember(&k, 1_000, r.clone());
        m.record(&[4; 32], Kind::Partner, 1_001, 80, 65_600, Some(90));
        m.save(&dir).unwrap();
        let back = Meter::load(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(back.reports.is_empty());
        let (at, got) = back.last_report(&k).unwrap();
        assert_eq!((at, got.used_blocks, got.quota_blocks, got.migration), (1_000, 3, 10, MigrationRole::MovingOut));
        assert_eq!((got.partners[0].node_id, got.partners[0].fragments, got.partners[0].up_history.is_none()), ([4; 32], 7, true));
        let f = &back.partner_flow[&hex::encode([4; 32])];
        assert_eq!((f.up.total(1_001), f.down.total(1_001)), (80, 65_600));
        // Nœud quitté : son rapport et les volumes inactifs sont effacés.
        let mut back = back;
        back.prune(1_001 + 86_400, &[], &BTreeSet::new());
        assert!(back.known.is_empty() && back.partner_flow.is_empty());
    }

    #[test]
    fn node_id_is_read_back_from_peer_id() {
        let kp = libp2p::identity::Keypair::ed25519_from_bytes([9; 32]).unwrap();
        let pk = kp.public().try_into_ed25519().unwrap().to_bytes();
        assert_eq!(node_id_of(&kp.public().to_peer_id()), Some(pk));
    }
}
