//! Mesures du Connecteur (`protocols.mesures-flux#connecteur`) : lien vers
//! chaque Nœud hôte (latence, débit, volumes), latence vers les partenaires
//! mesurée par l'audit et la lecture de secours, dépôts chez les Nœuds de
//! secours ; derniers `UsageReport` reçus des Nœuds hôtes.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use libp2p::PeerId;
use serde::{Deserialize, Serialize};

use s3m_protocol::exchange::{Body, Credential, Request, UsageReport};
use s3m_protocol::usage::{Flow, Latency, Series};

/// Ce que mesure une requête.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Requête à un Nœud hôte (`UserCredential`).
    Host,
    /// `Challenge` ou `FetchFragment` chez un partenaire : sa latence.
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

    pub fn host_latency(&self, node: &[u8; 32]) -> u32 {
        self.links.get(&hex::encode(node)).map_or(0, |l| l.latency.ms)
    }

    /// Effacement : Nœuds hôtes quittés et Nœuds de secours sans activité ni
    /// bloc non repris (`pending`).
    pub fn prune(&mut self, now: u64, hosts: &[[u8; 32]], pending: &BTreeSet<String>) {
        let hosts: BTreeSet<String> = hosts.iter().map(hex::encode).collect();
        self.links.retain(|k, l| hosts.contains(k) || !l.flow.is_zero(now));
        self.reports.retain(|k, _| hosts.contains(k));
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
    fn node_id_is_read_back_from_peer_id() {
        let kp = libp2p::identity::Keypair::ed25519_from_bytes([9; 32]).unwrap();
        let pk = kp.public().try_into_ed25519().unwrap().to_bytes();
        assert_eq!(node_id_of(&kp.public().to_peer_id()), Some(pk));
    }
}
