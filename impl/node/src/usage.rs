//! Mesures de flux et d'espace du Nœud (`protocols.mesures-flux#noeud`) :
//! liens Connecteurs par appareil, liens partenaires (total et part de
//! chaque Utilisateur), capacités échantillonnées et Nœuds de secours,
//! sur 288 tranches de 5 min.
//!
//! Le registre a son propre verrou, distinct de celui du service : la boucle
//! réseau y compte les octets sans attendre le service. Ordre des verrous :
//! service puis registre, jamais l'inverse.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use s3m_protocol::exchange::{
    Id, PartnerUsage, Refusal, RescueUsage, UsageReport, UsageSeries, UsageSubject,
};
use s3m_protocol::usage::{
    Flow, Kind, Latency, Series, DEVICE_RETENTION_SECONDS, HISTORY_MIN_INTERVAL_SECONDS,
};

use crate::dispersal_engine::DispersalState;

/// Taille d'un bloc ou d'un fragment (o).
pub const BLOCK_BYTES: u64 = 65_536;

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

fn id_of(s: &str) -> Option<Id> {
    hex::decode(s).ok()?.try_into().ok()
}

/// Empreinte d'un Nœud désigné en hexadécimal (`deploiement.pseudos`).
fn fp_of(s: &str) -> String {
    id_of(s).map(|id| s3m_protocol::pseudo::fingerprint(&id)).unwrap_or_default()
}

/// Blocs occupés par `bytes` octets (arrondi au bloc supérieur).
pub fn blocks(bytes: u64) -> u64 {
    bytes.div_ceil(BLOCK_BYTES)
}

/// Lien d'un appareil (Connecteur) avec ce Nœud.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceUsage {
    /// `up` : vers le Nœud (requêtes) ; `down` : vers l'appareil (réponses).
    pub flow: Flow,
    pub latency: Latency,
    /// Dernière requête (s Unix).
    pub last_at: u64,
}

/// Part d'un Utilisateur chez un partenaire.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartnerTrack {
    /// `up` : vers le partenaire ; `down` : depuis le partenaire.
    pub flow: Flow,
    pub fragments: Series,
}

impl Default for PartnerTrack {
    fn default() -> Self {
        PartnerTrack { flow: Flow::default(), fragments: Series::capacity() }
    }
}

/// Dépôts d'un Utilisateur chez un Nœud de secours, vus à la récupération.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RescueTrack {
    pub fetching: bool,
    pub pending: Series,
    pub down: Series,
    /// Somme des tailles déclarées dans l'`EmergencyManifest` (o).
    pub declared_bytes: u64,
}

impl Default for RescueTrack {
    fn default() -> Self {
        RescueTrack { fetching: false, pending: Series::capacity(), down: Series::volume(), declared_bytes: 0 }
    }
}

/// Mesures d'un Utilisateur.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserUsage {
    pub used: Series,
    pub dispersed: Series,
    pub devices: BTreeMap<String, DeviceUsage>,
    pub partners: BTreeMap<String, PartnerTrack>,
    pub rescue: BTreeMap<String, RescueTrack>,
    #[serde(skip)]
    pub last_history: u64,
}

impl Default for UserUsage {
    fn default() -> Self {
        UserUsage {
            used: Series::capacity(),
            dispersed: Series::capacity(),
            devices: BTreeMap::new(),
            partners: BTreeMap::new(),
            rescue: BTreeMap::new(),
            last_history: 0,
        }
    }
}

/// Mesures d'un partenaire pour le Nœud entier.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartnerTotal {
    pub flow: Flow,
    /// Fragments confiés (vrais fragments, tous Utilisateurs et snapshot).
    pub fragments: Series,
    /// Capacité négociée (fragments).
    pub negotiated: Series,
    /// Fragments de remplissage (`node.PartnerAccount#remplissage`).
    pub padding: Series,
}

impl Default for PartnerTotal {
    fn default() -> Self {
        PartnerTotal {
            flow: Flow::default(),
            fragments: Series::capacity(),
            negotiated: Series::capacity(),
            padding: Series::capacity(),
        }
    }
}

/// Comptes tirés de l'état de dispersion, recopiés après chaque cycle.
#[derive(Debug, Clone, Default)]
pub struct DispersalCounts {
    /// Par Utilisateur : fragments de parité dispersés et, par partenaire,
    /// fragments de ses stripes.
    pub users: HashMap<Id, (u64, HashMap<Id, u64>)>,
    /// Par partenaire : vrais fragments confiés, remplissage, latence (ms).
    pub partners: HashMap<Id, (u64, u64, u32)>,
    /// Adresse IP connue de chaque partenaire.
    pub partner_ips: HashMap<Id, String>,
}

impl DispersalCounts {
    pub fn of(state: &DispersalState) -> Self {
        let mut c = DispersalCounts::default();
        let mut real: HashMap<Id, u64> = HashMap::new();
        let mut count = |parity: &[(u16, String, String)], per: &mut HashMap<Id, u64>| {
            let mut n = 0;
            for (_, _, p) in parity {
                if let Some(p) = id_of(p) {
                    *per.entry(p).or_default() += 1;
                    *real.entry(p).or_default() += 1;
                    n += 1;
                }
            }
            n
        };
        for (u, d) in &state.users {
            let Some(u) = id_of(u) else { continue };
            let mut per = HashMap::new();
            let mut n = 0;
            for s in d.stripes.iter().chain(&d.index) {
                n += count(&s.parity, &mut per);
            }
            c.users.insert(u, (n, per));
        }
        if let Some(s) = &state.snapshot.stripe {
            count(&s.parity, &mut HashMap::new());
        }
        let mut ids: Vec<Id> = real.keys().copied().collect();
        ids.extend(state.upkeep.fillers.keys().filter_map(|p| id_of(p)));
        ids.extend(state.partnering.peers.keys().filter_map(|p| id_of(p)));
        ids.extend(state.upkeep.latency_ms.keys().filter_map(|p| id_of(p)));
        for p in ids {
            let k = hx(&p);
            let fill = state.upkeep.fillers.get(&k).map_or(0, |v| v.len() as u64);
            let peer = state.partnering.peers.get(&k);
            // Latence du score des partenaires ; à défaut, celle des contrôles.
            let lat = peer
                .map(|x| x.latency_ms.round().max(0.0) as u32)
                .filter(|v| *v > 0)
                .or_else(|| state.upkeep.latency_ms.get(&k).map(|v| (*v).min(u32::MAX as u64) as u32))
                .unwrap_or(0);
            c.partners.insert(p, (real.get(&p).copied().unwrap_or(0), fill, lat));
            if let Some(x) = peer.filter(|x| !x.ip.is_empty()) {
                c.partner_ips.insert(p, x.ip.clone());
            }
        }
        c
    }
}

/// Registre persistant des mesures du Nœud.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageBook {
    pub users: BTreeMap<String, UserUsage>,
    pub partners: BTreeMap<String, PartnerTotal>,
    /// Joignabilité de chaque Nœud contacté, d'après le dernier échange.
    #[serde(default)]
    pub reachable: BTreeMap<String, bool>,
    /// Nœuds qui jugent ce logiciel trop ancien, d'après leur dernière réponse
    /// (`agilite.migration-vehicule#information`).
    #[serde(skip)]
    pub update_required: std::collections::BTreeSet<Id>,
    #[serde(skip)]
    pub counts: DispersalCounts,
}

/// Ce que le registre lit du service pour échantillonner les capacités.
pub struct ServiceView {
    pub used_bytes: HashMap<Id, u64>,
    pub undispersed: HashMap<Id, u64>,
    pub partners: Vec<(Id, u64)>,
}

impl ServiceView {
    pub fn of(s: &crate::exchange::NodeService) -> Self {
        ServiceView {
            used_bytes: s.users.iter().map(|(u, a)| (*u, a.used_bytes)).collect(),
            undispersed: s.undispersed.iter().map(|(u, v)| (*u, v.len() as u64)).collect(),
            partners: s
                .partners
                .iter()
                .map(|(p, st)| (*p, if st.quota > 0 { st.quota } else { s.partner_policy.limit(st) }))
                .collect(),
        }
    }
}

impl UsageBook {
    fn user(&mut self, u: &Id) -> &mut UserUsage {
        self.users.entry(hx(u)).or_default()
    }

    /// Appareil de `u` déjà compté.
    pub fn has_device(&self, u: &Id, peer: &[u8]) -> bool {
        self.users.get(&hx(u)).is_some_and(|x| x.devices.contains_key(&hx(peer)))
    }

    /// Octets d'une requête d'un appareil de `u` et de sa réponse.
    pub fn device(&mut self, u: &Id, peer: &[u8], now: u64, up: u64, down: u64) {
        let d = self.user(u).devices.entry(hx(peer)).or_default();
        d.flow.record(now, up, down);
        d.last_at = now;
    }

    /// Latence transmise par le Connecteur dans `GetUsage.latency_ms`.
    pub fn device_latency(&mut self, u: &Id, peer: &[u8], now: u64, ms: u32) {
        if ms > 0 {
            let d = self.user(u).devices.entry(hx(peer)).or_default();
            d.latency = Latency { ms, at: now };
        }
    }

    /// Échange avec un autre Nœud : `up` vers lui, `down` depuis lui.
    /// Compté dans le total ; dans la part de `user` s'il porte sur ses
    /// fragments. Les Nœuds qui ne sont pas partenaires sont retirés à
    /// l'échantillonnage suivant.
    pub fn link(&mut self, node: &Id, user: Option<&Id>, now: u64, up: u64, down: u64) {
        let k = hx(node);
        self.partners.entry(k.clone()).or_default().flow.record(now, up, down);
        if let Some(u) = user {
            self.user(u).partners.entry(k).or_default().flow.record(now, up, down);
        }
    }

    /// Issue du dernier échange avec `node`.
    pub fn set_reachable(&mut self, node: &Id, ok: bool) {
        self.reachable.insert(hx(node), ok);
    }

    pub fn set_update_required(&mut self, node: &Id, required: bool) {
        match required {
            true => self.update_required.insert(*node),
            false => self.update_required.remove(node),
        };
    }

    /// Nœuds de secours connus à la récupération : blocs pas encore repris
    /// et tailles déclarées, par Nœud de secours.
    pub fn rescue_known(&mut self, u: &Id, now: u64, pending: &HashMap<Id, (u64, u64)>) {
        let uu = self.user(u);
        for (node, (n, declared)) in pending {
            let r = uu.rescue.entry(hx(node)).or_default();
            r.pending.set(now, *n);
            r.declared_bytes = *declared;
            if *n == 0 {
                r.fetching = false;
            }
        }
    }

    /// Récupération commencée chez `node`.
    pub fn rescue_fetching(&mut self, u: &Id, node: &Id, fetching: bool) {
        self.user(u).rescue.entry(hx(node)).or_default().fetching = fetching;
    }

    /// Bloc repris depuis `node` : `bytes` octets reçus.
    pub fn rescue_fetched(&mut self, u: &Id, node: &Id, now: u64, bytes: u64) {
        let r = self.user(u).rescue.entry(hx(node)).or_default();
        r.down.add(now, bytes);
        let left = r.pending.last().saturating_sub(1);
        r.pending.set(now, left);
    }

    /// Utilisateur détaché ou supprimé : ses séries sont effacées.
    pub fn forget_user(&mut self, u: &Id) {
        self.users.remove(&hx(u));
    }

    /// Identité changée (rotation) : les séries suivent.
    pub fn rename_user(&mut self, old: &Id, new: &Id) {
        if let Some(x) = self.users.remove(&hx(old)) {
            self.users.insert(hx(new), x);
        }
    }

    /// Échantillonne les capacités et applique les règles d'effacement.
    pub fn sample(&mut self, now: u64, view: &ServiceView) {
        let attached: std::collections::HashSet<String> = view.used_bytes.keys().map(|u| hx(u)).collect();
        self.users.retain(|k, _| attached.contains(k));
        let partners: HashMap<String, u64> = view.partners.iter().map(|(p, q)| (hx(p), *q)).collect();
        for (u, used) in &view.used_bytes {
            let counts = self.counts.users.get(u).cloned();
            let uu = self.user(u);
            uu.used.set(now, blocks(*used));
            if let Some((n, per)) = &counts {
                uu.dispersed.set(now, *n);
                for (p, f) in per {
                    uu.partners.entry(hx(p)).or_default().fragments.set(now, *f);
                }
                for (p, t) in uu.partners.iter_mut() {
                    if !id_of(p).is_some_and(|p| per.contains_key(&p)) {
                        t.fragments.set(now, 0);
                    }
                }
            }
            uu.partners.retain(|p, _| partners.contains_key(p));
            uu.devices.retain(|_, d| d.last_at + DEVICE_RETENTION_SECONDS > now);
            uu.rescue.retain(|_, r| r.pending.last() > 0 || !r.pending.is_zero(now) || !r.down.is_zero(now));
        }
        self.partners.retain(|p, _| partners.contains_key(p));
        self.reachable.retain(|p, _| partners.contains_key(p));
        for (p, quota) in &view.partners {
            let k = hx(p);
            let (real, fill, _) = self.counts.partners.get(p).copied().unwrap_or_default();
            let t = self.partners.entry(k).or_default();
            t.negotiated.set(now, *quota);
            t.fragments.set(now, real);
            t.padding.set(now, fill);
            t.flow.record(now, 0, 0);
        }
    }

    /// `UsageReport` de `u` pour l'appareil `peer` (`protocols.mesures-flux#getusage`).
    #[allow(clippy::too_many_arguments)]
    pub fn report(
        &mut self,
        u: &Id,
        subject: UsageSubject,
        now: u64,
        base: UsageReport,
        names: &HashMap<Id, String>,
        locate: &dyn Fn(&str) -> String,
    ) -> Result<UsageReport, Refusal> {
        let counts = self.counts.clone();
        let reachable = self.reachable.clone();
        let uu = self.user(u);
        // Comptes de dispersion les plus récents, sans attendre l'échantillon.
        if let Some((n, per)) = counts.users.get(u) {
            uu.dispersed.set(now, *n);
            for (p, f) in per {
                uu.partners.entry(hx(p)).or_default().fragments.set(now, *f);
            }
        }
        if subject.wants_history() {
            if uu.last_history != 0 && now < uu.last_history + HISTORY_MIN_INTERVAL_SECONDS {
                return Err(Refusal::RateLimited);
            }
            match subject {
                UsageSubject::Partner(p) if !uu.partners.contains_key(&hx(&p)) => return Err(Refusal::NotFound),
                UsageSubject::Rescue(r) if !uu.rescue.contains_key(&hx(&r)) => return Err(Refusal::NotFound),
                _ => {}
            }
            uu.last_history = now;
        }
        let mut r = base;
        r.dispersed_blocks = uu.dispersed.last();
        if subject == UsageSubject::Host {
            r.used_history = Some(UsageSeries::from(&uu.used.at(now)));
            r.dispersed_history = Some(UsageSeries::from(&uu.dispersed.at(now)));
        }
        for (k, t) in &uu.partners {
            let Some(p) = id_of(k) else { continue };
            let full = subject == UsageSubject::Partner(p);
            let lat = counts.partners.get(&p).map_or(0, |x| x.2);
            r.partners.push(PartnerUsage {
                node_id: p,
                name: names.get(&p).cloned().unwrap_or_default(),
                country: counts.partner_ips.get(&p).map(|ip| locate(ip)).unwrap_or_default(),
                reachable: reachable.get(k).copied().unwrap_or(true),
                latency_ms: lat,
                rate_up: t.flow.rate_up.get(now),
                rate_down: t.flow.rate_down.get(now),
                up_24h: t.flow.up.total(now),
                down_24h: t.flow.down.total(now),
                fragments: t.fragments.last(),
                fragments_history: full.then(|| UsageSeries::from(&t.fragments.at(now))),
                up_history: full.then(|| UsageSeries::from(&t.flow.up.at(now))),
                down_history: full.then(|| UsageSeries::from(&t.flow.down.at(now))),
            });
        }
        for (k, t) in &uu.rescue {
            let Some(n) = id_of(k) else { continue };
            let full = subject == UsageSubject::Rescue(n);
            r.rescue.push(RescueUsage {
                node_id: n,
                fetching: t.fetching,
                pending_blocks: t.pending.last(),
                down_24h: t.down.total(now),
                pending_history: full.then(|| UsageSeries::from(&t.pending.at(now))),
                down_history: full.then(|| UsageSeries::from(&t.down.at(now))),
            });
        }
        Ok(r)
    }

    // ------------------------------------------------------- persistance

    pub fn path(data_dir: &Path) -> PathBuf {
        data_dir.join("usage.json")
    }

    /// Lit le registre ; absent ou illisible : registre vide (les mesures
    /// ne sont pas un état du protocole).
    pub fn load(data_dir: &Path) -> Self {
        std::fs::read(Self::path(data_dir))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Écrit le registre (fichier temporaire puis renommage).
    pub fn save(&self, data_dir: &Path) -> std::io::Result<()> {
        let p = Self::path(data_dir);
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(tmp, p)
    }

    // ------------------------------------------------------ tableau de bord

    /// Vue du tableau de bord du Nœud : total, ou part d'un Utilisateur.
    pub fn dashboard(&self, now: u64, user: Option<&Id>, view: &DashboardContext<'_>) -> serde_json::Value {
        use serde_json::json;
        let series = |s: &Series| json!({ "end_at": s.at(now).end_at, "values": s.at(now).values });
        let flow = |f: &Flow| {
            json!({
                "rate_up": f.rate_up.get(now), "rate_down": f.rate_down.get(now),
                "up_24h": f.up.total(now), "down_24h": f.down.total(now),
                "up": series(&f.up), "down": series(&f.down),
            })
        };
        let partner_meta = |k: &str| {
            let p = id_of(k).unwrap_or([0; 32]);
            let (_, _, lat) = self.counts.partners.get(&p).copied().unwrap_or_default();
            json!({
                "node_id": k,
                "name": view.names.get(&p).cloned().unwrap_or_default(),
                "fingerprint": s3m_protocol::pseudo::fingerprint(&p),
                "country": self.counts.partner_ips.get(&p).map(|ip| (view.locate)(ip)).unwrap_or_default(),
                "reachable": self.reachable.get(k).copied().unwrap_or(true),
                "latency_ms": lat,
            })
        };
        let devices = |uk: &str, uu: &UserUsage| -> Vec<serde_json::Value> {
            uu.devices
                .iter()
                .map(|(peer, d)| {
                    let (ip, country) = view.device_ip.get(&(uk.to_string(), peer.clone())).cloned().unwrap_or_default();
                    json!({
                        "user": uk, "label": view.labels.get(uk).cloned().unwrap_or_default(),
                        "user_fingerprint": fp_of(uk), "peer": peer,
                        "fingerprint": hex::decode(peer).map(|p| s3m_protocol::pseudo::fingerprint(&p)).unwrap_or_default(),
                        "ip": ip, "country": country,
                        "latency_ms": d.latency.ms, "last_at": d.last_at, "flow": flow(&d.flow),
                    })
                })
                .collect()
        };
        let users = self.users.keys().map(|k| json!({ "id": k, "label": view.labels.get(k).cloned().unwrap_or_default(), "fingerprint": fp_of(k) })).collect::<Vec<_>>();
        match user {
            Some(u) => {
                let k = hx(u);
                let Some(uu) = self.users.get(&k) else {
                    return json!({ "users": users, "user": k, "found": false });
                };
                let partners: Vec<_> = uu
                    .partners
                    .iter()
                    .map(|(p, t)| {
                        let mut m = partner_meta(p);
                        m["fragments"] = json!(t.fragments.last());
                        m["fragments_history"] = series(&t.fragments);
                        m["flow"] = flow(&t.flow);
                        // Valeurs du Nœud entier, marquées comme telles à l'écran.
                        if let Some(n) = self.partners.get(p) {
                            m["node_total"] = json!({
                                "negotiated": n.negotiated.last(),
                                "fragments": n.fragments.last(),
                                "padding": n.padding.last(),
                            });
                        }
                        m
                    })
                    .collect();
                let rescue: Vec<_> = uu
                    .rescue
                    .iter()
                    .map(|(n, r)| json!({
                        "node_id": n, "fingerprint": fp_of(n), "fetching": r.fetching, "pending_blocks": r.pending.last(),
                        "declared_bytes": r.declared_bytes, "down_24h": r.down.total(now),
                        "pending": series(&r.pending), "down": series(&r.down),
                    }))
                    .collect();
                json!({
                    "users": users, "user": k, "found": true,
                    "host": {
                        "used_blocks": uu.used.last(),
                        "quota_blocks": view.quota_blocks.get(u).copied().unwrap_or(0),
                        "dispersed_blocks": uu.dispersed.last(),
                        "undispersed_blocks": view.undispersed.get(u).copied().unwrap_or(0),
                        "migration": view.migration.get(u).copied().unwrap_or("none"),
                        "used": series(&uu.used), "dispersed": series(&uu.dispersed),
                    },
                    "devices": devices(&k, uu),
                    "partners": partners,
                    "rescue": rescue,
                })
            }
            None => {
                let used = Series::sum(Kind::Capacity, now, self.users.values().map(|u| &u.used));
                let dispersed = Series::sum(Kind::Capacity, now, self.users.values().map(|u| &u.dispersed));
                let partners: Vec<_> = self
                    .partners
                    .iter()
                    .map(|(p, t)| {
                        let mut m = partner_meta(p);
                        m["fragments"] = json!(t.fragments.last());
                        m["negotiated"] = json!(t.negotiated.last());
                        m["padding"] = json!(t.padding.last());
                        m["fragments_history"] = series(&t.fragments);
                        m["negotiated_history"] = series(&t.negotiated);
                        m["padding_history"] = series(&t.padding);
                        m["flow"] = flow(&t.flow);
                        m
                    })
                    .collect();
                let mut devs = Vec::new();
                for (k, uu) in &self.users {
                    devs.extend(devices(k, uu));
                }
                let mut rescue: BTreeMap<String, (u64, u64, u64, bool)> = BTreeMap::new();
                for uu in self.users.values() {
                    for (n, r) in &uu.rescue {
                        let e = rescue.entry(n.clone()).or_default();
                        e.0 += r.pending.last();
                        e.1 += r.declared_bytes;
                        e.2 += r.down.total(now);
                        e.3 |= r.fetching;
                    }
                }
                let rescue: Vec<_> = rescue
                    .into_iter()
                    .map(|(n, (p, d, down, f))| json!({ "node_id": n, "fingerprint": fp_of(&n), "pending_blocks": p, "declared_bytes": d, "down_24h": down, "fetching": f }))
                    .collect();
                json!({
                    "users": users, "user": null,
                    "host": {
                        "used_blocks": used.last(),
                        "quota_blocks": view.users_room_blocks,
                        "dispersed_blocks": dispersed.last(),
                        "undispersed_blocks": view.undispersed.values().sum::<u64>(),
                        "used": series(&used), "dispersed": series(&dispersed),
                    },
                    "devices": devs,
                    "partners": partners,
                    "rescue": rescue,
                })
            }
        }
    }
}

/// Données du service utiles au tableau de bord.
pub struct DashboardContext<'a> {
    pub names: HashMap<Id, String>,
    pub labels: HashMap<String, String>,
    pub locate: &'a dyn Fn(&str) -> String,
    /// `(utilisateur hex, PeerId hex)` → (IP, pays).
    pub device_ip: HashMap<(String, String), (String, String)>,
    pub quota_blocks: HashMap<Id, u64>,
    pub undispersed: HashMap<Id, u64>,
    pub migration: HashMap<Id, &'static str>,
    /// Part des volumes consacrée aux Utilisateurs (blocs).
    pub users_room_blocks: u64,
}

// ------------------------------------------------------------- attribution

tokio::task_local! {
    static ATTRIBUTED: Id;
}

/// Exécute `f` en attribuant à `user` les échanges avec les partenaires
/// qu'il déclenche (fragments de ses stripes).
pub async fn attribute<F: std::future::Future>(user: Id, f: F) -> F::Output {
    ATTRIBUTED.scope(user, f).await
}

/// Utilisateur auquel la tâche courante attribue ses échanges.
pub fn attributed() -> Option<Id> {
    ATTRIBUTED.try_with(|u| *u).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use s3m_protocol::usage::{SLOTS, SLOT_SECONDS};

    fn view(users: &[(Id, u64)], partners: &[(Id, u64)]) -> ServiceView {
        ServiceView {
            used_bytes: users.iter().copied().collect(),
            undispersed: HashMap::new(),
            partners: partners.to_vec(),
        }
    }

    fn base() -> UsageReport {
        UsageReport::default()
    }

    const U: Id = [1; 32];
    const V: Id = [2; 32];
    const P: Id = [9; 32];

    #[test]
    fn partner_bytes_go_to_total_and_only_to_the_attributed_user() {
        let mut b = UsageBook::default();
        b.link(&P, Some(&U), 1_000, 65_600, 40);
        b.link(&P, None, 1_000, 100, 0); // remplissage : total seulement
        b.sample(1_000, &view(&[(U, 0), (V, 0)], &[(P, 10)]));
        assert_eq!(b.partners[&hx(&P)].flow.up.total(1_000), 65_700);
        assert_eq!(b.users[&hx(&U)].partners[&hx(&P)].flow.up.total(1_000), 65_600);
        assert!(!b.users[&hx(&V)].partners.contains_key(&hx(&P)));
    }

    #[test]
    fn report_never_carries_negotiated_capacity_or_padding() {
        let mut b = UsageBook::default();
        b.counts.users.insert(U, (6, HashMap::from([(P, 6)])));
        b.counts.partners.insert(P, (100, 50, 30));
        b.sample(1_000, &view(&[(U, 3 * BLOCK_BYTES + 1)], &[(P, 1_000)]));
        let r = b.report(&U, UsageSubject::Current, 1_000, base(), &HashMap::new(), &|_| String::new()).unwrap();
        assert_eq!(r.dispersed_blocks, 6);
        assert_eq!(r.partners.len(), 1);
        // La part de l'Utilisateur : ses 6 fragments, pas les 100 du Nœud.
        assert_eq!(r.partners[0].fragments, 6);
        assert_eq!(r.partners[0].latency_ms, 30);
        assert!(r.partners[0].fragments_history.is_none());
        assert_eq!(b.users[&hx(&U)].used.last(), 4);
    }

    #[test]
    fn history_is_for_one_subject_and_rate_limited() {
        let mut b = UsageBook::default();
        b.counts.users.insert(U, (1, HashMap::from([(P, 1)])));
        b.sample(1_000, &view(&[(U, 0)], &[(P, 10)]));
        let names = HashMap::new();
        let loc = |_: &str| String::new();
        let r = b.report(&U, UsageSubject::Partner(P), 1_000, base(), &names, &loc).unwrap();
        assert_eq!(r.partners[0].fragments_history.as_ref().unwrap().values.len(), SLOTS);
        assert!(r.used_history.is_none());
        assert_eq!(
            b.report(&U, UsageSubject::Host, 1_004, base(), &names, &loc),
            Err(Refusal::RateLimited)
        );
        // Les valeurs actuelles restent servies.
        assert!(b.report(&U, UsageSubject::Current, 1_004, base(), &names, &loc).is_ok());
        let r = b.report(&U, UsageSubject::Host, 1_005, base(), &names, &loc).unwrap();
        assert!(r.used_history.is_some());
        assert_eq!(
            b.report(&U, UsageSubject::Rescue([7; 32]), 1_100, base(), &names, &loc),
            Err(Refusal::NotFound)
        );
    }

    #[test]
    fn erasure_rules() {
        let mut b = UsageBook::default();
        b.device(&U, b"dev", 1_000, 10, 20);
        b.link(&P, Some(&U), 1_000, 1, 1);
        b.rescue_known(&U, 1_000, &HashMap::from([([7; 32], (0, 0))]));
        b.sample(1_000, &view(&[(U, 0)], &[(P, 1)]));
        assert_eq!(b.users[&hx(&U)].devices.len(), 1);
        // Appareil : 24 h sans requête.
        b.sample(1_000 + DEVICE_RETENTION_SECONDS, &view(&[(U, 0)], &[(P, 1)]));
        assert!(b.users[&hx(&U)].devices.is_empty());
        // Nœud de secours sans bloc non repris et sans activité : effacé.
        assert!(b.users[&hx(&U)].rescue.is_empty());
        // Fin du partenariat.
        b.sample(1_000 + DEVICE_RETENTION_SECONDS, &view(&[(U, 0)], &[]));
        assert!(b.partners.is_empty() && b.users[&hx(&U)].partners.is_empty());
        // Utilisateur détaché.
        b.sample(1_000 + DEVICE_RETENTION_SECONDS, &view(&[], &[]));
        assert!(b.users.is_empty());
    }

    #[test]
    fn rescue_fetch_counts_down_and_pending() {
        let mut b = UsageBook::default();
        let r = [7; 32];
        b.rescue_known(&U, 1_000, &HashMap::from([(r, (2, 2 * BLOCK_BYTES))]));
        b.rescue_fetching(&U, &r, true);
        b.rescue_fetched(&U, &r, 1_000, BLOCK_BYTES);
        let rep = b.report(&U, UsageSubject::Current, 1_000, base(), &HashMap::new(), &|_| String::new()).unwrap();
        assert_eq!(rep.rescue.len(), 1);
        assert!(rep.rescue[0].fetching);
        assert_eq!(rep.rescue[0].pending_blocks, 1);
        assert_eq!(rep.rescue[0].down_24h, BLOCK_BYTES);
    }

    /// `deploiement.packaging#flux` : Utilisateurs et appareils portent leur
    /// empreinte, celle que l'Utilisateur lit dans « Mes appareils ».
    #[test]
    fn dashboard_names_users_and_devices_by_fingerprint() {
        use s3m_protocol::pseudo::fingerprint;
        let mut b = UsageBook::default();
        b.device(&U, b"dev", 1_000, 1, 2);
        let ctx = DashboardContext {
            names: HashMap::new(),
            labels: HashMap::from([(hx(&U), "Alice".to_string())]),
            locate: &|_| String::new(),
            device_ip: HashMap::new(),
            quota_blocks: HashMap::new(),
            undispersed: HashMap::new(),
            migration: HashMap::new(),
            users_room_blocks: 0,
        };
        for user in [None, Some(&U)] {
            let v = b.dashboard(1_000, user, &ctx);
            assert_eq!(v["users"][0]["fingerprint"], fingerprint(&U));
            assert_eq!(v["devices"][0]["label"], "Alice");
            assert_eq!(v["devices"][0]["user_fingerprint"], fingerprint(&U));
            assert_eq!(v["devices"][0]["fingerprint"], fingerprint(b"dev"));
        }
    }

    #[test]
    fn book_survives_save_and_load() {
        let dir = std::env::temp_dir().join(format!("s3m-usage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut b = UsageBook::default();
        b.device(&U, b"dev", 1_000, 10, 20);
        b.save(&dir).unwrap();
        let c = UsageBook::load(&dir);
        assert_eq!(c.users[&hx(&U)].devices[&hx(b"dev")].flow.down.total(1_000 + SLOT_SECONDS), 20);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn dispersal_state_feeds_dispersed_and_partner_fragments() {
        use crate::dispersal_engine::{StripeRec, UserDispersal};
        let mut st = DispersalState::default();
        let rec = StripeRec {
            id: "00".into(),
            data: vec![],
            padding: vec![],
            parity: (0..3).map(|i| (4 + i, "ab".into(), hx(&P))).collect(),
            salt: None,
        };
        st.users.insert(hx(&U), UserDispersal { stripes: vec![rec.clone(), rec], ..Default::default() });
        let mut b = UsageBook { counts: DispersalCounts::of(&st), ..Default::default() };
        b.sample(1_000, &view(&[(U, 8 * BLOCK_BYTES)], &[(P, 100)]));
        let r = b.report(&U, UsageSubject::Current, 1_000, base(), &HashMap::new(), &|_| String::new()).unwrap();
        assert_eq!(r.dispersed_blocks, 6);
        assert_eq!(r.partners[0].fragments, 6);
    }

    #[tokio::test]
    async fn attribution_is_scoped_to_the_task() {
        assert_eq!(attributed(), None);
        let got = attribute(U, async { attributed() }).await;
        assert_eq!(got, Some(U));
    }
}
