//! Espace de secours — id `protocols.espace-secours`, partie `node`
//! (Phase 4). Réf. spec : docs/04-protocols/espace-secours.md.
//!
//! - **En tant que partenaire de secours** : un Nœud accepte des dépôts
//!   d'urgence de tiers dans la limite de
//!   `E_secours = taux × volume total` (1 % par défaut,
//!   `#dimensionnement`), du plafond par déposant (1 Gio par défaut) et de
//!   la place libre sur ses volumes ; une identité VDF ne tient qu'une clé
//!   de secours à la fois ; libération signée, sans rejeu ; purge des
//!   dépôts oubliés après 15 552 000 s.
//! - **Au retour du Nœud hébergeur** : il recalcule `emergency_dht_key` pour
//!   chaque Utilisateur rattaché, récupère les blocs et les intègre par
//!   timestamp croissant dans la limite du quota (même règle que
//!   `protocols.quota-sync`), puis calcule et disperse la parité.

use std::collections::BTreeMap;

use s3m_protocol::dht::emergency_dht_key;
use serde::{Deserialize, Serialize};

use crate::quota_sync::{integrate, Integration, PendingWrite};

/// Durée de conservation d'un dépôt jamais libéré (6 mois).
pub const DEPOSIT_RETENTION_S: u64 = 15_552_000;
const GIB: u64 = 1 << 30;

/// Taux de réserve par défaut, en dix-millièmes du volume total (1 %).
pub const DEFAULT_RATE_BP: u16 = 100;
/// Taux maximal (10 %).
pub const MAX_RATE_BP: u16 = 1000;
/// Pas de réglage du taux (0,1 %).
pub const RATE_STEP_BP: u16 = 10;

/// Erreurs d'admission.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReservationError {
    #[error("espace réservé au secours épuisé")]
    NoSpace,
    #[error("plafond du déposant atteint")]
    DepositorCap,
    #[error("place libre insuffisante sur les volumes")]
    DiskFull,
    #[error("identité VDF déjà liée à une autre clé de secours")]
    IdentityInUse,
}

/// Taux refusé (hors de 0 à 10 %, ou pas un multiple de 0,1 %).
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("taux de réserve invalide : de 0 à 10 %, par pas de 0,1 %")]
pub struct InvalidRate;

/// Dépôt d'un Utilisateur en détresse, identifié par sa clé de secours.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Depositor {
    pub bytes: u64,
    /// `sig_pub_user` (hex) de l'identité VDF qui a déposé.
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub last_deposit: u64,
    /// Dernier `timestamp` de libération appliqué.
    #[serde(default)]
    pub last_release: u64,
}

fn default_rate() -> u16 {
    DEFAULT_RATE_BP
}
fn default_per_depositor() -> u64 {
    GIB
}

/// Réserve d'accueil pour tiers en détresse
/// (`protocols.espace-secours#dimensionnement`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmergencyReserve {
    /// Taux de réserve en dix-millièmes du volume total (100 = 1 %).
    #[serde(default = "default_rate")]
    pub rate_bp: u16,
    /// `E_secours = rate_bp × volume total / 10 000` (calculé).
    #[serde(default)]
    pub reserved_bytes: u64,
    /// Plafond par déposant (`Q_max / n_secours` par défaut).
    #[serde(default = "default_per_depositor")]
    pub per_depositor_bytes: u64,
    /// Volume total du Nœud (somme des capacités des volumes actifs).
    #[serde(default)]
    pub capacity_bytes: u64,
    /// Ancien `U_backup` (avant le 2026-12-10), lu une fois pour la reprise.
    #[serde(default, skip_serializing)]
    max_users: Option<u32>,
    /// Par `emergency_pub` (hex).
    #[serde(default)]
    depositors: BTreeMap<String, Depositor>,
}

impl Default for EmergencyReserve {
    /// Valeurs par défaut : 1 % du volume total, 1 Gio par déposant.
    fn default() -> Self {
        Self {
            rate_bp: DEFAULT_RATE_BP,
            reserved_bytes: 0,
            per_depositor_bytes: GIB,
            capacity_bytes: 0,
            max_users: None,
            depositors: BTreeMap::new(),
        }
    }
}

impl EmergencyReserve {
    /// Réserve de taille fixe (sans volume connu), plafond par déposant
    /// `per_depositor_bytes`.
    pub fn new(reserved_bytes: u64, per_depositor_bytes: u64) -> Self {
        Self {
            reserved_bytes,
            per_depositor_bytes,
            ..Self::default()
        }
    }

    /// Réserve au taux `rate_bp` d'un volume total `capacity_bytes`.
    pub fn with_rate(rate_bp: u16, capacity_bytes: u64) -> Self {
        let mut r = Self {
            rate_bp,
            ..Self::default()
        };
        r.set_capacity(capacity_bytes);
        r
    }

    /// `E_secours` pour un taux et un volume total.
    pub fn reserve_for(rate_bp: u16, capacity_bytes: u64) -> u64 {
        (u128::from(capacity_bytes) * u128::from(rate_bp) / 10_000) as u64
    }

    /// Nouveau volume total : `E_secours` recalculé.
    pub fn set_capacity(&mut self, capacity_bytes: u64) {
        self.capacity_bytes = capacity_bytes;
        self.reserved_bytes = Self::reserve_for(self.rate_bp, capacity_bytes);
    }

    /// Change le taux et le plafond par déposant (les dépôts en place sont
    /// conservés, même au-delà de la nouvelle réserve).
    pub fn set_limits(&mut self, rate_bp: u16, per_depositor_bytes: u64) -> Result<(), InvalidRate> {
        if rate_bp > MAX_RATE_BP || !rate_bp.is_multiple_of(RATE_STEP_BP) {
            return Err(InvalidRate);
        }
        self.rate_bp = rate_bp;
        self.per_depositor_bytes = per_depositor_bytes;
        self.set_capacity(self.capacity_bytes);
        Ok(())
    }

    /// Reprise d'une réserve enregistrée avant le 2026-12-10 : « 0
    /// utilisateur accueilli » devient un taux de 0 %.
    pub fn migrate_legacy(&mut self) {
        if self.max_users.take() == Some(0) {
            self.rate_bp = 0;
            self.set_capacity(self.capacity_bytes);
        }
    }

    /// Espace occupé au-delà de la réserve (taux abaissé) : aucun nouveau
    /// dépôt tant que c'est le cas.
    pub fn over_reserve(&self) -> bool {
        self.used_bytes() > self.reserved_bytes
    }

    /// Accepte un dépôt de `bytes` pour l'Utilisateur `user` (identifié par
    /// sa clé de secours, jamais par un Connecteur), `free_bytes` étant la
    /// place encore libre sur les volumes.
    pub fn accept(&mut self, user: [u8; 32], bytes: u64, free_bytes: u64) -> Result<(), ReservationError> {
        if self.used_bytes().saturating_add(bytes) > self.reserved_bytes {
            return Err(ReservationError::NoSpace);
        }
        let k = hex::encode(user);
        let held = self.depositors.get(&k).map_or(0, |d| d.bytes);
        if held.saturating_add(bytes) > self.per_depositor_bytes {
            return Err(ReservationError::DepositorCap);
        }
        if bytes > free_bytes {
            return Err(ReservationError::DiskFull);
        }
        self.depositors.entry(k).or_default().bytes += bytes;
        Ok(())
    }

    /// Dépôt par l'identité VDF `identity` : une seule clé de secours par
    /// identité tant qu'elle a des blocs.
    pub fn admit(
        &mut self,
        user: [u8; 32],
        identity: &[u8; 32],
        bytes: u64,
        free_bytes: u64,
        now: u64,
    ) -> Result<(), ReservationError> {
        let (k, id) = (hex::encode(user), hex::encode(identity));
        if self
            .depositors
            .iter()
            .any(|(o, d)| *o != k && d.identity == id && d.bytes > 0)
        {
            return Err(ReservationError::IdentityInUse);
        }
        self.accept(user, bytes, free_bytes)?;
        let d = self.depositors.get_mut(&k).expect("accepté");
        d.identity = id;
        d.last_deposit = now;
        Ok(())
    }

    /// Annule ou libère `bytes` du dépôt de `user`.
    pub fn freed(&mut self, user: &[u8; 32], bytes: u64) {
        let k = hex::encode(user);
        if let Some(d) = self.depositors.get_mut(&k) {
            d.bytes = d.bytes.saturating_sub(bytes);
            if d.bytes == 0 {
                self.depositors.remove(&k);
            }
        }
    }

    /// Libération signée de `timestamp` : refusée si elle n'est pas plus
    /// récente que la dernière appliquée.
    pub fn check_release(&mut self, user: &[u8; 32], timestamp: u64) -> bool {
        match self.depositors.get_mut(&hex::encode(user)) {
            Some(d) if timestamp <= d.last_release => false,
            Some(d) => {
                d.last_release = timestamp;
                true
            }
            None => true,
        }
    }

    /// Libération complète (purge).
    pub fn release(&mut self, user: &[u8; 32]) {
        self.depositors.remove(&hex::encode(user));
    }

    /// Dépôts sans nouvelle depuis `DEPOSIT_RETENTION_S`.
    pub fn expired(&self, now: u64) -> Vec<[u8; 32]> {
        self.depositors
            .iter()
            .filter(|(_, d)| d.last_deposit + DEPOSIT_RETENTION_S <= now)
            .filter_map(|(k, _)| hex::decode(k).ok()?.try_into().ok())
            .collect()
    }

    /// Recale l'occupation sur le stockage (`(déposant, octets)`) au
    /// démarrage.
    pub fn rebuild(&mut self, stored: &[([u8; 32], u64)], now: u64) {
        self.depositors
            .retain(|k, _| stored.iter().any(|(u, b)| hex::encode(u) == *k && *b > 0));
        for (u, b) in stored.iter().filter(|(_, b)| *b > 0) {
            let d = self.depositors.entry(hex::encode(u)).or_default();
            d.bytes = *b;
            if d.last_deposit == 0 {
                d.last_deposit = now;
            }
        }
    }

    pub fn users(&self) -> usize {
        self.depositors.len()
    }

    pub fn used_bytes(&self) -> u64 {
        self.depositors.values().map(|d| d.bytes).sum()
    }

    /// Déposants (clé de secours hex, dépôt).
    pub fn depositors(&self) -> impl Iterator<Item = (&String, &Depositor)> {
        self.depositors.iter()
    }
}

/// Clés DHT à consulter au retour : une par Utilisateur rattaché, dérivée
/// de son `K_attach`.
pub fn emergency_keys(attached_k_attach: &[[u8; 32]]) -> Vec<[u8; 32]> {
    attached_k_attach.iter().map(emergency_dht_key).collect()
}

/// Tour d'intégration au retour, la boucle tournant toutes les 30 s : au
/// premier tour, sauf restauration à faire, puis toutes les 5 minutes.
pub fn return_due(tick: u64, restoring: bool) -> bool {
    tick.is_multiple_of(10) || (tick == 1 && !restoring)
}

/// Intégration au retour : blocs de secours par timestamp croissant,
/// jusqu'au quota libre de l'Utilisateur.
pub fn integrate_emergency(
    writes: Vec<PendingWrite>,
    free_blocks: u64,
    already_stored: &dyn Fn(&[u8; 32]) -> bool,
) -> Integration {
    integrate(writes, free_blocks, already_stored)
}

/// Bilan d'un tour d'intégration au retour.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ReturnReport {
    /// Entrées de secours trouvées à intégrer.
    pub entries: usize,
    pub integrated: u64,
    /// Blocs refusés faute de quota.
    pub over_quota: u64,
    /// Blocs introuvables chez les partenaires (nouvel essai plus tard).
    pub missing: u64,
}

async fn emergency_block(
    fabric: &crate::dispersal_engine::NetFabric,
    m: &s3m_protocol::emergency::Manifest,
    partner: &[u8; 32],
    depositor: &[u8; 32],
    hash: &[u8; 32],
) -> Option<Vec<u8>> {
    use s3m_protocol::exchange::{Body, Request, Response};
    let mut addrs: Vec<String> = m
        .partners
        .iter()
        .filter(|p| p.node_id == *partner)
        .filter_map(|p| crate::partnering::multiaddr(partner, &p.ip, p.port))
        .collect();
    if let Some(env) = fabric.dht.get(partner.to_vec()).await.ok().flatten() {
        addrs.extend(crate::exchange::entry_multiaddrs(partner, &env));
    }
    for a in addrs {
        let Ok(addr) = a.parse() else { continue };
        let req = Request {
            credential: None,
            body: Body::EmergencyGet {
                emergency_pub: depositor.to_vec(),
                hash: hash.to_vec(),
            },
        };
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            fabric.server.request(addr, req),
        )
        .await;
        if let Ok(Ok(Response::BlockData(d))) = r {
            if s3m_core::symmetric_suite::hash_sha256(&d) == *hash {
                return Some(d);
            }
        }
    }
    None
}

/// Au retour : pour chaque Utilisateur rattaché, lit son entrée de secours
/// dans la DHT et intègre les blocs déposés, dans la limite de son quota
/// et dans l'ordre des dépôts. `seen` : dernière séquence entièrement
/// traitée par Utilisateur.
pub async fn integrate_returns(
    fabric: &crate::dispersal_engine::NetFabric,
    seen: &mut std::collections::HashMap<[u8; 32], u64>,
) -> ReturnReport {
    use s3m_protocol::emergency::{emergency_keys as keys_of, open_emergency_entry};
    let (priv_node, users): (_, Vec<_>) = {
        let s = fabric.service.lock().unwrap();
        (
            s.priv_node(),
            s.users
                .iter()
                .map(|(u, a)| (*u, a.salt.clone(), a.root))
                .collect(),
        )
    };
    let mut r = ReturnReport::default();
    for (u, salt, root) in users {
        let Ok(k) = s3m_core::k_attach::derive_k_attach_as_node(&priv_node, &u, &salt) else {
            continue;
        };
        let key = emergency_dht_key(&k);
        let Some(env) = fabric.dht.get(key.to_vec()).await.ok().flatten() else {
            continue;
        };
        let (Ok((seq, m)), Ok(keys)) = (open_emergency_entry(&k, &env), keys_of(&k)) else {
            continue;
        };
        if seen.get(&u) == Some(&seq) {
            continue;
        }
        // Mesures (`protocols.mesures-flux#noeud`) : par Nœud de secours,
        // blocs pas encore repris et somme des tailles déclarées.
        let now = crate::daemon::unix_now();
        let reconcile = m.pending_root(&root).is_some();
        let book = {
            let s = fabric.service.lock().unwrap();
            let mut per: std::collections::HashMap<[u8; 32], (u64, u64)> = Default::default();
            for (h, n) in &m.blocks {
                let e = per.entry(*n).or_default();
                if reconcile && !s.store.contains(h) {
                    e.0 += 1;
                }
                e.1 += u64::from(m.sizes.get(h).copied().unwrap_or(0));
            }
            let book = s.usage.clone();
            drop(s);
            book.lock().unwrap().rescue_known(&u, now, &per);
            book
        };
        if !reconcile {
            // Déjà réconciliée ou construite sur une autre racine.
            seen.insert(u, seq);
            continue;
        }
        r.entries += 1;
        let mut complete = true;
        for (h, partner) in &m.blocks {
            if fabric.service.lock().unwrap().store.contains(h) {
                continue;
            }
            book.lock().unwrap().rescue_fetching(&u, partner, true);
            let Some(d) = emergency_block(fabric, &m, partner, &keys.sig_pub, h).await else {
                r.missing += 1;
                complete = false;
                continue;
            };
            book.lock()
                .unwrap()
                .rescue_fetched(&u, partner, crate::daemon::unix_now(), d.len() as u64);
            match fabric.service.lock().unwrap().put_user_block(&u, &d) {
                Ok(_) => r.integrated += 1,
                Err(s3m_protocol::exchange::Refusal::QuotaExceeded) => r.over_quota += 1,
                Err(_) => complete = false,
            }
        }
        if complete {
            seen.insert(u, seq);
        }
    }
    r
}
