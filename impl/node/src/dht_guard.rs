//! Place de l'annuaire tenu pour les autres — id `network.dht-directory`.
//! Réf. spec : docs/01-network-dht/dht-directory.md#place.
//!
//! Une entrée valide ne coûte presque rien à fabriquer quand son type n'exige
//! pas de preuve VDF. Sans partage de la place, une seule machine remplirait
//! l'annuaire d'un Nœud, et les entrées des autres seraient refusées. Quand la
//! place manque, c'est l'origine qui en occupe le plus qui cède la sienne.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

use libp2p::kad::store::{MemoryStore, MemoryStoreConfig, RecordStore};
use libp2p::kad::{KBucketDistance, KBucketKey, RecordKey};
use libp2p::PeerId;
use s3m_protocol::dht::{inspect_envelope, EntryKind};

use crate::dht_directory::PROVIDER_TTL;

/// Place comptée au moins pour une entrée : borne aussi leur nombre.
pub const UNIT: usize = 8 * 1024;
/// Place des entrées reçues : une part pour celles qui portent une preuve VDF
/// (Nœud, Utilisateur), une autre, égale, pour les types gratuits.
pub const BUDGET: usize = 4096 * UNIT;
/// Déclarations de fournisseur (clés distinctes) par origine, et origines.
pub const PROVIDED_PER_SOURCE: usize = 32;
/// Idem pour une origine commune à beaucoup de monde ([`SHARED`]).
pub const PROVIDED_PER_SHARED: usize = 1024;
pub const PROVIDER_SOURCES: usize = 1024;
/// Origine des entrées publiées par ce Nœud : jamais refusées ni retirées.
const OWN: &str = "moi";
/// Début d'une origine qui peut cacher beaucoup de monde : adresse inconnue
/// (pair relayé) ou privée (Nœud en conteneur, traduction d'adresses).
const SHARED: char = '~';

/// Origine d'une entrée : la box de qui l'a remise. Une identité réseau est
/// gratuite, une adresse l'est moins.
pub fn source_of(ip: Option<IpAddr>) -> String {
    let Some(ip) = ip.map(|i| i.to_canonical()) else { return SHARED.into() };
    let home = s3m_protocol::network::home_of(&ip);
    if s3m_protocol::network::is_public_ip(&ip) { home } else { format!("{SHARED}{home}") }
}

/// Origine commune à beaucoup de monde ?
pub fn is_shared(source: &str) -> bool {
    source.starts_with(SHARED)
}

/// Stockage sans limite propre : [`Guard`] tient les comptes.
pub fn open_store(id: PeerId) -> MemoryStore {
    MemoryStore::with_config(
        id,
        MemoryStoreConfig { max_records: usize::MAX, max_provided_keys: usize::MAX, ..Default::default() },
    )
}

struct Held {
    source: String,
    /// Type à preuve VDF.
    proven: bool,
    weight: usize,
}

pub struct Guard {
    local: KBucketKey<PeerId>,
    held: HashMap<RecordKey, Held>,
    provided: HashMap<String, HashMap<RecordKey, Instant>>,
    budget: usize,
    /// L'annuaire a changé depuis la dernière sauvegarde.
    pub(crate) changed: bool,
}

impl Guard {
    pub fn new(local: PeerId) -> Self {
        Self::with_budget(local, BUDGET)
    }

    pub fn with_budget(local: PeerId, budget: usize) -> Self {
        Self { local: local.into(), held: HashMap::new(), provided: HashMap::new(), budget, changed: false }
    }

    fn distance(&self, key: &RecordKey) -> KBucketDistance {
        self.local.distance(&KBucketKey::from(key.clone()))
    }

    /// Entrée publiée par ce Nœud.
    pub fn own(&mut self, key: &RecordKey) {
        self.changed = true;
        self.held.insert(key.clone(), Held { source: OWN.into(), proven: true, weight: 0 });
    }

    /// Entrée relue sur disque, avec l'origine notée à sa réception.
    pub(crate) fn restored(&mut self, key: &RecordKey, value: &[u8], source: String) {
        let Ok(s) = inspect_envelope(value) else { return };
        self.held.insert(key.clone(), Held { source, proven: proven(s.kind), weight: value.len().max(UNIT) });
    }

    pub(crate) fn source(&self, key: &RecordKey) -> &str {
        self.held.get(key).map_or("", |h| &h.source)
    }

    /// Place faite pour une entrée déjà vérifiée, remise par `source` ;
    /// `false` : refusée. Une entrée remplacée garde sa première origine :
    /// renvoyer celle d'un autre ne la fait pas changer de compte.
    pub fn admit(&mut self, store: &mut MemoryStore, key: &RecordKey, value: &[u8], source: &str) -> bool {
        let Ok(s) = inspect_envelope(value) else { return false };
        let (proven, weight) = (proven(s.kind), value.len().max(UNIT));
        let source = self.held.get(key).map_or(source, |h| &h.source).to_string();
        if source == OWN {
            self.changed = true;
            return true;
        }
        let mut purged = false;
        loop {
            let mut used: HashMap<&str, usize> = HashMap::from([(source.as_str(), weight)]);
            for h in self.held.iter().filter(|(k, h)| h.proven == proven && h.source != OWN && *k != key).map(|(_, h)| h) {
                *used.entry(&h.source).or_default() += h.weight;
            }
            if used.values().sum::<usize>() <= self.budget {
                break;
            }
            // Entrées échues, que le stockage a déjà retirées.
            if !std::mem::replace(&mut purged, true) {
                self.held.retain(|k, _| store.get(k).is_some());
                continue;
            }
            // À égalité, celle qui demande la place.
            let Some(heaviest) = used.iter().max_by_key(|(s, w)| (**w, **s == source)).map(|(s, _)| s.to_string()) else {
                return false;
            };
            // La plus loin de ce Nœud : la moins utile à garder ici.
            let far = self
                .held
                .iter()
                .filter(|(k, h)| h.proven == proven && h.source == heaviest && *k != key)
                .map(|(k, _)| (self.distance(k), k.clone()))
                .max_by_key(|(d, _)| *d);
            match far {
                Some((d, k)) if heaviest != source || d > self.distance(key) => {
                    store.remove(&k);
                    self.held.remove(&k);
                }
                _ => return false,
            }
        }
        self.held.insert(key.clone(), Held { source, proven, weight });
        self.changed = true;
        true
    }

    /// Une déclaration de fournisseur de `source` peut-elle être gardée ?
    pub fn admit_provider(&mut self, key: &RecordKey, source: &str, now: Instant) -> bool {
        let live = |at: &mut Instant| now.saturating_duration_since(*at) < PROVIDER_TTL;
        if !self.provided.contains_key(source) && self.provided.len() >= PROVIDER_SOURCES {
            self.provided.retain(|_, m| {
                m.retain(|_, at| live(at));
                !m.is_empty()
            });
            if self.provided.len() >= PROVIDER_SOURCES {
                return false;
            }
        }
        let m = self.provided.entry(source.to_string()).or_default();
        m.retain(|_, at| live(at));
        let most = if is_shared(source) { PROVIDED_PER_SHARED } else { PROVIDED_PER_SOURCE };
        if !m.contains_key(key) && m.len() >= most {
            return false;
        }
        m.insert(key.clone(), now);
        true
    }
}

fn proven(k: EntryKind) -> bool {
    matches!(k, EntryKind::Node | EntryKind::User)
}
