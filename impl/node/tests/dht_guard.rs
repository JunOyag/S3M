//! Place de l'annuaire (`network.dht-directory#place`) : une machine ne peut
//! pas en chasser les autres.

use std::time::{Duration, Instant};

use libp2p::kad::store::{MemoryStore, RecordStore};
use libp2p::kad::{Record, RecordKey};
use libp2p::PeerId;
use s3m_node::dht_directory::PROVIDER_TTL;
use s3m_node::dht_guard::*;
use s3m_protocol::dht::{dispersal_deletion_envelope, lookup_key, signer_id, EntryKind};

struct Dir {
    store: MemoryStore,
    guard: Guard,
}

/// Entrée gratuite (sans preuve VDF), propre à `n`.
fn entry(n: u16) -> (RecordKey, Vec<u8>) {
    let mut seed = [7; 32];
    seed[..2].copy_from_slice(&n.to_be_bytes());
    let key = lookup_key(EntryKind::Dispersal, &signer_id(&seed)).unwrap();
    (RecordKey::new(&key), dispersal_deletion_envelope(&seed, 1_000))
}

impl Dir {
    /// Place pour `n` entrées gratuites.
    fn new(n: usize) -> Self {
        let id = PeerId::random();
        Dir { store: open_store(id), guard: Guard::with_budget(id, n * UNIT) }
    }

    fn push(&mut self, n: u16, source: &str) -> bool {
        let (k, v) = entry(n);
        let ok = self.guard.admit(&mut self.store, &k, &v, source);
        if ok {
            self.store.put(Record::new(k, v)).unwrap();
        }
        ok
    }

    fn has(&self, n: u16) -> bool {
        self.store.get(&entry(n).0).is_some()
    }
}

#[test]
fn one_machine_filling_the_directory_only_loses_its_own_place() {
    let mut d = Dir::new(10);
    for n in 0..3 {
        assert!(d.push(n, "192.0.2.1"));
    }
    for n in 100..160 {
        d.push(n, "198.51.100.9");
    }
    assert!((0..3).all(|n| d.has(n)), "entrées des autres gardées");
    assert_eq!(d.store.records().count(), 10);
    // Une autre origine trouve encore de la place.
    assert!(d.push(3, "203.0.113.5"));
    assert!((0..4).all(|n| d.has(n)));
    assert_eq!(d.store.records().count(), 10);
}

/// Renvoyer l'entrée d'un autre ne la met pas au compte de qui la renvoie.
#[test]
fn resending_an_entry_does_not_change_its_origin() {
    let mut d = Dir::new(4);
    assert!(d.push(1, "192.0.2.1"));
    assert!(d.push(1, "198.51.100.9"));
    for n in 100..130 {
        d.push(n, "198.51.100.9");
    }
    assert!(d.has(1));
}

/// Les entrées publiées par ce Nœud ne sont ni refusées ni retirées.
#[test]
fn own_entries_always_have_a_place() {
    let mut d = Dir::new(2);
    d.push(100, "198.51.100.9");
    d.push(101, "198.51.100.9");
    for n in 0..5 {
        let (k, v) = entry(n);
        d.guard.own(&k);
        d.store.put(Record::new(k, v)).unwrap();
    }
    for n in 102..120 {
        d.push(n, "198.51.100.9");
    }
    assert!((0..5).all(|n| d.has(n)));
    assert_eq!(d.store.records().count(), 7);
}

/// Une entrée échue (retirée du stockage) rend sa place.
#[test]
fn an_expired_entry_gives_its_place_back() {
    let mut d = Dir::new(2);
    assert!(d.push(1, "a") && d.push(2, "b"));
    d.store.remove(&entry(1).0);
    assert!(d.push(3, "c"));
    assert!(d.has(2) && d.has(3));
}

#[test]
fn origins_group_the_machines_of_a_home() {
    let of = |ip: &str| source_of(Some(ip.parse().unwrap()));
    assert_eq!(of("2001:db8:1:2::5"), of("2001:db8:1:2:ffff::1"));
    assert_ne!(of("2001:db8:1:2::5"), of("2001:db8:1:3::5"));
    assert_eq!(of("::ffff:192.0.2.1"), of("192.0.2.1"));
    // Inconnue ou privée : origine commune à plusieurs, jamais confondue
    // avec une adresse publique.
    assert!(source_of(None).starts_with('~') && of("172.17.0.1").starts_with('~'));
    assert!(!of("8.8.8.8").starts_with('~'));
}

#[test]
fn provider_declarations_are_limited_by_origin_and_expire() {
    let mut g = Guard::new(PeerId::random());
    let now = Instant::now();
    let key = |n: usize| RecordKey::new(&n.to_be_bytes());
    for n in 0..PROVIDED_PER_SOURCE {
        assert!(g.admit_provider(&key(n), "192.0.2.1", now));
    }
    assert!(!g.admit_provider(&key(1_000), "192.0.2.1", now));
    assert!(g.admit_provider(&key(0), "192.0.2.1", now), "renouvellement");
    assert!(g.admit_provider(&key(1_000), "192.0.2.2", now), "autre origine");
    assert!(g.admit_provider(&key(1_000), "192.0.2.1", now + PROVIDER_TTL + Duration::from_secs(1)));
}
