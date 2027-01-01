//! Entrées de l'annuaire gardées sur disque (`network.dht-directory`) : un
//! redémarrage, même de tout le réseau, ne les perd pas.

use std::time::{Duration, Instant};

use libp2p::kad::store::RecordStore;
use libp2p::kad::{Record, RecordKey};
use libp2p::PeerId;
use s3m_node::dht_directory::{load_records, save_records};
use s3m_node::dht_guard::{open_store, Guard};
use s3m_protocol::dht::{dispersal_deletion_envelope, dispersal_dht_key};

/// Entrée réelle signée par la clé de dispersion de `k_attach`.
fn entry(k_attach: u8, at: u64) -> (RecordKey, Vec<u8>) {
    let k = [k_attach; 32];
    let sig = s3m_core::k_attach::derive_sig_priv_dispersal(&k).unwrap();
    (RecordKey::new(&dispersal_dht_key(&k)), dispersal_deletion_envelope(&sig, at))
}

#[test]
fn records_survive_a_restart_until_they_expire() {
    let dir = std::env::temp_dir().join(format!("s3m-dht-records-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("dht_records.json");
    let now = 1_800_000_000;
    let id = PeerId::random();
    let (mut a, mut ga) = (open_store(id), Guard::new(id));
    let ((k1, v1), (k2, v2)) = (entry(1, now), entry(2, now));
    for (k, v, left) in [(&k1, &v1, 1_000), (&k2, &v2, 10)] {
        assert!(ga.admit(&mut a, k, v, "1.2.3.0"));
        let mut r = Record::new(k.clone(), v.clone());
        r.expires = Some(Instant::now() + Duration::from_secs(left));
        a.put(r).unwrap();
    }
    save_records(&mut a, &mut ga, &path, now);

    // Redémarrage 100 s plus tard : l'entrée échue n'est pas rechargée.
    let (mut b, mut gb) = (open_store(id), Guard::new(id));
    assert_eq!(load_records(&mut b, &mut gb, &path, now + 100), 1);
    let r = b.get(&k1).unwrap();
    assert_eq!(r.value, v1);
    let left = r.expires.unwrap().saturating_duration_since(Instant::now()).as_secs();
    assert!((890..=900).contains(&left), "{left}");
    assert!(b.get(&k2).is_none());
    // Rien de changé : rien d'écrit.
    std::fs::remove_file(&path).unwrap();
    save_records(&mut b, &mut gb, &path, now + 100);
    assert!(!path.exists());
    // Fichier absent ou illisible : rien.
    std::fs::write(&path, b"pas du json").unwrap();
    assert_eq!(load_records(&mut open_store(id), &mut Guard::new(id), &path, now), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Une expiration démesurée relue sur disque est ramenée à la plus longue
/// durée de vie d'une entrée, sans arrêter le Nœud.
#[test]
fn an_absurd_expiry_on_disk_is_bounded() {
    let dir = std::env::temp_dir().join(format!("s3m-dht-absurde-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("dht_records.json");
    let (k, v) = entry(1, 1_800_000_000);
    let (k_hex, v_hex) = (hex::encode(k.as_ref()), hex::encode(v));
    std::fs::write(&path, format!(r#"[{{"k":"{k_hex}","v":"{v_hex}","exp":{}}}]"#, u64::MAX)).unwrap();
    let id = PeerId::random();
    let mut s = open_store(id);
    assert_eq!(load_records(&mut s, &mut Guard::new(id), &path, 1_800_000_000), 1);
    let left = s.get(&k).unwrap().expires.unwrap().saturating_duration_since(Instant::now());
    assert!(left.as_secs() <= s3m_protocol::dht::TTL_TEN_YEARS_S + s3m_protocol::dht::CLOCK_TOLERANCE_S);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Entrée rangée sous la clé d'un autre, ou illisible : oubliée au démarrage.
#[test]
fn a_record_out_of_place_is_not_reloaded() {
    let dir = std::env::temp_dir().join(format!("s3m-dht-place-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("dht_records.json");
    let now = 1_800_000_000;
    let ((k1, v1), (k2, _)) = (entry(1, now), entry(2, now));
    let line = |k: &RecordKey, v: &[u8]| format!(r#"{{"k":"{}","v":"{}","exp":{}}}"#, hex::encode(k.as_ref()), hex::encode(v), now + 1_000);
    std::fs::write(&path, format!("[{},{},{}]", line(&k1, &v1), line(&k2, &v1), line(&k2, b"rien"))).unwrap();
    let id = PeerId::random();
    let mut s = open_store(id);
    assert_eq!(load_records(&mut s, &mut Guard::new(id), &path, now), 1);
    assert!(s.get(&k1).is_some() && s.get(&k2).is_none());
    let _ = std::fs::remove_dir_all(&dir);
}
