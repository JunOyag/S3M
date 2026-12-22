//! État de dispersion dans `store.sqlite` (révision du 2026-12-05 de
//! `protocols.dispersion-transactionnelle`) : aller-retour, lignes retirées,
//! migration de `dispersal.json`.

use s3m_node::dispersal_db::{exists, load, save};
use s3m_node::dispersal_engine::*;

fn tempdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-dispersal-db-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn stripe(i: u32) -> StripeRec {
    StripeRec {
        id: format!("{i:064x}"),
        data: vec![format!("{:064x}", i + 1000); 2],
        padding: vec![false; 2],
        parity: vec![(2, format!("{:064x}", i + 2000), "aa".into())],
        salt: None,
    }
}

fn state(n: u32) -> DispersalState {
    let mut st = DispersalState::default();
    let mut u = UserDispersal { stripes: (0..n).map(stripe).collect(), ..Default::default() };
    u.index = vec![stripe(9_000), stripe(9_001)];
    u.tree.levels = vec![vec![TreeNode { uid: 1, members: vec!["a".into()], digest: "d".into(), stripe: "x".into() }]];
    u.tree.next_uid = 1;
    u.pending = vec!["p".into()];
    st.users.insert("u1".into(), u);
    st.upkeep.blacklist.insert("bb".into(), (1, "r".into()));
    st
}

#[test]
fn dispersal_state_round_trips_through_sqlite_with_removals() {
    let dir = tempdir("rt");
    assert!(!exists(dir.as_path()));
    assert_eq!(load(dir.as_path()).unwrap(), None);
    let mut st = state(50);
    save(dir.as_path(), &mut st).unwrap();
    assert!(exists(dir.as_path()));
    assert_eq!(load(dir.as_path()).unwrap().unwrap(), st);
    // Un stripe modifié, un retiré au milieu, un ajouté : l'ordre relu suit
    // l'arrivée, le contenu est le même.
    let u = st.users.get_mut("u1").unwrap();
    u.stripes[3].parity.clear();
    u.stripes.remove(10);
    u.stripes.push(stripe(77));
    u.tree.levels[0].push(TreeNode { uid: 2, ..Default::default() });
    save(dir.as_path(), &mut st).unwrap();
    let back = load(dir.as_path()).unwrap().unwrap();
    assert_eq!(back, st);
    // Utilisateur retiré : ses lignes aussi.
    st.users.clear();
    save(dir.as_path(), &mut st).unwrap();
    assert!(load(dir.as_path()).unwrap().unwrap().users.is_empty());
}

#[test]
fn legacy_json_state_is_migrated_once() {
    let dir = tempdir("json");
    let st = state(5);
    std::fs::write(dir.as_path().join("dispersal.json"), serde_json::to_vec(&st).unwrap()).unwrap();
    assert!(exists(dir.as_path()));
    assert_eq!(load(dir.as_path()).unwrap().unwrap(), st);
    assert!(!dir.as_path().join("dispersal.json").exists());
    assert!(dir.as_path().join("dispersal.json.migre").exists());
    assert_eq!(load(dir.as_path()).unwrap().unwrap(), st);
}

/// Copie de secours (`protocols.dispersion-transactionnelle#copie-secours`) :
/// écrite quand la base refuse l'état, au plus toutes les 10 min ; prise en
/// premier au démarrage ; effacée à la première sauvegarde réussie.
#[test]
fn backup_copy_is_written_on_failure_preferred_at_start_and_removed_on_success() {
    use s3m_node::dispersal_db::{persist, SaveHealth, FALLBACK_EVERY_S};
    let dir = tempdir("secours");
    let json = dir.join("dispersal.json");
    let mut st = state(3);
    let mut h = SaveHealth::default();
    persist(&dir, &mut st, &mut h, 1_000, false);
    assert_eq!(h.failing_since, None);
    assert!(!json.exists());
    // La base refuse l'état (ici : déclarée corrompue).
    h.corrupt = Some((1_000, "x".into()));
    st.users.get_mut("u1").unwrap().stripes.push(stripe(50));
    persist(&dir, &mut st, &mut h, 1_100, false);
    assert_eq!((h.failing_since, h.fallback_ok), (Some(1_100), Some(true)));
    assert!(json.exists(), "copie au premier échec");
    assert!(!h.save_alert(1_100), "base corrompue : son alerte à elle");
    std::fs::remove_file(&json).unwrap();
    persist(&dir, &mut st, &mut h, 1_200, false);
    assert!(!json.exists(), "pas avant 10 min");
    persist(&dir, &mut st, &mut h, 1_100 + FALLBACK_EVERY_S, false);
    assert!(json.exists());
    std::fs::remove_file(&json).unwrap();
    persist(&dir, &mut st, &mut h, 1_800, true);
    assert!(json.exists(), "toujours à l'arrêt");
    // Démarrage : la copie, plus récente que la base, est prise d'abord.
    assert_eq!(load(&dir).unwrap().unwrap(), st);
    assert!(!json.exists() && dir.join("dispersal.json.migre").exists());
    // Retour à la normale : copie effacée à la première sauvegarde réussie.
    s3m_node::dispersal_db::write_fallback(&dir, &st).unwrap();
    h = SaveHealth { failing_since: Some(1), ..Default::default() };
    assert!(h.save_alert(1 + 300) && !h.save_alert(1 + 299), "alerte après 5 min");
    persist(&dir, &mut st, &mut h, 2_000, false);
    assert!(!json.exists() && h.failing_since.is_none());
}

#[test]
fn quick_check_reports_a_corrupt_database() {
    let dir = tempdir("check");
    let mut st = state(20);
    save(&dir, &mut st).unwrap();
    assert_eq!(s3m_node::dispersal_db::quick_check(&dir), Ok(()));
    // Pages écrasées au milieu du fichier.
    let db = dir.join("store.sqlite");
    let c = rusqlite::Connection::open(&db).unwrap();
    c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    drop(c);
    let mut bytes = std::fs::read(&db).unwrap();
    assert!(bytes.len() > 8_192);
    let n = bytes.len();
    for b in bytes[4_096..n].iter_mut() {
        *b = 0xA5;
    }
    std::fs::write(&db, bytes).unwrap();
    assert!(s3m_node::dispersal_db::quick_check(&dir).is_err());
}

/// Base signalée corrompue : mise de côté au démarrage suivant.
#[test]
fn flagged_database_is_set_aside_at_the_next_start() {
    let dir = tempdir("flag");
    let db = dir.join("store.sqlite");
    drop(s3m_node::volumes::open_or_rebuild(&db, vec![], 1).unwrap());
    std::fs::write(s3m_node::dispersal_db::corrupt_marker(&dir), b"x").unwrap();
    let (_, note) = s3m_node::volumes::open_or_rebuild(&db, vec![], 2).unwrap();
    assert!(note.is_some_and(|n| n.contains("corrompue")));
    assert!(dir.join("store.sqlite.illisible-2").exists());
    assert!(!s3m_node::dispersal_db::corrupt_marker(&dir).exists());
}

/// Contrôle quotidien : date gardée dans l'état du Nœud, donc dû aussi sur un
/// Nœud qui ne tourne jamais 24 h d'affilée
/// (`protocols.stockage-physique#surveillance-base`).
#[test]
fn the_daily_check_stays_due_across_restarts() {
    let now = 2_000_000_000;
    let mut s = s3m_node::exchange::NodeService::new([1; 32]);
    assert!(!s.store_check_if_due(now), "installation neuve : premier contrôle dans 24 h");
    assert_eq!(s.last_store_check, now);
    let mut after = s3m_node::exchange::NodeService::new([1; 32]);
    after.last_store_check = s.last_store_check;
    assert!(!after.store_check_if_due(now + 86_399));
    assert!(after.store_check_if_due(now + 86_400));
    assert_eq!(after.last_store_check, now + 86_400);
    // Heure reculée : dû, sans attendre l'ancienne date.
    assert!(after.store_check_if_due(now));
}
