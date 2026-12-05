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
