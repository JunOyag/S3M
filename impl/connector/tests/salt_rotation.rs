//! Rotation du sel d'attachement (`securite.rotation-attachement`, partie
//! connector) : tâche persistée, sel neuf, textes traduits.

use s3m_connector::salt_rotation::*;

#[test]
fn job_draws_a_fresh_salt_survives_a_restart_and_is_kept_thirty_days() {
    let path = std::env::temp_dir().join(format!("s3m-saltrot-{}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    let cur = [7u8; 16];
    let mut j = SaltJob::new(&cur, &cur, Reason::Manual, 1_000).unwrap();
    let new = j.new_salt().unwrap();
    assert_ne!(new, cur, "sel neuf");
    assert_eq!(j.old_salt, hex::encode(cur));
    assert!(j.pending() && !j.recent(1_000));
    j.save(path.as_path()).unwrap();
    assert_eq!(SaltJob::load(path.as_path()), Some(j.clone()));

    // Sel refusé (déjà utilisé) : un autre.
    j.reroll().unwrap();
    assert_ne!(j.new_salt().unwrap(), new);

    // Accusé du Nœud : gardée 30 jours pour la reprise d'un Nœud restauré.
    j.acked_at = 2_000;
    assert!(!j.pending() && j.recent(2_000 + KEEP_S - 1) && !j.recent(2_000 + KEEP_S));
    SaltJob::remove(path.as_path());
    assert_eq!(SaltJob::load(path.as_path()), None);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn every_text_is_translated() {
    let cur = [7u8; 16];
    let mut j = SaltJob::new(&cur, &cur, Reason::Manual, 1_000).unwrap();
    let mut texts = vec![j.summary()];
    j.error = Some("x".into());
    texts.push(j.summary());
    j.acked_at = 1;
    texts.push(j.summary());
    texts.extend([CONFIRM.to_string(), DEPOSIT_REFUSAL.to_string()]);
    assert_eq!(texts.iter().collect::<std::collections::HashSet<_>>().len(), texts.len());
    let mut v = serde_json::json!(texts);
    s3m_protocol::i18n::keyify(&mut v);
    assert!(s3m_protocol::i18n::french_leftovers(&v).is_empty(), "{:?}", s3m_protocol::i18n::french_leftovers(&v));
}
