//! Page « Changer de Nœud » (`deploiement.packaging#changer-de-noeud`,
//! `protocols.migration-noeud`, partie connector) : tâche persistée,
//! avancement, textes de chaque étape et explication de l'annulation.

use s3m_connector::migration::{Job, Phase};
use s3m_protocol::migration::{Failure, Progress, State, GIVE_UP_AFTER_S};

fn job() -> Job {
    Job {
        migration_id: "05".repeat(16),
        new_node_id: "ab".repeat(32),
        new_name: Some("Cheval".into()),
        new_salt: "08".repeat(16),
        old_node_id: "cd".repeat(32),
        started_at: 1_000,
        ..Default::default()
    }
}

fn progress(state: State, from_old_node: u64, rebuilt: u64, needs_handoff: bool) -> Progress {
    Progress { state, total: 1_000, from_old_node, rebuilt, missing: 0, needs_handoff, ..Default::default() }
}

#[test]
fn job_survives_a_restart_and_measures_rate_and_remaining_time() {
    let dir = std::env::temp_dir().join(format!("s3m-move-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut j = job();
    assert!(j.active());
    assert_eq!(j.rate(1_000), None, "rien reçu");
    j.note_progress(&progress(State::Transferring, 100, 0, false), 1_000);
    assert_eq!(j.rate(1_030), None, "moins d'une minute de mesure");
    j.note_progress(&progress(State::Transferring, 300, 100, false), 1_200);
    // 300 blocs en 200 s : 90 par minute, 600 restants → 400 s.
    let (per_min, eta) = j.rate(1_200).unwrap();
    assert!((per_min - 90.0).abs() < 1e-9 && eta == 400, "{per_min} {eta}");
    j.save(&dir).unwrap();
    assert_eq!(Job::load(&dir), Some(j));
    Job::remove(&dir);
    assert_eq!(Job::load(&dir), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cancellation_explains_what_the_abandoned_node_keeps() {
    let mut j = job();
    assert!(j.cancel_explanation().contains("illisibles"));
    assert!(!j.cancel_explanation().contains("catalogue"));
    // Catalogue confié : sa structure reste lisible, la clé d'attachement
    // sera renouvelée (`protocols.migration-noeud#annulation`).
    j.handoff_sent = true;
    assert!(j.cancel_explanation().contains("clé du catalogue"));
    assert!(j.cancel_explanation().contains("renouvelée"));
    assert!(j.cancel_explanation().contains("jamais le contenu"));
}

/// Chaque étape a son texte, entièrement traduit (aucun texte français en
/// transit, `s3m_protocol::i18n`).
#[test]
fn every_step_is_explained_in_every_language() {
    let mut texts = Vec::new();
    let mut j = job();
    for (state, handoff) in [
        (State::Transferring, false),
        (State::Transferring, true),
        (State::Rebuilding, false),
        (State::WaitingGrant, false),
    ] {
        j.note_progress(&progress(state, 1, 0, handoff), 2_000);
        texts.push(j.summary());
    }
    for (phase, pending, rotation) in [
        (Phase::Switching, false, false),
        (Phase::Done, true, false),
        (Phase::Done, false, false),
        (Phase::Failed, false, false),
        (Phase::Cancelled, false, false),
        (Phase::Cancelled, false, true),
    ] {
        j.phase = phase;
        j.conclude_pending = pending;
        j.rotation_due = rotation;
        j.missing = 3;
        texts.push(j.summary());
    }
    // Rien de récupérable (`protocols.migration-noeud#rien-de-recuperable`).
    j.phase = Phase::Transferring;
    j.state = "Failed".into();
    j.failure = Failure::NothingRecoverable;
    j.failing_since = 2_000;
    texts.push(j.summary());
    j.failure = Failure::BlocksMissing;
    texts.push(j.summary());
    j.choice_offered = true;
    j.salvage_kept = 4;
    j.salvage_lost = vec!["/a.txt".into()];
    texts.push(j.summary());
    texts.push(format!(
        "Repartir avec un espace vide ? {} fichier(s) entier(s) sur cet appareil seront repris, {} perdu(s), ainsi que l'historique des versions. Votre ancien Nœud sera déclaré perdu.",
        j.salvage_kept,
        j.salvage_lost.len()
    ));
    j.phase = Phase::Done;
    j.lost = true;
    j.salvaged = 4;
    texts.push(j.summary());
    j.handoff_sent = false;
    texts.push(j.cancel_explanation().into());
    texts.push(format!("Annuler la migration ? {}", j.cancel_explanation()));
    j.handoff_sent = true;
    texts.push(j.cancel_explanation().into());
    texts.push(format!("Annuler la migration ? {}", j.cancel_explanation()));
    assert_eq!(texts.iter().collect::<std::collections::HashSet<_>>().len(), texts.len(), "un texte par étape");
    let mut v = serde_json::json!(texts);
    s3m_protocol::i18n::keyify(&mut v);
    assert!(s3m_protocol::i18n::french_leftovers(&v).is_empty(), "{:?}", s3m_protocol::i18n::french_leftovers(&v));
    assert!(texts[0].contains("Cheval") && texts[0].contains("utilisables"));
    assert!(texts[1].contains("catalogue de dispersion"), "{}", texts[1]);
    assert!(texts[3].contains("pause"));
}

/// Échec continu : annoncé par le nouveau Nœud ou compté par l'appareil
/// (aucun catalogue à confier) ; le choix n'est dû qu'après 30 minutes, et
/// un transfert qui repart le retire (`protocols.migration-noeud#rien-de-recuperable`).
#[test]
fn the_choice_is_due_only_after_thirty_minutes_of_continuous_failure() {
    let mut j = job();
    let failed = |since: u64| Progress {
        state: State::Failed,
        failure: Failure::NothingRecoverable,
        failing_since: since,
        ..Default::default()
    };
    assert_eq!(j.failing(), None);
    j.note_progress(&failed(5_000), 5_000);
    assert_eq!(j.failing(), Some(5_000));
    assert!(!j.choice_due(5_000 + GIVE_UP_AFTER_S - 1));
    assert!(j.choice_due(5_000 + GIVE_UP_AFTER_S));
    // Une passe qui reprend efface l'échec.
    j.note_progress(&progress(State::Transferring, 10, 0, false), 6_000);
    assert_eq!((j.failing(), j.choice_due(99_999)), (None, false));
    // Sans catalogue à confier, l'appareil compte lui-même.
    j.no_catalog_since = 7_000;
    assert!(j.choice_due(7_000 + GIVE_UP_AFTER_S));
    // Le plus ancien des deux débuts compte.
    j.note_progress(&failed(8_000), 8_000);
    assert_eq!(j.failing(), Some(7_000));
    // Plus de choix une fois la migration finie.
    j.phase = Phase::Cancelled;
    assert!(!j.choice_due(99_999));
}

/// « Fermer » ou une nouvelle migration retire la tâche de la page ; ses
/// avis encore dus continuent en tâche de fond, jamais bloquants
/// (`protocols.migration-noeud#annulation`).
#[test]
fn pending_notices_are_deferred_never_blocking() {
    let dir = std::env::temp_dir().join(format!("s3m-move-deferred-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut done = job();
    done.phase = Phase::Cancelled;
    Job::defer(&dir, done.clone()).unwrap();
    assert!(Job::deferred(&dir).is_empty(), "rien de dû : rien de gardé");
    done.cancel_requested = true;
    done.rotation_due = true;
    assert!(done.obligations());
    Job::defer(&dir, done.clone()).unwrap();
    Job::defer(&dir, done.clone()).unwrap();
    assert_eq!(Job::deferred(&dir), vec![done.clone()], "une fois par migration");
    let mut other = job();
    other.migration_id = "06".repeat(16);
    other.conclude_pending = true;
    Job::defer(&dir, other.clone()).unwrap();
    assert_eq!(Job::deferred(&dir).len(), 2);
    // Ancien Nœud déclaré perdu : plus rien ne lui est demandé.
    other.drop_obligations();
    assert!(!other.obligations());
    Job::save_deferred(&dir, &[]).unwrap();
    assert!(Job::deferred(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}
