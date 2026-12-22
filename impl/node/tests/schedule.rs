//! Relevé des traitements programmés (`deploiement.packaging#planification`).

use std::sync::Arc;

use s3m_node::schedule::*;

const NOW: u64 = 2_000_000_000;

/// Un tour complet dont le corps est `f`.
async fn turn<F: std::future::Future>(r: &Arc<Recorder>, at: u64, f: F) -> Turn {
    r.begin_turn(at);
    scope(r.clone(), f).await;
    r.end_turn(at + 30)
}

#[tokio::test]
async fn one_run_per_job_and_turn_adds_up_its_spans() {
    let r = Recorder::new();
    let t = turn(&r, NOW, async {
        enter(Job::Placement, NOW, Why::Work).ok(3);
        enter(Job::Publish, NOW, Why::Due).ok(1);
        enter(Job::Placement, NOW, Why::Work).ok(2);
    })
    .await;
    let placed: Vec<&Run> = t.runs.iter().filter(|x| x.job == Job::Placement).collect();
    assert_eq!(placed.len(), 1);
    assert_eq!((placed[0].ok, placed[0].at), (5, NOW));
    assert_eq!(t.runs.len(), 2);
}

#[tokio::test]
async fn a_pass_without_work_is_counted_not_recorded() {
    let r = Recorder::new();
    let t = turn(&r, NOW, async {
        drop(enter(Job::Scrub, NOW, Why::Due));
    })
    .await;
    assert!(t.runs.is_empty());
    assert_eq!(t.idle, vec![(Job::Scrub, 1)]);
}

#[tokio::test]
async fn an_early_return_closes_the_step() {
    fn job() -> Result<(), String> {
        let s = enter(Job::Publish, NOW, Why::Due);
        s.error("x");
        Err("x".into())
    }
    let r = Recorder::new();
    r.begin_turn(NOW);
    scope(r.clone(), async {
        let _ = job();
    })
    .await;
    assert_eq!(r.live(NOW).job, None, "plus aucun traitement en cours");
    let t = r.end_turn(NOW + 30);
    assert_eq!(t.runs[0].outcome(), Outcome::Failed);
    assert_eq!(t.runs[0].error.as_deref(), Some("x"));
}

#[test]
fn outcome_is_partial_only_with_both() {
    let run = |ok, failed| Run { ok, failed, ..Run::new(Job::Challenges, NOW, Why::Work) };
    assert_eq!(run(15, 1).outcome(), Outcome::Partial);
    assert_eq!(run(0, 1).outcome(), Outcome::Failed);
    assert_eq!(run(16, 0).outcome(), Outcome::Done);
}

#[tokio::test]
async fn late_after_two_turns_only() {
    let r = Recorder::new();
    r.set_due(Job::Scrub, Some(NOW));
    turn(&r, NOW, async {}).await;
    assert!(!r.late(Job::Scrub, NOW));
    turn(&r, NOW + 30, async {}).await;
    assert!(r.late(Job::Scrub, NOW + 30));
    turn(&r, NOW + 60, async {
        enter(Job::Scrub, NOW + 60, Why::Due).ok(1);
    })
    .await;
    assert!(!r.late(Job::Scrub, NOW + 60));
    // Hors du tour : 60 s de tolérance.
    r.set_due(Job::NodeEntry, Some(NOW));
    assert!(!r.late(Job::NodeEntry, NOW + 60));
    assert!(r.late(Job::NodeEntry, NOW + 61));
}

#[tokio::test]
async fn identifiers_are_shortened_and_bounded() {
    let r = Recorder::new();
    let t = turn(&r, NOW, async {
        let s = enter(Job::Challenges, NOW, Why::Work);
        for i in 0..20u8 {
            s.peer(&[i; 32]);
            s.peer(&[i; 32]);
        }
        s.error(&format!("user {} refused {}", "ab".repeat(32), "é".repeat(400)));
    })
    .await;
    let run = &t.runs[0];
    assert_eq!(run.peers.len(), 8);
    assert!(run.peers.iter().all(|p| p.len() == 12));
    let e = run.error.as_deref().unwrap();
    assert!(e.contains(&"ab".repeat(6)) && !e.contains(&"ab".repeat(7)), "{e}");
    assert!(e.chars().count() <= 200);
}

#[tokio::test]
async fn outside_a_scope_nothing_happens() {
    let s = enter(Job::Scrub, NOW, Why::Due);
    s.ok(1);
    wait(Job::Repair, Wait::Nothing);
    progress(Job::Challenges, 1, 2);
    drop(s);
    let r = Recorder::new();
    let t = turn(&r, NOW, async {}).await;
    assert!(t.runs.is_empty() && t.idle.is_empty());
}

/// Étapes du tour en cours, avancement, puis traitements hors du tour rangés
/// avec le tour suivant.
#[tokio::test]
async fn the_running_step_and_its_progress_are_visible() {
    let r = Recorder::new();
    r.begin_turn(NOW);
    scope(r.clone(), async {
        enter(Job::Discovery, NOW, Why::Due).ok(1);
        let s = enter(Job::Challenges, NOW, Why::Work);
        progress(Job::Challenges, 9, 16);
        let l = r.live(NOW + 8);
        assert!(l.running);
        assert_eq!((l.step, l.job, l.progress), (Some(Step::Checks), Some(Job::Challenges), Some((9, 16))));
        let state = |s: Step| l.steps.iter().find(|x| x.0 == s).unwrap().1;
        assert_eq!(state(Step::Restore), StepState::Skipped);
        assert_eq!(state(Step::Partners), StepState::Done);
        assert_eq!(state(Step::Checks), StepState::Running);
        assert_eq!(state(Step::Dispersal), StepState::Todo);
        s.ok(16);
    })
    .await;
    scope(r.clone(), async {
        enter(Job::NodeEntry, NOW + 9, Why::Due).ok(1);
    })
    .await;
    let t = r.end_turn(NOW + 60);
    assert!(t.runs.iter().any(|x| x.job == Job::NodeEntry && x.at == NOW + 9));
    let l = r.live(NOW + 40);
    assert!(!l.running);
    assert_eq!(l.next_at, Some(NOW + 60));
}
