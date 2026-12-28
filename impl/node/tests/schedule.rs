//! Relevé des traitements programmés (`deploiement.packaging#planification`).

#[path = "../../core/tests/support/attach.rs"]
mod attach;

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
    assert_eq!(r.live().job, None, "plus aucun traitement en cours");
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
    // Hors du tour : 120 s de tolérance.
    r.set_due(Job::NodeEntry, Some(NOW));
    assert!(!r.late(Job::NodeEntry, NOW + 120));
    assert!(r.late(Job::NodeEntry, NOW + 121));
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
        let l = r.live();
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
    let l = r.live();
    assert!(!l.running);
    assert_eq!(l.next_at, Some(NOW + 60));
}

#[tokio::test]
async fn work_for_one_user_hides_the_idle_pass_for_another() {
    let r = Recorder::new();
    let t = turn(&r, NOW, async {
        drop(enter(Job::Placement, NOW, Why::Work));
        enter(Job::Placement, NOW, Why::Work).ok(1);
        drop(enter(Job::Publish, NOW, Why::Work));
        drop(enter(Job::Publish, NOW, Why::Work));
    })
    .await;
    assert_eq!(t.runs.len(), 1);
    assert_eq!(t.idle, vec![(Job::Publish, 1)]);
}

// ------------------------------------------------------------- historique

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("s3m-schedule-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn a_turn(at: u64, ok: u32, failed: u32, ms: u64) -> Turn {
    Turn {
        at,
        busy_ms: 0,
        steps: vec![],
        runs: vec![Run { ok, failed, busy_ms: ms, ..Run::new(Job::Challenges, at, Why::Work) }],
        idle: vec![(Job::Scrub, 1)],
    }
}

fn turns(h: &History) -> Vec<u64> {
    h.lines.iter().filter_map(|l| match l { Line::Turn(t) => Some(t.at), _ => None }).collect()
}

fn hours(h: &History, job: Job) -> Vec<Hour> {
    h.lines.iter().filter_map(|l| match l { Line::Hour(x) if x.job == job => Some(x.clone()), _ => None }).collect()
}

#[test]
fn history_survives_a_restart_and_shows_the_stop() {
    let f = dir("restart").join("schedule.jsonl");
    let mut h = History::open(&f, NOW - 60, true);
    assert!(h.stops().is_empty(), "premier lancement : aucun arrêt");
    h.append(a_turn(NOW, 16, 0, 5));
    drop(h);
    let h = History::open(&f, NOW + 600, true);
    assert_eq!(turns(&h), vec![NOW]);
    assert_eq!(h.stops(), vec![(NOW, NOW + 600)]);
    assert!(!h.degraded);
}

#[test]
fn details_become_hours_after_a_day_and_vanish_after_a_week() {
    let f = dir("age").join("schedule.jsonl");
    let base = NOW - NOW % 3_600;
    let mut h = History::open(&f, base, true);
    h.append(a_turn(base, 15, 1, 40));
    h.append(a_turn(base + 30, 16, 0, 90));
    h.compact(base + 25 * 3_600, true);
    assert!(turns(&h).is_empty());
    let c = &hours(&h, Job::Challenges)[0];
    assert_eq!((c.at, c.runs, c.partial + c.failed, c.busy_ms, c.max_ms), (base, 2, 1, 130, 90));
    assert_eq!(hours(&h, Job::Scrub)[0].idle, 2);
    h.compact(base + 8 * 86_400, true);
    assert!(h.lines.is_empty());
    assert_eq!(std::fs::metadata(&f).unwrap().len(), 0);
}

#[test]
fn the_file_never_exceeds_ten_mebibytes() {
    for clock_ok in [true, false] {
        let f = dir(&format!("size-{clock_ok}")).join("schedule.jsonl");
        let mut h = History::open(&f, NOW, clock_ok);
        let mut t = a_turn(NOW, 1, 1, 1);
        t.runs[0].error = Some("x".repeat(200));
        t.runs = vec![t.runs[0].clone(); 2_000];
        for i in 0..40 {
            t.at = NOW + i * 30;
            h.append(t.clone());
            assert!(std::fs::metadata(&f).unwrap().len() <= MAX_BYTES);
        }
        assert!(turns(&h).contains(&(NOW + 39 * 30)), "le plus récent reste détaillé");
        assert_eq!(hours(&h, Job::Challenges).iter().map(|x| x.runs as usize).sum::<usize>() + turns(&h).len() * 2_000, 80_000);
    }
}

#[test]
fn a_doubtful_clock_drops_nothing_by_age() {
    let f = dir("clock").join("schedule.jsonl");
    let mut h = History::open(&f, NOW, true);
    h.append(a_turn(NOW, 16, 0, 5));
    h.compact(NOW + 365 * 86_400, false);
    assert_eq!(turns(&h), vec![NOW]);
}

#[test]
fn a_clock_set_back_keeps_runs_in_written_order() {
    let f = dir("back").join("schedule.jsonl");
    let mut h = History::open(&f, NOW, true);
    h.append(a_turn(NOW, 16, 0, 5));
    h.append(a_turn(NOW - 7_200, 16, 0, 5));
    h.compact(NOW - 7_200, true);
    assert_eq!(turns(&h), vec![NOW, NOW - 7_200]);
    let h = History::open(&f, NOW - 7_000, true);
    assert_eq!(turns(&h), vec![NOW, NOW - 7_200]);
}

#[test]
fn a_damaged_line_is_skipped_and_reported() {
    let f = dir("damaged").join("schedule.jsonl");
    let mut h = History::open(&f, NOW, true);
    h.append(a_turn(NOW, 16, 0, 5));
    h.append(a_turn(NOW + 30, 16, 0, 5));
    let text = std::fs::read(&f).unwrap();
    let mut bad = b"\xff{pas du json\n".to_vec();
    bad.extend(text);
    std::fs::write(&f, bad).unwrap();
    let h = History::open(&f, NOW + 60, true);
    assert_eq!(turns(&h), vec![NOW, NOW + 30]);
    assert!(h.degraded);
}

#[test]
fn an_unwritable_file_never_fails() {
    let d = dir("unwritable");
    let mut h = History::open(&d, NOW, true);
    h.append(a_turn(NOW, 16, 0, 5));
    assert!(h.degraded);
    assert_eq!(turns(&h), vec![NOW], "gardé en mémoire");
}

// ---------------------------------------------------------------- moteurs

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use s3m_core::symmetric_suite::hash_sha256;
use s3m_node::chunk_store::Space;
use s3m_node::dispersal_engine::*;
use s3m_node::exchange::{NodeService, PartnerState, UserAccount};
use s3m_node::service_lock::ServiceLock;
use s3m_node::tombstones::TombstoneNotice;
use s3m_node::upkeep::{run_upkeep, UpkeepConfig};
use s3m_protocol::exchange::{sign_receipt, Body, Request, Response};

const NODE: [u8; 32] = [0x10; 32];
const USER: [u8; 32] = [0x40; 32];

fn pk(s: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(s).verifying_key().to_bytes()
}

/// Partenaires en mémoire ; ceux de `silent` ne répondent plus.
#[derive(Default)]
struct Mem {
    seeds: HashMap<[u8; 32], [u8; 32]>,
    held: Mutex<HashMap<[u8; 32], Vec<u8>>>,
    silent: Mutex<HashSet<[u8; 32]>>,
    /// Partenaires pleins : tout dépôt refusé.
    full: Mutex<bool>,
}

#[async_trait::async_trait]
impl Fabric for Mem {
    fn partners(&self) -> Vec<Reachable> {
        self.seeds.keys().map(|n| Reachable { node_id: *n, ip: "127.0.0.1".into(), port: 1 }).collect()
    }
    async fn store(&self, partner: &[u8; 32], data: Vec<u8>) -> Result<Vec<u8>, String> {
        if *self.full.lock().unwrap() {
            return Err("plein".into());
        }
        let h = hash_sha256(&data);
        self.held.lock().unwrap().insert(h, data);
        Ok(sign_receipt(&self.seeds[partner], &h, &pk(&NODE)))
    }
    async fn tombstone(&self, _: &[u8; 32], _: &TombstoneNotice) -> Result<u64, String> {
        Ok(0)
    }
    async fn publish(&self, _: Vec<u8>, _: Vec<u8>) -> Result<(), String> {
        Ok(())
    }
    async fn request(&self, partner: &[u8; 32], req: Request) -> Result<Response, String> {
        if self.silent.lock().unwrap().contains(partner) {
            return Err("injoignable".into());
        }
        match req.body {
            Body::Challenge { hash, nonce } => {
                let h: [u8; 32] = hash.try_into().unwrap();
                let d = s3m_node::pos::challenge_response(&self.held.lock().unwrap()[&h], &nonce.try_into().unwrap());
                Ok(Response::ChallengeResponse(d.to_vec()))
            }
            _ => Err("non géré".into()),
        }
    }
}

fn engine_cfg() -> EngineConfig {
    EngineConfig { k: 2, coef: 2, idle_timeout_s: 100, grace_s: 3_600, min_confirmations: 0, publish_interval_s: 600 }
}

/// Un Utilisateur, `blocks` blocs à disperser, `n` partenaires.
fn node(n: u8, blocks: u8) -> (ServiceLock<NodeService>, Mem) {
    let mut s = NodeService::new(NODE);
    s.partner_policy.filler = false;
    s.users.insert(pk(&USER), UserAccount { salt: attach::attachment(&USER, &NODE, &[7; 16]), quota_bytes: 1 << 30, used_bytes: 0, root: [0; 32] });
    for b in 1..=blocks {
        let data: Vec<u8> = (0..65_536u32).map(|i| (i as u8).wrapping_mul(b).wrapping_add(b)).collect();
        let h = hash_sha256(&data);
        s.store.put(Space::UserBlock, &pk(&USER), &h, &data).unwrap();
        s.dispersal_queue.push((pk(&USER), h));
    }
    let mut m = Mem::default();
    for i in 0..n {
        let seed = [0x60 + i; 32];
        s.partners.insert(pk(&seed), PartnerState::default());
        m.seeds.insert(pk(&seed), seed);
    }
    (ServiceLock::new(s), m)
}

fn run_of(t: &Turn, job: Job) -> Option<&Run> {
    t.runs.iter().find(|r| r.job == job)
}

#[tokio::test]
async fn challenges_report_passed_and_unanswered() {
    let (service, net) = node(6, 2);
    let (cfg, ucfg) = (engine_cfg(), UpkeepConfig::default());
    let mut state = DispersalState::default();
    let r = Recorder::new();
    let t = turn(&r, NOW, async {
        run_cycle(&service, &mut state, &net, &cfg, NOW).await;
    })
    .await;
    assert_eq!(run_of(&t, Job::Placement).unwrap().ok, 1, "{t:?}");
    assert_eq!(run_of(&t, Job::Publish).unwrap().ok, 1);
    // Un des quatre porteurs du stripe se tait.
    let holder: [u8; 32] = hex::decode(&state.users[&hex::encode(pk(&USER))].stripes[0].parity[0].2).unwrap().try_into().unwrap();
    net.silent.lock().unwrap().insert(holder);
    let t = turn(&r, NOW + 30, async {
        run_upkeep(&service, &mut state, &net, &cfg, &ucfg, NOW + 30).await;
    })
    .await;
    let c = run_of(&t, Job::Challenges).unwrap();
    assert_eq!((c.ok, c.failed, c.outcome()), (3, 1, Outcome::Partial));
    assert_eq!(c.peers.len(), 4);
    assert_eq!(run_of(&t, Job::Volatility).unwrap().ok, 1);
    assert_eq!(run_of(&t, Job::Scrub).unwrap().ok, 2);
    // Au tour suivant, analyse et vérification locale ne sont plus dues.
    turn(&r, NOW + 60, async {
        run_upkeep(&service, &mut state, &net, &cfg, &ucfg, NOW + 60).await;
    })
    .await;
    assert_eq!(r.wait_of(Job::Volatility), Some(Wait::NotDue));
    assert_eq!(r.wait_of(Job::Scrub), Some(Wait::NotDue));
    assert_eq!(r.wait_of(Job::Repair), Some(Wait::Nothing));
}

#[tokio::test]
async fn placement_without_partners_waits_and_does_not_fail() {
    let (service, net) = node(0, 2);
    let mut state = DispersalState::default();
    let r = Recorder::new();
    let t = turn(&r, NOW, async {
        run_cycle(&service, &mut state, &net, &engine_cfg(), NOW).await;
    })
    .await;
    assert!(t.runs.iter().all(|x| x.outcome() == Outcome::Done), "{t:?}");
    assert_eq!(r.wait_of(Job::Placement), Some(Wait::Partners { usable: 0, needed: 4 }));
    assert_eq!(r.backlog_of(Job::Placement), 2);
}

#[tokio::test]
async fn a_partial_batch_is_grouping() {
    let (service, net) = node(6, 1);
    let mut state = DispersalState::default();
    let r = Recorder::new();
    let t = turn(&r, NOW, async {
        run_cycle(&service, &mut state, &net, &engine_cfg(), NOW).await;
    })
    .await;
    assert!(run_of(&t, Job::Placement).is_none());
    assert_eq!(r.wait_of(Job::Placement), Some(Wait::Grouping));
    assert_eq!(r.backlog_of(Job::Placement), 1);
    assert_eq!(r.wait_of(Job::Publish), Some(Wait::Nothing));
}

/// Horloge douteuse : l'analyse, due, attend l'opérateur.
#[tokio::test]
async fn a_doubtful_clock_is_the_reason_given() {
    let (service, net) = node(6, 0);
    service.lock().unwrap().clock_freeze = Some(s3m_node::clock_guard::Freeze { at: NOW, jump_s: 1, reason: "test".into() });
    let mut state = DispersalState::default();
    let r = Recorder::new();
    turn(&r, NOW, async {
        run_upkeep(&service, &mut state, &net, &engine_cfg(), &UpkeepConfig::default(), NOW).await;
    })
    .await;
    assert_eq!(r.wait_of(Job::Volatility), Some(Wait::Clock));
    assert_eq!(r.wait_of(Job::Challenges), Some(Wait::Nothing));
}

#[tokio::test(flavor = "multi_thread")]
async fn disabled_partnering_says_so() {
    use s3m_node::partnering::{run_partnering, Net, PartneringConfig};
    let listen: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let clock: Arc<dyn Fn() -> u64 + Send + Sync> = Arc::new(|| NOW);
    let service = Arc::new(ServiceLock::new(NodeService::new(NODE)));
    let server = s3m_node::exchange::BlockServer::start(NODE, listen.clone(), service.clone(), clock.clone()).await.unwrap();
    let dht = s3m_node::dht_directory::DhtNode::start(s3m_node::dht_directory::DhtConfig {
        node_seed: NODE,
        listen,
        bootstrap: vec![],
        vdf: Arc::new(|_, _| Ok(true)),
        clock,
    })
    .await
    .unwrap();
    let addrs = Mutex::new(HashMap::new());
    let net = Net { server: &server, dht: &dht, addrs: &addrs, own_entry: None };
    let r = Recorder::new();
    let mut state = DispersalState::default();
    let cfg = PartneringConfig { enabled: false, ..Default::default() };
    turn(&r, NOW, async {
        run_partnering(&service, &mut state, &net, &cfg, 1, NOW).await;
    })
    .await;
    assert_eq!(r.wait_of(Job::Discovery), Some(Wait::Disabled));
    assert_eq!(r.wait_of(Job::Partnerships), Some(Wait::Disabled));
    assert_eq!(r.wait_of(Job::Probe), Some(Wait::Nothing));
}

// ------------------------------------------------------------ échéances, vue

fn due_of(t: &[(Job, Option<u64>)], j: Job) -> Option<u64> {
    t.iter().find(|x| x.0 == j).unwrap().1
}

#[test]
fn due_dates_come_from_the_state_and_never_before_the_next_turn() {
    let mut d = DispersalState::default();
    d.partnering.last_discovery = NOW - 100;
    d.upkeep.last_analysis = NOW - 86_400;
    d.upkeep.last_scrub = NOW;
    let inputs = DueInputs { now: NOW, tick: 5, last_silent_purge: NOW - 10, last_store_check: NOW - 20, ..Default::default() };
    let t = due_table(&d, &inputs);
    assert_eq!(due_of(&t, Job::Discovery), Some(NOW + 500));
    assert_eq!(due_of(&t, Job::Scrub), Some(NOW + 86_400));
    assert_eq!(due_of(&t, Job::Successors), Some(NOW + 115 * 30));
    assert_eq!(due_of(&t, Job::EmergencyReturn), Some(NOW + 5 * 30));
    assert_eq!(due_of(&t, Job::SilentPartners), Some(NOW - 10 + 86_400));
    assert_eq!(due_of(&t, Job::StoreCheck), Some(NOW - 20 + 86_400));
    assert_eq!(due_of(&t, Job::Placement), None);
    // Recherche désactivée : aucune échéance.
    let mut off = inputs;
    off.partnering.enabled = false;
    assert_eq!(due_of(&due_table(&d, &off), Job::Discovery), None);
    // Affichage : jamais avant le prochain tour.
    let r = Recorder::new();
    r.begin_turn(NOW);
    r.end_turn(NOW + 30);
    for (j, at) in t {
        r.set_due(j, at);
    }
    let h = History::open(&dir("due").join(FILE), NOW, true);
    let v = view(&r, &h, 3_600, NOW + 1);
    assert_eq!(job(&v, "volatility")["next"], NOW + 30);
    assert_eq!(job(&v, "discovery")["next"], NOW + 500);
    assert!(job(&v, "placement")["next"].is_null());
}

fn job<'a>(v: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    v["jobs"].as_array().unwrap().iter().find(|j| j["job"] == name).unwrap()
}

#[test]
fn a_new_node_lists_every_job_as_never_run() {
    let r = Recorder::new();
    let h = History::open(&dir("new").join(FILE), NOW, true);
    let v = view(&r, &h, 86_400, NOW);
    assert_eq!(v["jobs"].as_array().unwrap().len(), Job::ALL.len());
    for j in v["jobs"].as_array().unwrap() {
        assert!(j["last"].is_null());
        assert!(j["wait"]["code"].is_string(), "raison toujours donnée : {j}");
    }
    assert_eq!(v["degraded"], false);
    assert!(v["last_turn"].is_null());
}

#[test]
fn the_view_groups_frequent_jobs_and_details_the_others() {
    let mut h = History::open(&dir("view").join(FILE), NOW - 7_200, true);
    let mut t = a_turn(NOW - 600, 15, 1, 40);
    t.runs.push(Run { ok: 2, ..Run::new(Job::Placement, NOW - 600, Why::Work) });
    h.append(t);
    let old = a_turn(NOW - 7_000, 16, 0, 5);
    h.append(old);
    let r = Recorder::new();
    let v = view(&r, &h, 3_600, NOW);
    let c = job(&v, "challenges");
    assert!(c["runs"].as_array().unwrap().is_empty());
    let b = c["buckets"].as_array().unwrap();
    assert_eq!(b.len(), 1, "hors période : absent");
    // [début, réussis, partiels, en échec, durée] : 1 échec sur 16 est partiel.
    assert_eq!(b[0], serde_json::json!([b[0][0], 0, 1, 0, 40]));
    let p = job(&v, "placement");
    assert_eq!(p["runs"][0]["outcome"], "done");
    assert_eq!(p["last"]["ok"], 2);
    assert_eq!(job(&v, "scrub")["idle"], 1);
    // Sur 7 jours : tout est groupé, résumés compris.
    h.compact(NOW + 25 * 3_600, true);
    let v = view(&r, &h, 604_800, NOW + 25 * 3_600);
    assert!(job(&v, "placement")["runs"].as_array().unwrap().is_empty());
    assert_eq!(job(&v, "placement")["buckets"].as_array().unwrap().len(), 1);
    let c: Vec<_> = job(&v, "challenges")["buckets"].as_array().unwrap().iter().map(|b| (b[2].clone(), b[3].clone())).collect();
    assert!(c.iter().any(|x| x.0 == 1) && c.iter().all(|x| x.1 == 0), "partiel gardé dans le résumé : {c:?}");
}

/// Les codes traversent l'API tels quels (`s3m_protocol::i18n::keyify` ne les
/// prend pas pour des libellés français).
#[test]
fn codes_are_not_mistaken_for_french_labels() {
    let r = Recorder::new();
    let h = History::open(&dir("codes").join(FILE), NOW, true);
    let v = view(&r, &h, 3_600, NOW);
    let mut k = v.clone();
    s3m_protocol::i18n::keyify(&mut k);
    for (a, b) in k["jobs"].as_array().unwrap().iter().zip(v["jobs"].as_array().unwrap()) {
        assert_eq!(a["job"], b["job"]);
    }
    assert!(k == v);
    let mut all = serde_json::json!([
        [Why::Due, Why::Work, Why::Startup],
        [Outcome::Done, Outcome::Partial, Outcome::Failed],
        [Wait::NotDue, Wait::Nothing, Wait::Grouping, Wait::Partners { usable: 1, needed: 2 }, Wait::Clock, Wait::Restoring, Wait::Disabled, Wait::TurnRunning, Wait::Retry],
        [StepState::Done, StepState::Running, StepState::Todo, StepState::Skipped]
    ]);
    let before = all.clone();
    s3m_protocol::i18n::keyify(&mut all);
    assert_eq!(all, before);
}

/// Chaque code servi, et chaque texte cité par l'écran, a son libellé.
#[test]
fn every_schedule_code_has_a_label() {
    let catalog = include_str!("../dashboard/i18n.js");
    let screen = include_str!("../dashboard/planification.js");
    let code = |v: serde_json::Value| v.as_str().unwrap().to_string();
    let mut keys = vec!["label.schedule".to_string()];
    keys.extend(Job::ALL.iter().map(|j| format!("schedule.job.{}", code(serde_json::json!(j)))));
    for s in Step::TURN.iter().chain([&Step::Outside]) {
        keys.push(format!("schedule.step.{}", code(serde_json::json!(s))));
    }
    keys.extend(Step::TURN.iter().map(|s| format!("schedule.help.{}", code(serde_json::json!(s)))));
    for w in ["not_due", "nothing", "grouping", "partners", "clock", "restoring", "disabled", "turn_running", "retry"] {
        keys.push(format!("schedule.wait.{w}"));
    }
    keys.extend([Outcome::Done, Outcome::Partial, Outcome::Failed].map(|o| format!("schedule.outcome.{}", code(serde_json::json!(o)))));
    keys.extend([Why::Due, Why::Work, Why::Startup].map(|w| format!("schedule.why.{}", code(serde_json::json!(w)))));
    let cited: Vec<_> = screen.split("U(\"").skip(1).map(|s| s.split('"').next().unwrap()).collect();
    assert!(cited.len() > 20, "textes de l'écran relevés");
    keys.extend(cited.iter().map(|k| format!("schedule.ui.{k}")));
    for k in keys {
        assert!(catalog.contains(&format!("\"{k}\"")), "libellé absent : {k}");
    }
}

/// Le contrôle de la base s'exécute en début de tour : dû dès le démarrage, il
/// attend le premier tour sans être en retard.
#[tokio::test]
async fn the_store_check_follows_the_turns() {
    let r = Recorder::new();
    r.set_due(Job::StoreCheck, Some(0));
    r.set_next(NOW + 20);
    let v = view_live(&r, NOW);
    let j = v["jobs"].as_array().unwrap().iter().find(|j| j["job"] == "store_check").unwrap();
    assert_eq!((&j["late"], &j["next"]), (&serde_json::json!(false), &serde_json::json!(NOW + 20)));
    turn(&r, NOW + 20, async {}).await;
    turn(&r, NOW + 50, async {}).await;
    assert!(r.late(Job::StoreCheck, NOW + 60));
}

/// Suspendu par une restauration ou une horloge douteuse : pas « en retard ».
#[tokio::test]
async fn a_suspended_job_is_not_late() {
    for w in [Wait::Restoring, Wait::Clock] {
        let r = Recorder::new();
        r.set_due(Job::Discovery, Some(NOW));
        for n in 0..3 {
            turn(&r, NOW + 30 * n, async { wait(Job::Discovery, w.clone()) }).await;
        }
        assert!(!r.late(Job::Discovery, NOW + 90), "{w:?}");
    }
}

/// Un long passage hors du tour travaille : il n'est pas en retard.
#[tokio::test]
async fn a_running_outside_job_is_not_late() {
    let r = Recorder::new();
    r.set_due(Job::Migrations, Some(NOW));
    scope(r.clone(), async {
        let s = enter(Job::Migrations, NOW, Why::Work);
        assert!(!r.late(Job::Migrations, NOW + 600));
        drop(s);
        assert!(r.late(Job::Migrations, NOW + 600));
    })
    .await;
}

/// Un passage à vide n'efface pas le dernier résultat du tableau.
#[test]
fn an_idle_pass_keeps_the_last_result() {
    let mut h = History::open(&dir("last").join(FILE), NOW - 7_200, true);
    let mut t = a_turn(NOW - 600, 16, 0, 40);
    t.runs.push(Run { failed: 1, error: Some("panne".into()), ..Run::new(Job::Expiry, NOW - 600, Why::Due) });
    h.append(t);
    let mut t = a_turn(NOW - 570, 16, 0, 40);
    t.idle.push((Job::Expiry, 1));
    h.append(t);
    let v = view(&Recorder::new(), &h, 3_600, NOW);
    let e = job(&v, "expiry");
    assert_eq!((&e["last"]["outcome"], &e["last"]["error"]), (&serde_json::json!("failed"), &serde_json::json!("panne")));
    assert_eq!(e["last_idle"], NOW - 570);
    let s = job(&v, "scrub");
    assert!(s["last"].is_null() && s["last_idle"] == NOW - 570);
}

/// Stripe incomplet malgré assez de partenaires (pleins, muets) : la raison
/// n'est pas leur nombre.
#[tokio::test]
async fn an_incomplete_stripe_with_enough_partners_is_retried() {
    let (service, net) = node(6, 2);
    let (cfg, ucfg) = (engine_cfg(), UpkeepConfig::default());
    let mut state = DispersalState::default();
    run_cycle(&service, &mut state, &net, &cfg, NOW).await;
    state.users.values_mut().next().unwrap().stripes[0].parity.truncate(2);
    *net.full.lock().unwrap() = true;
    let r = Recorder::new();
    turn(&r, NOW + 30, async {
        run_upkeep(&service, &mut state, &net, &cfg, &ucfg, NOW + 30).await;
    })
    .await;
    assert_eq!(r.backlog_of(Job::Repair), 1);
    assert_eq!(r.wait_of(Job::Repair), Some(Wait::Retry));
}

/// Restauration : l'erreur en cours ressort, celle d'une étape réussie non.
#[test]
fn a_restore_reports_its_current_error() {
    use s3m_node::recovery::{RestoreState, SnapshotOutcome, UserOrigin};
    let mut st = RestoreState { last_error: Some("sauvegarde illisible".into()), ..Default::default() };
    assert_eq!(st.error(), Some("sauvegarde illisible"));
    st.snapshot = Some(SnapshotOutcome::Absent);
    assert_eq!(st.error(), None);
    st.add_user(&[1; 32], &[2; 16], UserOrigin::Snapshot);
    st.users.values_mut().next().unwrap().error = Some("catalogue absent".into());
    assert_eq!(st.error(), Some("catalogue absent"));
}
