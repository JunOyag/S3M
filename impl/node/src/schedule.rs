//! Relevé des traitements programmés du Nœud — `deploiement.packaging#planification`.
//!
//! Chaque traitement est marqué là où il s'exécute ([`enter`]), par un contexte
//! de tâche ([`scope`]) : hors contexte (tests des moteurs), les marques sont
//! sans effet. Le relevé n'échoue ni n'attend jamais : son verrou est propre,
//! bref, et n'est pris ni avec celui du service ni pendant un accès réseau ou
//! disque.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Partenaires gardés par passage.
const MAX_PEERS: usize = 8;
/// Longueur d'un identifiant abrégé, en chiffres hexadécimaux.
const SHORT: usize = 12;
const MAX_ERROR: usize = 200;
/// Hors du tour : retard toléré avant « en retard ».
const LATE_OUTSIDE_S: u64 = 60;

/// Étapes du tour, dans leur ordre d'exécution ; `Outside` : hors du tour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Restore,
    Partners,
    Checks,
    Housekeeping,
    Dispersal,
    Snapshot,
    End,
    Outside,
}

impl Step {
    /// Étapes du tour (sans `Outside`).
    pub const TURN: [Step; 7] = [
        Step::Restore,
        Step::Partners,
        Step::Checks,
        Step::Housekeeping,
        Step::Dispersal,
        Step::Snapshot,
        Step::End,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Job {
    RestoreNode,
    ResumeCatalog,
    Discovery,
    Probe,
    Partnerships,
    Challenges,
    Reconcile,
    Volatility,
    Repair,
    Scrub,
    DelayedOps,
    Expiry,
    Placement,
    Publish,
    NodeSnapshot,
    Successors,
    SilentPartners,
    EmergencyReturn,
    NodeEntry,
    Volumes,
    Migrations,
    Usage,
}

impl Job {
    pub const ALL: [Job; 22] = [
        Job::RestoreNode,
        Job::ResumeCatalog,
        Job::Discovery,
        Job::Probe,
        Job::Partnerships,
        Job::Challenges,
        Job::Reconcile,
        Job::Volatility,
        Job::Repair,
        Job::Scrub,
        Job::DelayedOps,
        Job::Expiry,
        Job::Placement,
        Job::Publish,
        Job::NodeSnapshot,
        Job::Successors,
        Job::SilentPartners,
        Job::EmergencyReturn,
        Job::NodeEntry,
        Job::Volumes,
        Job::Migrations,
        Job::Usage,
    ];

    pub fn step(self) -> Step {
        match self {
            Job::RestoreNode | Job::ResumeCatalog => Step::Restore,
            Job::Discovery | Job::Probe | Job::Partnerships => Step::Partners,
            Job::Challenges | Job::Reconcile | Job::Volatility | Job::Repair | Job::Scrub => Step::Checks,
            Job::DelayedOps | Job::Expiry => Step::Housekeeping,
            Job::Placement | Job::Publish => Step::Dispersal,
            Job::NodeSnapshot => Step::Snapshot,
            Job::Successors | Job::SilentPartners | Job::EmergencyReturn => Step::End,
            Job::NodeEntry | Job::Volumes | Job::Migrations | Job::Usage => Step::Outside,
        }
    }
}

/// Raison d'un passage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Why {
    /// Échéance atteinte.
    Due,
    /// Travail en attente.
    Work,
    Startup,
}

/// Raison d'une attente.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Wait {
    NotDue,
    Nothing,
    Grouping,
    Partners { usable: u32, needed: u32 },
    Clock,
    Restoring,
    Disabled,
    TurnRunning,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Done,
    Partial,
    Failed,
}

/// Un passage d'un traitement : un par tour, durées cumulées.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    pub job: Job,
    pub at: u64,
    pub busy_ms: u64,
    pub ok: u32,
    pub failed: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub why: Why,
}

impl Run {
    pub fn new(job: Job, at: u64, why: Why) -> Self {
        Self { job, at, busy_ms: 0, ok: 0, failed: 0, peers: Vec::new(), error: None, why }
    }

    pub fn outcome(&self) -> Outcome {
        match (self.ok, self.failed > 0 || self.error.is_some()) {
            (_, false) => Outcome::Done,
            (0, true) => Outcome::Failed,
            (_, true) => Outcome::Partial,
        }
    }

    fn worked(&self) -> bool {
        self.ok > 0 || self.failed > 0 || self.error.is_some()
    }

    /// Ajoute un passage du même tour.
    fn merge(&mut self, o: Run) {
        self.busy_ms += o.busy_ms;
        self.ok = self.ok.saturating_add(o.ok);
        self.failed = self.failed.saturating_add(o.failed);
        for p in o.peers {
            self.add_peer(p);
        }
        self.error = self.error.take().or(o.error);
    }

    fn add_peer(&mut self, p: String) {
        if self.peers.len() < MAX_PEERS && !self.peers.contains(&p) {
            self.peers.push(p);
        }
    }
}

/// Un tour terminé ; `runs` et `idle` comprennent les traitements hors du
/// tour passés depuis le précédent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn {
    pub at: u64,
    pub busy_ms: u64,
    pub steps: Vec<(Step, u64)>,
    pub runs: Vec<Run>,
    /// Passages sans travail.
    pub idle: Vec<(Job, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StepState {
    Done,
    Running,
    Todo,
    Skipped,
}

/// Tour en cours, ou attente du suivant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Live {
    pub running: bool,
    pub since: Option<u64>,
    pub next_at: Option<u64>,
    pub step: Option<Step>,
    pub job: Option<Job>,
    pub progress: Option<(u32, u32)>,
    pub steps: Vec<(Step, StepState, Option<u64>)>,
}

/// Passages cumulés depuis le début du tour.
#[derive(Default)]
struct Acc {
    runs: BTreeMap<Job, Run>,
    idle: BTreeMap<Job, u32>,
}

struct Current {
    at: u64,
    started: Instant,
    /// Étape la plus avancée.
    reached: Option<Step>,
    /// Traitements ouverts, le plus récent en dernier ; vrai : arrêté faute
    /// de partenaires.
    open: Vec<(Job, bool)>,
    steps: BTreeMap<Step, u64>,
    acc: Acc,
}

#[derive(Default)]
struct Inner {
    turn: Option<Current>,
    last_turn: Option<Turn>,
    next_at: Option<u64>,
    progress: Option<(Job, u32, u32)>,
    outside: Vec<Run>,
    outside_idle: BTreeMap<Job, u32>,
    due: BTreeMap<Job, u64>,
    wait: BTreeMap<Job, Wait>,
    /// Traitements arrêtés faute de partenaires pendant ce tour : cette
    /// raison prime sur les autres.
    lacking: BTreeSet<Job>,
    /// Ce qui attend (blocs, stripes).
    backlog: BTreeMap<Job, u32>,
    /// Tours terminés de suite, échéance dépassée, sans passage.
    missed: BTreeMap<Job, u32>,
}

#[derive(Default)]
pub struct Recorder {
    inner: Mutex<Inner>,
}

impl Recorder {
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Une panique ailleurs ne rend jamais le relevé inutilisable.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn begin_turn(&self, now: u64) {
        let mut i = self.lock();
        i.progress = None;
        i.lacking.clear();
        i.turn = Some(Current {
            at: now,
            started: Instant::now(),
            reached: None,
            open: Vec::new(),
            steps: BTreeMap::new(),
            acc: Acc::default(),
        });
    }

    /// Ferme le tour ; `next_at` : début du suivant au plus tôt.
    pub fn end_turn(&self, next_at: u64) -> Turn {
        let mut i = self.lock();
        i.next_at = Some(next_at);
        i.progress = None;
        let (at, busy_ms, steps, mut acc) = match i.turn.take() {
            Some(c) => (c.at, c.started.elapsed().as_millis() as u64, c.steps.into_iter().collect(), c.acc),
            None => (next_at, 0, Vec::new(), Acc::default()),
        };
        let due: Vec<(Job, u64)> = i.due.iter().map(|(j, t)| (*j, *t)).collect();
        for (j, t) in due {
            if t <= at && !acc.runs.contains_key(&j) && !acc.idle.contains_key(&j) {
                *i.missed.entry(j).or_default() += 1;
            } else {
                i.missed.remove(&j);
            }
        }
        acc.idle.retain(|j, _| !acc.runs.contains_key(j));
        for (j, n) in std::mem::take(&mut i.outside_idle) {
            acc.idle.insert(j, n);
        }
        let mut runs: Vec<Run> = acc.runs.into_values().collect();
        runs.append(&mut i.outside);
        let turn = Turn { at, busy_ms, steps, runs, idle: acc.idle.into_iter().collect() };
        i.last_turn = Some(turn.clone());
        turn
    }

    pub fn last_turn(&self) -> Option<Turn> {
        self.lock().last_turn.clone()
    }

    /// Échéance au plus tôt ; `None` : aucune.
    pub fn set_due(&self, job: Job, at: Option<u64>) {
        let mut i = self.lock();
        match at {
            Some(t) => i.due.insert(job, t),
            None => i.due.remove(&job),
        };
    }

    pub fn due(&self, job: Job) -> Option<u64> {
        self.lock().due.get(&job).copied()
    }

    pub fn set_wait(&self, job: Job, w: Wait) {
        let mut i = self.lock();
        if !i.lacking.contains(&job) {
            i.wait.insert(job, w);
        }
    }

    pub fn wait_of(&self, job: Job) -> Option<Wait> {
        self.lock().wait.get(&job).cloned()
    }

    pub fn set_backlog(&self, job: Job, n: u32) {
        self.lock().backlog.insert(job, n);
    }

    pub fn backlog_of(&self, job: Job) -> u32 {
        self.lock().backlog.get(&job).copied().unwrap_or(0)
    }

    /// Échéance dépassée depuis deux tours (hors du tour : 60 s) ?
    pub fn late(&self, job: Job, now: u64) -> bool {
        let i = self.lock();
        if job.step() == Step::Outside {
            return i.due.get(&job).is_some_and(|t| now > t + LATE_OUTSIDE_S);
        }
        i.missed.get(&job).is_some_and(|n| *n >= 2)
    }

    pub fn live(&self, _now: u64) -> Live {
        let i = self.lock();
        let Some(c) = &i.turn else {
            return Live {
                running: false,
                since: None,
                next_at: i.next_at,
                step: None,
                job: None,
                progress: None,
                steps: Step::TURN.iter().map(|s| (*s, StepState::Todo, None)).collect(),
            };
        };
        let job = c.open.last().map(|(j, _)| *j);
        Live {
            running: true,
            since: Some(c.at),
            next_at: None,
            step: c.reached,
            job,
            progress: i.progress.filter(|(j, _, _)| Some(*j) == job).map(|(_, d, t)| (d, t)),
            steps: Step::TURN
                .iter()
                .map(|s| {
                    let ms = c.steps.get(s).copied();
                    let state = match c.reached {
                        Some(r) if *s == r => StepState::Running,
                        Some(r) if *s < r && ms.is_some() => StepState::Done,
                        Some(r) if *s < r => StepState::Skipped,
                        _ => StepState::Todo,
                    };
                    (*s, state, ms)
                })
                .collect(),
        }
    }

    fn open(&self, job: Job) {
        let mut i = self.lock();
        if !i.lacking.contains(&job) {
            i.wait.remove(&job);
        }
        if job.step() == Step::Outside {
            return;
        }
        if let Some(c) = &mut i.turn {
            c.reached = c.reached.max(Some(job.step()));
            c.open.push((job, false));
            c.steps.entry(job.step()).or_default();
        }
    }

    /// Le traitement ouvert s'arrête faute de partenaires.
    fn lacking(&self, usable: usize, needed: usize) {
        let mut i = self.lock();
        let Some(open) = i.turn.as_mut().and_then(|c| c.open.last_mut()) else { return };
        open.1 = true;
        let job = open.0;
        i.lacking.insert(job);
        i.wait.insert(job, Wait::Partners { usable: usable as u32, needed: needed as u32 });
    }

    fn is_lacking(&self, job: Job) -> bool {
        self.lock().turn.as_ref().is_some_and(|c| c.open.iter().any(|(j, l)| *j == job && *l))
    }

    fn close(&self, run: Run) {
        let mut i = self.lock();
        let job = run.job;
        if job.step() == Step::Outside {
            if run.worked() {
                i.outside.push(run);
            } else {
                *i.outside_idle.entry(job).or_default() += 1;
            }
            return;
        }
        let Some(c) = &mut i.turn else { return };
        if let Some(p) = c.open.iter().rposition(|(j, _)| *j == job) {
            c.open.remove(p);
        }
        // Traitement imbriqué : son temps est déjà dans celui qui l'entoure.
        if c.open.is_empty() {
            *c.steps.entry(job.step()).or_default() += run.busy_ms;
        }
        if run.worked() {
            match c.acc.runs.get_mut(&job) {
                Some(r) => r.merge(run),
                None => {
                    c.acc.runs.insert(job, run);
                }
            }
        } else {
            c.acc.idle.insert(job, 1);
        }
    }
}

tokio::task_local! {
    static RECORDER: Arc<Recorder>;
}

/// Exécute `f` en relevant ses traitements dans `r`.
pub async fn scope<F: std::future::Future>(r: Arc<Recorder>, f: F) -> F::Output {
    RECORDER.scope(r, f).await
}

fn with(f: impl FnOnce(&Arc<Recorder>)) {
    let _ = RECORDER.try_with(f);
}

/// Traitement en cours, clos à l'abandon (retour anticipé compris).
#[must_use]
pub struct Span {
    rec: Option<Arc<Recorder>>,
    started: Instant,
    run: Mutex<Run>,
}

/// Ouvre un passage de `job` ; sans effet hors de [`scope`].
pub fn enter(job: Job, now: u64, why: Why) -> Span {
    let rec = RECORDER.try_with(Arc::clone).ok();
    if let Some(r) = &rec {
        r.open(job);
    }
    Span { rec, started: Instant::now(), run: Mutex::new(Run::new(job, now, why)) }
}

pub fn wait(job: Job, w: Wait) {
    with(|r| r.set_wait(job, w));
}

pub fn backlog(job: Job, n: usize) {
    with(|r| r.set_backlog(job, n as u32));
}

/// Le traitement en cours s'arrête faute de partenaires : une attente, pas un
/// échec ([`Span::result`] n'en compte pas).
pub fn lacking(usable: usize, needed: usize) {
    with(|r| r.lacking(usable, needed));
}

pub fn progress(job: Job, done: u32, total: u32) {
    with(|r| r.lock().progress = Some((job, done, total)));
}

impl Span {
    fn edit(&self, f: impl FnOnce(&mut Run)) {
        f(&mut self.run.lock().unwrap_or_else(|e| e.into_inner()));
    }

    pub fn ok(&self, n: u32) {
        self.edit(|r| r.ok = r.ok.saturating_add(n));
    }

    pub fn failed(&self, n: u32) {
        self.edit(|r| r.failed = r.failed.saturating_add(n));
    }

    /// Issue du passage : `n` réussis, ou une erreur (sauf manque de partenaires).
    pub fn result<T>(&self, n: u32, r: &Result<T, String>) {
        match r {
            Ok(_) => self.ok(n),
            Err(e) => {
                let job = self.run.lock().unwrap_or_else(|e| e.into_inner()).job;
                if !self.rec.as_ref().is_some_and(|r| r.is_lacking(job)) {
                    self.error(e);
                }
            }
        }
    }

    pub fn peer(&self, id: &[u8; 32]) {
        self.edit(|r| r.add_peer(hex::encode(&id[..SHORT / 2])));
    }

    /// Première erreur du passage, identifiants abrégés.
    pub fn error(&self, e: &str) {
        self.edit(|r| {
            r.error.get_or_insert_with(|| redact(e));
        });
    }
}

impl Drop for Span {
    fn drop(&mut self) {
        let Some(rec) = self.rec.take() else { return };
        let mut run = self.run.lock().unwrap_or_else(|e| e.into_inner()).clone();
        run.busy_ms = self.started.elapsed().as_millis() as u64;
        rec.close(run);
    }
}

/// Suites de plus de 16 chiffres hexadécimaux abrégées ; 200 caractères au plus.
fn redact(e: &str) -> String {
    let mut out = String::new();
    let mut hex = String::new();
    let flush = |hex: &mut String, out: &mut String| {
        out.push_str(if hex.len() > 16 { &hex[..SHORT] } else { hex.as_str() });
        hex.clear();
    };
    for c in e.chars() {
        if c.is_ascii_hexdigit() {
            hex.push(c);
        } else {
            flush(&mut hex, &mut out);
            out.push(c);
        }
    }
    flush(&mut hex, &mut out);
    out.chars().take(MAX_ERROR).collect()
}

// ------------------------------------------------------------- historique

/// Passages gardés en détail.
pub const DETAIL_S: u64 = 86_400;
/// Résumés par heure et arrêts gardés.
pub const SUMMARY_S: u64 = 7 * 86_400;
/// Taille maximale du fichier.
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
pub const FILE: &str = "schedule.jsonl";
const COMPACT_EVERY_S: u64 = 3_600;

/// Passages d'un traitement pendant une heure (`at` : son début).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hour {
    pub at: u64,
    pub job: Job,
    pub runs: u32,
    pub failed: u32,
    pub idle: u32,
    pub busy_ms: u64,
    pub max_ms: u64,
}

/// Une ligne du fichier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Line {
    Turn(Turn),
    Hour(Hour),
    /// Nœud arrêté.
    Stop { from: u64, to: u64 },
}

impl Line {
    /// Fin de ce que la ligne décrit.
    fn end(&self) -> u64 {
        match self {
            Line::Turn(t) => t.at + t.busy_ms / 1_000,
            Line::Hour(h) => h.at + 3_600,
            Line::Stop { to, .. } => *to,
        }
    }
}

/// Historique des traitements : en mémoire et sur disque. Aucune erreur ne
/// remonte : elle met `degraded`, que l'écran signale.
pub struct History {
    path: PathBuf,
    pub lines: Vec<Line>,
    pub degraded: bool,
    bytes: u64,
    compacted_at: u64,
}

fn encode(l: &Line) -> String {
    let mut s = serde_json::to_string(l).unwrap_or_default();
    s.push('\n');
    s
}

impl History {
    /// Relit l'historique ; `clock_ok` : voir [`Self::compact`].
    pub fn open(path: &Path, now: u64, clock_ok: bool) -> Self {
        let mut h = Self { path: path.into(), lines: Vec::new(), degraded: false, bytes: 0, compacted_at: now };
        match std::fs::read(path) {
            Ok(raw) => {
                for l in raw.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
                    match serde_json::from_slice(l) {
                        Ok(l) => h.lines.push(l),
                        Err(_) => h.degraded = true,
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => h.degraded = true,
        }
        if let Some(from) = h.lines.last().map(Line::end).filter(|f| *f < now) {
            h.lines.push(Line::Stop { from, to: now });
        }
        h.compact(now, clock_ok);
        h
    }

    /// Ajoute un tour, en une écriture.
    pub fn append(&mut self, t: Turn) {
        let l = Line::Turn(t);
        let text = encode(&l);
        self.lines.push(l);
        self.bytes += text.len() as u64;
        if self.bytes > MAX_BYTES {
            self.shrink();
            self.rewrite();
            return;
        }
        use std::io::Write;
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut f| f.write_all(text.as_bytes()));
        self.degraded |= written.is_err();
    }

    /// [`Self::compact`] une fois par heure.
    pub fn compact_if_due(&mut self, now: u64, clock_ok: bool) {
        if now < self.compacted_at || now - self.compacted_at >= COMPACT_EVERY_S {
            self.compact(now, clock_ok);
        }
    }

    /// Résume les détails de plus de 24 h, oublie ce qui a plus de 7 jours, et
    /// réécrit le fichier. Horloge douteuse (`clock_ok` faux) : rien selon
    /// l'âge, taille seule.
    pub fn compact(&mut self, now: u64, clock_ok: bool) {
        self.compacted_at = now;
        if clock_ok {
            self.fold(|t, _| now.saturating_sub(t.at) > DETAIL_S);
            self.lines.retain(|l| matches!(l, Line::Turn(_)) || now.saturating_sub(l.end()) <= SUMMARY_S);
        }
        self.bytes = self.lines.iter().map(|l| encode(l).len() as u64).sum();
        if self.bytes > MAX_BYTES {
            self.shrink();
        }
        self.rewrite();
    }

    /// Résume la moitié la plus ancienne des tours jusqu'à tenir ; puis oublie
    /// les plus anciens résumés.
    fn shrink(&mut self) {
        while self.bytes > MAX_BYTES {
            let turns = self.lines.iter().filter(|l| matches!(l, Line::Turn(_))).count();
            if turns > 0 {
                let half = turns.div_ceil(2);
                self.fold(|_, i| i < half);
            } else {
                let half = self.lines.len().div_ceil(2);
                self.lines.drain(..half);
            }
            self.bytes = self.lines.iter().map(|l| encode(l).len() as u64).sum();
        }
    }

    /// Remplace les tours choisis (tour, rang) par des résumés, en tête.
    fn fold(&mut self, old: impl Fn(&Turn, usize) -> bool) {
        let mut sums: BTreeMap<(u64, Job), Hour> = BTreeMap::new();
        let mut rest = Vec::with_capacity(self.lines.len());
        let mut rank = 0;
        for l in std::mem::take(&mut self.lines) {
            match l {
                Line::Turn(t) => {
                    let gone = old(&t, rank);
                    rank += 1;
                    if !gone {
                        rest.push(Line::Turn(t));
                        continue;
                    }
                    for r in &t.runs {
                        let h = hour(&mut sums, r.at, r.job);
                        h.runs += 1;
                        h.failed += u32::from(r.outcome() != Outcome::Done);
                        h.busy_ms += r.busy_ms;
                        h.max_ms = h.max_ms.max(r.busy_ms);
                    }
                    for (j, n) in &t.idle {
                        hour(&mut sums, t.at, *j).idle += n;
                    }
                }
                Line::Hour(x) => {
                    let h = hour(&mut sums, x.at, x.job);
                    h.runs += x.runs;
                    h.failed += x.failed;
                    h.idle += x.idle;
                    h.busy_ms += x.busy_ms;
                    h.max_ms = h.max_ms.max(x.max_ms);
                }
                l => rest.push(l),
            }
        }
        self.lines = sums.into_values().map(Line::Hour).chain(rest).collect();
    }

    fn rewrite(&mut self) {
        let text: String = self.lines.iter().map(encode).collect();
        let tmp = self.path.with_extension("jsonl.tmp");
        let done = std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, &self.path));
        if done.is_err() {
            let _ = std::fs::remove_file(&tmp);
            self.degraded = true;
        }
    }

    pub fn stops(&self) -> Vec<(u64, u64)> {
        self.lines
            .iter()
            .filter_map(|l| match l {
                Line::Stop { from, to } => Some((*from, *to)),
                _ => None,
            })
            .collect()
    }
}

fn hour(sums: &mut BTreeMap<(u64, Job), Hour>, at: u64, job: Job) -> &mut Hour {
    let at = at - at % 3_600;
    sums.entry((at, job)).or_insert(Hour { at, job, runs: 0, failed: 0, idle: 0, busy_ms: 0, max_ms: 0 })
}
