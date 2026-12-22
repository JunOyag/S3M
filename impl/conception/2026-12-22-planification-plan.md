# Écran « Planification » du Nœud — plan de réalisation

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** montrer en direct et dans le temps les traitements que le Nœud lance de lui-même, avec la raison de chaque attente.

**Architecture:** un module `schedule.rs` relève les traitements là où ils s'exécutent, par un contexte de tâche (`tokio::task_local!`, comme `usage::attribute`) : aucune signature existante ne change. Le relevé est écrit une fois par tour et servi par une action de l'API locale, lue par un écran en cadre.

**Tech Stack:** Rust (tokio, serde_json), HTML/JavaScript statique sans build. Aucune dépendance nouvelle.

**Spec:** `docs/07-deploiement/packaging.md#planification` ; purge : `docs/04-protocols/echange-blocs.md` (« Conservation des fragments d'un Nœud silencieux ») ; conception : `impl/conception/2026-12-22-planification.md`.

## Global Constraints

- Aucun rythme ni ordre de traitement ne change (sauf la purge, tâche 1).
- Le relevé ne fait jamais échouer ni attendre un traitement. Son verrou n'est jamais tenu pendant un `await`, une écriture disque ou la prise du verrou du service.
- 24 h en détail, 7 jours en résumé par heure, 10 Mio au plus (`10 * 1024 * 1024`), une écriture par tour au plus.
- Durées mesurées avec `Instant`, jamais avec l'heure système.
- Identifiants abrégés à 12 caractères hexadécimaux ; ni clé, ni nom de fichier, ni contenu.
- Lecture seule, mode expert seulement, hors administration à distance.
- Aucun texte français en transit : l'API rend des codes, l'écran les traduit par `T("schedule.…")`.
- Un composant par branche et par commit (`AGENTS.md` §4) ; pas de fusion sans demande de l'utilisateur.
- `cargo` seulement après le feu vert de l'utilisateur.

## Review Focus

- Premier lancement, aucun historique : écran complet, traitements « jamais passé », pas d'erreur (tâche 5).
- Tour de plusieurs minutes : l'écran répond et montre l'étape en cours (tâche 5).
- Aucun partenaire : « pas assez de partenaires, 0 sur n », pas un échec (tâche 4).
- Heure système reculée : aucune durée négative, passages gardés, tri stable (tâche 3).
- Des centaines de partenaires : 8 identifiants au plus par passage, taille du fichier tenue (tâches 2 et 3).

## Fichiers

| Fichier | Rôle |
|---|---|
| `impl/node/src/schedule.rs` (créé) | traitements, relevé, échéances, fichier, vue |
| `impl/node/tests/schedule.rs` (créé) | tests du module |
| `impl/node/src/{partnering,upkeep,dispersal_engine,snapshot_engine}.rs` | marques et compteurs |
| `impl/node/src/daemon.rs` | tour, boucles hors du tour, action, page |
| `impl/node/src/admin.rs` | refus à distance |
| `impl/node/dashboard/planification.{html,js}` (créés) | écran |
| `impl/connector/dashboard/i18n/part19.json` (créé) | libellés ; `build.py` régénère les `i18n.js` et `impl/protocol/src/i18n_catalog.rs` |

---

### Task 1: Purge des partenaires silencieux due après un redémarrage

Id `protocols.echange-blocs`, branche `feat/echange-blocs-purge-silencieux`. Indépendante des autres.

**Files:** Modify `impl/node/src/exchange.rs`, `impl/node/src/daemon.rs` (`SavedState`, boucle) ; Test `impl/node/tests/exchange.rs`, `impl/node/tests/daemon.rs`.

**Interfaces — Produces:** `NodeService.last_silent_purge: u64` ; `pub const SILENT_PURGE_PERIOD_S: u64 = 86_400` ; `NodeService::purge_silent_if_due(&mut self, now: u64) -> Option<usize>` (`None` : pas dû, ou horloge douteuse).

- [ ] **Step 1: Tests en échec**
  - `silent_partners_purge_is_due_once_a_day` : `last_silent_purge = 0` → `purge_silent_if_due(NOW).is_some()` ; puis `NOW + 86_399` → `None` ; `NOW + 86_400` → `Some`.
  - `a_doubtful_clock_does_not_consume_the_silent_purge` : avec `clock_freeze`, `None` et `last_silent_purge` inchangé.
  - Dans `saved_state_roundtrips_users_partners_and_addresses` : `last_silent_purge = 42` survit à capture puis restauration.
- [ ] **Step 2:** `cargo test --manifest-path impl/node/Cargo.toml --test exchange silent` → échec de compilation (méthode absente).
- [ ] **Step 3:** Implémenter ; champ `#[serde(default)] pub last_silent_purge: u64` dans `SavedState`. La boucle appelle la méthode à chaque tour, à la place du test `tick.is_multiple_of(2880)`.
- [ ] **Step 4:** Tests `exchange`, `daemon` et `clock_guard` → PASS.
- [ ] **Step 5:** `impl/status.yml` et `verified_by` (ajouter les tests) ; résolution de `impl/SPEC_GAPS.md` ; commit `impl(node): protocols.echange-blocs — purge des partenaires silencieux due après un redémarrage`.

---

Tâches 2 à 5 et 7 : branche `feat/packaging-planification-node`. Tâche 6 : branche `feat/packaging-planification-langues`, à intégrer dans la branche du Nœud avant la tâche 7.

### Task 2: Relevé en mémoire

**Files:** Create `impl/node/src/schedule.rs`, `impl/node/tests/schedule.rs` ; Modify `impl/node/src/lib.rs`.

**Interfaces — Produces:**

```rust
#[serde(rename_all = "snake_case")]
pub enum Step { Restore, Partners, Checks, Housekeeping, Dispersal, Snapshot, End, Outside }
#[serde(rename_all = "snake_case")]
pub enum Job {
    RestoreNode, ResumeCatalog,                              // Restore
    Discovery, Probe, Partnerships,                          // Partners
    Challenges, Reconcile, Volatility, Repair, Scrub,        // Checks
    DelayedOps, Expiry,                                      // Housekeeping
    Placement, Publish,                                      // Dispersal
    NodeSnapshot,                                            // Snapshot
    Successors, SilentPartners, EmergencyReturn,             // End
    NodeEntry, Volumes, Migrations, Usage,                   // Outside
}
impl Job { pub const ALL: [Job; 22]; pub fn step(self) -> Step; }
pub enum Why { Due, Work, Startup }
pub enum Wait { NotDue, Nothing, Grouping, Partners { usable: u32, needed: u32 }, Clock, Restoring, Disabled, TurnRunning }
pub enum Outcome { Done, Partial, Failed }
pub struct Run { pub job: Job, pub at: u64, pub busy_ms: u64, pub ok: u32, pub failed: u32,
                 pub peers: Vec<String>, pub error: Option<String>, pub why: Why }
impl Run { pub fn outcome(&self) -> Outcome; }
pub struct Turn { pub at: u64, pub busy_ms: u64, pub steps: Vec<(Step, u64)>, pub runs: Vec<Run>, pub idle: Vec<(Job, u32)> }

pub struct Recorder;                                         // Arc<Recorder>, verrou interne
impl Recorder {
    pub fn new() -> Arc<Self>;
    pub fn begin_turn(&self, now: u64);
    pub fn end_turn(&self, now: u64, next_at: u64) -> Turn;
    pub fn set_due(&self, job: Job, at: Option<u64>);
    pub fn set_wait(&self, job: Job, w: Wait);
    pub fn late(&self, job: Job) -> bool;
}
pub async fn scope<F: Future>(r: Arc<Recorder>, f: F) -> F::Output;
/// Sans contexte (tests des moteurs) : sans effet.
pub fn enter(job: Job, now: u64, why: Why) -> Span;          // RAII, Send
pub fn wait(job: Job, w: Wait);
pub fn progress(job: Job, done: u32, total: u32);
impl Span { pub fn ok(&self, n: u32); pub fn failed(&self, n: u32); pub fn peer(&self, id: &[u8; 32]); pub fn error(&self, e: &str); }
```

Règles : **un passage par traitement et par tour**, les durées de plusieurs `Span` s'additionnent (placement et publication s'enchaînent par Utilisateur) ; un `Span` sans `ok`, `failed` ni `error` compte comme passage sans travail (`idle`). Hors du tour, chaque `Span` avec travail fait un passage. `error` vaut un échec si `failed` est à 0, est coupée à 200 caractères et toute suite de plus de 16 chiffres hexadécimaux y est abrégée à 12. Retard : échéance dépassée au début de deux tours terminés de suite sans passage ; hors du tour, échéance dépassée de plus de 60 s.

- [ ] **Step 1: Tests en échec**
  - `one_run_per_job_and_turn_adds_up_its_spans` : deux `Placement` (`ok(3)`, `ok(2)`) séparés par un `Publish` → un seul `Placement`, `ok == 5`.
  - `a_pass_without_work_is_counted_not_recorded` : `runs` vide, `idle == [(Scrub, 1)]`.
  - `an_early_return_closes_the_step` : fonction qui rend `Err` après `span.error("x")` → `Outcome::Failed`, plus aucune étape en cours.
  - `outcome_is_partial_only_with_both` : (15,1) `Partial`, (0,1) `Failed`, (16,0) `Done`.
  - `late_after_two_turns_only` : faux après un tour, vrai après deux, faux après un passage.
  - `identifiers_are_shortened_and_bounded` : 20 pairs → 8, de 12 caractères ; erreur contenant 64 hexadécimaux → aucune suite de plus de 12.
  - `outside_a_scope_nothing_happens`.
- [ ] **Step 2:** `cargo test --manifest-path impl/node/Cargo.toml --test schedule` → échec de compilation.
- [ ] **Step 3:** Implémenter.
- [ ] **Step 4:** Même commande → 7 PASS ; `cargo clippy --manifest-path impl/node/Cargo.toml -- -D warnings`.
- [ ] **Step 5:** Commit `impl(node): deploiement.packaging — relevé des traitements programmés`.

### Task 3: Historique sur disque

**Files:** Modify `impl/node/src/schedule.rs` ; Test `impl/node/tests/schedule.rs`.

**Interfaces — Consumes:** `Turn`, `Run`. **Produces:**

```rust
pub const DETAIL_S: u64 = 86_400;
pub const SUMMARY_S: u64 = 7 * 86_400;
pub const MAX_BYTES: u64 = 10 * 1024 * 1024;
pub struct Hour { pub at: u64, pub job: Job, pub runs: u32, pub failed: u32, pub idle: u32, pub busy_ms: u64, pub max_ms: u64 }
pub enum Line { Start { at: u64 }, Turn(Turn), Out(Run), Hour(Hour) }   // une ligne JSON chacune
pub struct History { pub lines: Vec<Line>, pub degraded: bool }
impl History {
    pub fn open(path: &Path, now: u64) -> Self;              // ajoute Start
    pub fn append(&mut self, l: Vec<Line>);                  // une écriture ; erreur → degraded
    pub fn compact(&mut self, now: u64, clock_ok: bool);
    pub fn stops(&self) -> Vec<(u64, u64)>;                  // dernière ligne avant chaque Start → Start
}
```

Fichier `schedule.jsonl` dans `data_dir`, réécrit par fichier temporaire puis renommage. `compact` passe à l'ouverture, toutes les heures et au-delà de `MAX_BYTES` ; si la taille dépasse encore, la moitié la plus ancienne des détails est résumée, jusqu'à tenir. `clock_ok == false` : aucun tri par âge, taille seule. Une ligne illisible est ignorée et met `degraded`.

- [ ] **Step 1: Tests en échec**
  - `history_survives_a_restart_and_shows_the_stop` : tour à `T`, réouverture à `T+600` → `stops() == [(T, T+600)]`.
  - `details_become_hours_after_a_day_and_vanish_after_a_week` : totaux `runs`, `failed`, `idle`, `max_ms` conservés à 25 h ; rien à 8 jours.
  - `the_file_never_exceeds_ten_mebibytes`, avec `clock_ok` vrai puis faux.
  - `a_doubtful_clock_drops_nothing_by_age`.
  - `a_clock_set_back_keeps_runs_in_written_order`.
  - `a_damaged_line_is_skipped_and_reported` ; `an_unwritable_file_never_fails` (chemin = dossier) : `degraded`, lignes gardées en mémoire.
- [ ] **Step 2:** Lancer `--test schedule` → échec. **Step 3:** Implémenter. **Step 4:** PASS.
- [ ] **Step 5:** Commit `impl(node): deploiement.packaging — historique des traitements, borné et relu au démarrage`.

### Task 4: Marques dans les moteurs

**Files:** Modify `impl/node/src/{partnering,upkeep,dispersal_engine,snapshot_engine}.rs` ; Test `impl/node/tests/{partnering,upkeep,dispersal_engine}.rs`.

**Interfaces — Consumes:** `schedule::{scope, enter, wait, progress}`.

| Traitement | Où | `ok` / `failed` | Attente |
|---|---|---|---|
| Discovery | `run_partnering` §1 | candidats trouvés / erreur DHT | `NotDue`, `Disabled` |
| Probe | §2 | réponses / sans réponse | `NotDue`, `Nothing` |
| Partnerships | §3 à 5 | acceptés, retirés, terminés / — | `Nothing`, `Disabled` |
| Challenges | `run_upkeep` §1, avec `progress(j+1, n)` | réussis / sans réponse, perdus, fraudes | `Nothing` |
| Reconcile | `reconcile` | partenaires relus / échecs | `NotDue` |
| Volatility | `analyze`, si `analysis_due` | stripes analysés / — | `NotDue`, `Clock` |
| Repair | autour de `replace_fragments` | fragments replacés / manquants | `Nothing`, `Partners` |
| Scrub | §4 | blocs relus / altérés | `NotDue` |
| Placement | `disperse_pending` | stripes dispersés / erreurs | `Nothing`, `Grouping`, `Partners` |
| Publish | `publish_tree`, `publish` | publications / erreurs | `NotDue`, `Nothing` |
| NodeSnapshot | `run_snapshot` | 1 si émis / erreur | `Nothing` |

`Partners { usable, needed }` : partenaires joignables non exclus, et `cfg.min_confirmations()`. Ne pas ajouter de requête réseau ni de lecture disque pour alimenter le relevé.

- [ ] **Step 1: Tests en échec**, avec les faux réseaux déjà présents dans ces fichiers, sous `schedule::scope` : `challenges_report_passed_and_unanswered` ; `placement_without_partners_waits_and_does_not_fail` (0 partenaire → `Partners { usable: 0, .. }`, aucun passage en échec) ; `a_partial_batch_is_grouping` (moins de `k` blocs, avant `idle_timeout_s`) ; `disabled_partnering_says_so`.
- [ ] **Step 2:** Lancer ces trois fichiers de test → échec. **Step 3:** Poser les marques. **Step 4:** `cargo test --manifest-path impl/node/Cargo.toml` entier → PASS, aucun test existant modifié.
- [ ] **Step 5:** Commit `impl(node): deploiement.packaging — marques des contrôles, partenariats et dispersion`.

### Task 5: Tour, échéances et API locale

**Files:** Modify `impl/node/src/{daemon,schedule,admin}.rs` ; Test `impl/node/tests/{schedule,daemon,admin}.rs`.

**Interfaces — Produces:** `Shared.schedule: Arc<Recorder>`, `Shared.schedule_history: Mutex<History>` ; `schedule::due_table(d: &DispersalState, s: &DueInputs) -> Vec<(Job, Option<u64>)>`, pure, `DueInputs` portant la configuration, le compteur de tours et `last_silent_purge` ; `schedule::view(r: &Recorder, h: &History, span_s: u64, now: u64) -> Value` ; action locale `planification`, corps `{ "span": 3600|21600|86400|604800 }` ou `{ "live": true }`.

Réponse (codes `snake_case`, instants Unix) :

```json
{ "now": 0, "degraded": false,
  "turn": { "running": true, "since": 0, "next_at": null, "step": "checks", "job": "challenges",
            "progress": [9, 16], "steps": [["restore", "done", 12], ["dispersal", "todo", null]] },
  "last_turn": { "at": 0, "busy_ms": 0, "steps": [["restore", "skipped", 0]] },
  "jobs": [ { "job": "scrub", "step": "checks", "last": null, "next": 0, "late": false,
              "wait": { "code": "not_due" }, "runs": [], "buckets": [], "idle": 0 } ],
  "stops": [[0, 0]] }
```

`live` omet `runs`, `buckets`, `idle` et `stops`. `buckets` (120 par période : `[at, ok, failed, busy_ms]`) remplace `runs` pour `Challenges`, `Probe`, `NodeEntry`, `Volumes` et `Usage`, et pour tous sur 7 jours. `next` vaut au moins `next_at`. L'action ne prend jamais `sh.dispersal`.

Boucle : `begin_turn` juste après `tick += 1`, corps du tour sous `scope`, `end_turn` puis `append` avant `save`. Nœud gelé : `Restoring` pour les étapes sautées. Les quatre boucles hors du tour marquent `NodeEntry`, `Volumes`, `Migrations` et `Usage`.

- [ ] **Step 1: Tests en échec**
  - `due_dates_come_from_the_state_and_never_before_the_next_turn`.
  - `a_new_node_lists_every_job_as_never_run` : 22 traitements, `last` nul, `degraded` faux.
  - `the_schedule_answers_during_a_turn` (daemon) : `sh.dispersal` verrouillé, étape `checks` en cours → réponse en moins de 1 s, `turn.step == "checks"`.
  - `an_unknown_span_is_refused` : `{ "span": 5 }` → `Err`.
  - `the_schedule_is_refused_remotely` (admin) : appel distant → « action réservée au tableau de bord local du Nœud ».
- [ ] **Step 2:** Lancer `schedule`, `daemon`, `admin` → échec. **Step 3:** Implémenter ; ajouter `"planification"` à `LOCAL_ONLY`. **Step 4:** Suite complète → PASS.
- [ ] **Step 5:** Commit `impl(node): deploiement.packaging — planification servie par l'API locale`.

### Task 6: Libellés (`impl/protocol`, catalogue partagé)

**Files:** Create `impl/connector/dashboard/i18n/part19.json` ; Régénérés : les deux `i18n.js`, `impl/protocol/src/i18n_catalog.rs`.

**Interfaces — Produces:** clés `schedule.step.<step>`, `schedule.job.<job>`, `schedule.help.<step>` (une phrase simple par étape), `schedule.wait.<code>`, `schedule.outcome.<code>`, `schedule.why.<code>`, `schedule.ui.*`, et le libellé fixe « Planification » (« Schedule », « 일정 »).

- [ ] **Step 1:** Écrire les lignes `[clé, français, anglais, coréen]` : une par variante de `Step`, `Job`, `Wait`, `Outcome` et `Why`. Modèle d'aide : « Le Nœud demande à ses partenaires de prouver qu'ils gardent bien les blocs confiés. »
- [ ] **Step 2:** `python impl/connector/dashboard/i18n/build.py` puis `node impl/connector/dashboard/i18n/test.js` → sans erreur ; `cargo test --manifest-path impl/protocol/Cargo.toml --test i18n` → PASS.
- [ ] **Step 3:** Commit `impl(protocol): deploiement.packaging — catalogue des langues (planification)`.

### Task 7: Écran

**Files:** Create `impl/node/dashboard/planification.html`, `planification.js` ; Modify `impl/node/src/daemon.rs` (`ASSETS`, `pages`), `impl/node/src/admin.rs` ; Test `impl/node/tests/{daemon,admin}.rs`.

**Interfaces — Consumes:** action `planification` (tâche 5), clés `schedule.*` (tâche 6).

- [ ] **Step 1: Tests en échec**
  - `the_schedule_page_is_expert_only` : `pages` contient `planification` (groupe « Système », avant `journal`, `cadre` = `planification.html`) ; `pages simples` ne le contient pas ; `assert_no_french(&st)`.
  - `the_schedule_page_is_not_listed_remotely` : l'opération distante `status` rend `pages` sans lui.
  - `every_schedule_code_has_a_label` : pour chaque variante, la clé `schedule.…` figure dans `dashboard/i18n.js`.
- [ ] **Step 2:** Lancer → échec.
- [ ] **Step 3:** Écran, sur le modèle de `flux.html` (jeton, thème, langue) : « En direct », frise SVG, tableau ; détail au clic et au clavier. Formes : point plein (fait), demi-point (partiel), croix (échec), losange creux (prévu), zone hachurée (arrêt). `live` toutes les 2 s, historique toutes les 30 s, rien si `document.hidden`. `degraded` : avertissement. Lire le skill `dataviz` avant la frise. Tout texte par `textContent`.
- [ ] **Step 4:** Tests → PASS.
- [ ] **Step 5:** Vérifier dans un navigateur, sur un Nœud local d'essai : clair et foncé, trois langues, 1 h et 7 jours, clavier, tour en cours puis attente, redémarrage visible. Joindre les captures au compte rendu.
- [ ] **Step 6:** Commit `impl(node): deploiement.packaging — écran Planification`.

### Task 8: Clôture

- [ ] **Step 1:** `cargo test` et `cargo clippy -- -D warnings` sur `impl/node` et `impl/protocol` ; `cargo test` sur `impl/connector` (catalogue partagé).
- [ ] **Step 2:** `impl/status.yml` (tests, note « livré » ; l'id reste `in_progress` pour ses autres travaux) et `verified_by` dans `manifest.yml` ; `mkdocs build --strict`.
- [ ] **Step 3:** Revue du diff par l'utilisateur, puis fusion seulement à sa demande. Après fusion : `scripts/consolidate_spec.py`, comme pour les livraisons précédentes.
