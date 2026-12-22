// Écran « Planification » du Nœud (deploiement.packaging#planification) :
// tour en cours, frise des passages et tableau des traitements programmés.
// Lecture seule. Tout texte passe par `textContent` ; les libellés viennent du
// catalogue (`schedule.*`), les codes du relevé de l'action `planification`.
"use strict";

const token = (() => {
  const t = new URLSearchParams(location.hash.slice(1)).get("token");
  try {
    if (t) localStorage.setItem("s3m-token", t);
    return t || localStorage.getItem("s3m-token") || "";
  } catch (_) {
    return t || "";
  }
})();
history.replaceState(null, "", location.pathname + location.search);

// Thème choisi dans le tableau de bord, sinon celui du système.
function applyTheme() {
  let t = "";
  try {
    t = localStorage.getItem("s3m-theme") || "";
  } catch (_) {}
  if (t === "clair") document.documentElement.dataset.theme = "light";
  else if (t === "fonce") document.documentElement.dataset.theme = "dark";
  else delete document.documentElement.dataset.theme;
}
applyTheme();
window.addEventListener("storage", applyTheme);

const tr = window.s3mT || ((s) => s);
const T = window.T || ((k) => k);
const U = (k, p) => T("schedule.ui." + k, p);
const LANG = window.s3mLang || "fr";
const LOCALE = { fr: "fr-FR", en: "en-GB", ko: "ko-KR" }[LANG] || "fr-FR";
document.documentElement.lang = LANG;

const LIVE_MS = 2000;
const HISTORY_MS = 30000;
const SPANS = [3600, 21600, 86400, 604800];
const STEPS = ["restore", "partners", "checks", "housekeeping", "dispersal", "snapshot", "end", "outside"];
// Part de la frise à droite de « maintenant ».
const FUTURE = 0.22;
// Passages plus proches que cela (en pixels) : un seul point.
const MERGE_PX = 11;
const SVG = "http://www.w3.org/2000/svg";
// Deux-points selon l'usage de la langue.
const SEP = LANG === "fr" ? " : " : ": ";
const nf = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 0 });
const $ = (id) => document.getElementById(id);

let live = null; // dernier état en direct
let full = null; // dernier historique
let span = 3600;
let onlyBad = false;
let selected = null; // { job, key } : passage ouvert dans le détail
const marksOf = new Map(); // traitement → marques dessinées, dans l'ordre du temps

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}
function svg(tag, attrs, parent) {
  const e = document.createElementNS(SVG, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}

// ------------------------------------------------------------ formats

function unit(n, u) {
  return new Intl.NumberFormat(LOCALE, { style: "unit", unit: u, unitDisplay: "short", maximumFractionDigits: 0 }).format(n);
}
// Les deux plus grandes unités utiles : « 3 min 20 s ».
function seconds(s) {
  s = Math.max(0, Math.round(s));
  const out = [];
  for (const [u, k] of [["day", 86400], ["hour", 3600], ["minute", 60], ["second", 1]]) {
    const n = Math.floor(s / k);
    if (out.length && !n) break;
    if (n || (k === 1 && !out.length)) out.push(unit(n, u));
    s -= n * k;
    if (out.length === 2) break;
  }
  return out.join(" ");
}
function duration(ms) {
  if (ms < 1) return "< " + unit(1, "millisecond");
  return ms < 1000 ? unit(ms, "millisecond") : seconds(ms / 1000);
}
// Heure seule aujourd'hui, date et heure sinon.
function when(t) {
  const d = new Date(t * 1000);
  const near = d.toDateString() === new Date((full || live).now * 1000).toDateString();
  return near ? d.toLocaleTimeString(LOCALE) : d.toLocaleString(LOCALE, { dateStyle: "short", timeStyle: "short" });
}
const jobName = (j) => T("schedule.job." + j);
const stepName = (s) => T("schedule.step." + s);
const outcomeName = (o) => T("schedule.outcome." + o);
const waitText = (w) => T("schedule.wait." + w.code, { usable: w.usable ?? 0, needed: w.needed ?? 0 });
// Raison de l'attente, et ce qui attend.
const waitFull = (j) => waitText(j.wait) + (j.backlog ? " · " + U("backlog", { n: nf.format(j.backlog) }) : "");
function nextText(j) {
  if (j.next) return U("earliest", { at: when(j.next) });
  // Un code d'attente dit mieux que « rien » pourquoi aucune heure n'est donnée.
  return j.wait.code === "nothing" ? U("on_demand") : "—";
}
// Dernier passage avec travail, et dernier passage à vide s'il est plus récent.
const lastRun = (j) => (j.last ? when(j.last.at) : "");
const lastIdle = (j) => (j.last_idle && !(j.last && j.last.at >= j.last_idle) ? U("idle_pass", { at: when(j.last_idle) }) : "");
const lastText = (j) => [lastRun(j), lastIdle(j)].filter(Boolean).join(" · ") || U("never");

// ------------------------------------------------------------ marques

// Une forme par issue : point, demi-point, croix, losange creux.
function shape(kind, x, parent, y = 13) {
  if (kind === "done") svg("circle", { cx: x, cy: y, r: 5, class: "done" }, parent);
  if (kind === "partial") {
    svg("circle", { cx: x, cy: y, r: 4.5, class: "half-ring" }, parent);
    svg("path", { d: `M${x} ${y - 4.5}a4.5 4.5 0 0 0 0 9z`, class: "half" }, parent);
  }
  if (kind === "failed") svg("path", { d: `M${x - 4} ${y - 4}l8 8m0 -8l-8 8`, class: "cross" }, parent);
  if (kind === "planned") svg("path", { d: `M${x} ${y - 6}l6 6l-6 6l-6 -6z`, class: "planned" }, parent);
}
// Échec seulement si aucun passage n'a abouti, même en partie.
const worst = (ok, partial, bad) => (partial || (ok && bad) ? "partial" : bad ? "failed" : "done");

// Passages d'un traitement, regroupés quand ils se toucheraient à l'écran.
function clusters(j, px) {
  const items = j.runs.map((r) => ({ from: r.at, to: r.at, kind: r.outcome, runs: [r], ok: r.outcome === "done" ? 1 : 0, bad: r.outcome === "done" ? 0 : 1, busy: r.busy_ms }));
  for (const [at, ok, partial, bad, busy] of j.buckets) items.push({ from: at, to: Math.min(full.now, at + full.bucket_s), kind: worst(ok, partial, bad), runs: [], ok, bad: partial + bad, busy, bucket: true });
  items.sort((a, b) => a.from - b.from);
  const out = [];
  for (const m of items) {
    const p = out[out.length - 1];
    if (p && px(m.from) - px(p.from) < MERGE_PX) {
      p.to = Math.max(p.to, m.to);
      p.runs.push(...m.runs);
      p.ok += m.ok;
      p.bad += m.bad;
      p.busy += m.busy;
      p.bucket = p.bucket || m.bucket;
      // Un échec isolé parmi des réussites reste visible comme « partiel ».
      if (p.kind !== m.kind) p.kind = "partial";
    } else out.push({ ...m, runs: [...m.runs] });
  }
  // Filtre après regroupement : les points gardés ne changent pas de forme.
  return onlyBad ? out.filter((m) => m.kind !== "done") : out;
}

function markTitle(j, m) {
  if (m.kind === "planned") return U("planned") + SEP + when(m.from);
  const range = m.to > m.from ? when(m.from) + " – " + when(m.to) : when(m.from);
  const what = m.ok + m.bad > 1 ? U("group", { n: nf.format(m.ok + m.bad), bad: nf.format(m.bad) }) : outcomeName(m.kind);
  return range + " · " + what + " · " + duration(m.busy);
}

// ------------------------------------------------------------ en direct

function renderLive() {
  const { turn, last_turn: last, jobs, now } = live;
  const headline = $("headline");
  if (turn.running) headline.textContent = U("running", { d: seconds(now - turn.since) });
  else headline.textContent = turn.next_at > now ? U("next", { d: seconds(turn.next_at - now) }) : U("starting");
  $("last-turn").textContent = last ? U("last_turn", { at: when(last.at), d: duration(last.busy_ms) }) : U("no_turn");

  // Entre deux tours : les étapes du dernier tour, avec leur durée.
  const steps = turn.running || !last ? turn.steps : last.steps;
  const box = $("steps");
  for (const [s, state, ms] of steps) {
    let li = box.querySelector(`[data-step="${s}"]`);
    if (!li) {
      li = el("li");
      li.dataset.step = s;
      const b = el("button");
      b.type = "button";
      b.append(el("span", "name", stepName(s)), el("span", "muted state"));
      b.addEventListener("click", () => showStep(s));
      li.append(b);
      box.append(li);
    }
    li.className = state;
    if (state === "running") li.setAttribute("aria-current", "step");
    else li.removeAttribute("aria-current");
    const sign = { done: "✓ ", running: "▶ ", todo: "", skipped: "– " }[state];
    li.querySelector(".state").textContent = sign + (state === "done" && ms !== null ? duration(ms) : T("schedule.state." + state));
    li.title = stepName(s) + SEP + T("schedule.state." + state);
  }
  const help = $("help");
  help.replaceChildren();
  if (turn.running && turn.step && turn.step !== "outside") {
    help.append(T("schedule.help." + turn.step));
    if (turn.progress && turn.progress[1]) {
      const [n, total] = turn.progress;
      const p = el("progress");
      p.max = total;
      p.value = n;
      const label = U("progress", { job: turn.job ? jobName(turn.job) : stepName(turn.step), n: nf.format(n), total: nf.format(total) });
      p.setAttribute("aria-label", label);
      help.append(" " + label, p);
    }
  }
  const out = $("outside");
  out.replaceChildren(el("b", null, stepName("outside")));
  for (const j of jobs.filter((x) => x.step === "outside")) out.append(el("span", null, jobName(j.job) + SEP + (j.next ? U("earliest", { at: when(j.next) }) : waitText(j.wait))));
}

function showStep(s) {
  // Lignes masquées par « Anomalies seulement » : le filtre est levé.
  if (onlyBad) {
    onlyBad = $("anomalies").checked = false;
    renderHistory();
  }
  const head = $("chart").querySelector(`[data-group="${s}"]`);
  if (!head) return;
  head.scrollIntoView({ block: "center", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  head.classList.remove("flash");
  void head.offsetWidth;
  head.classList.add("flash");
  head.focus({ preventScroll: true });
}

// ------------------------------------------------------------ frise

const isBad = (j) => j.late || j.runs.some((r) => r.outcome !== "done") || j.buckets.some((b) => b[2] + b[3] > 0);

// Graduations rondes en heure locale.
function ticks(from, to) {
  const step = { 3600: 600, 21600: 3600, 86400: 14400, 604800: 86400 }[span];
  const off = new Date(from * 1000).getTimezoneOffset() * 60;
  const out = [];
  for (let t = Math.ceil((from - off) / step) * step + off; t <= to; t += step) out.push(t);
  return out;
}

function renderHistory() {
  $("degraded").hidden = !full.degraded;
  const chart = $("chart");
  const focus = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.focus : null;
  chart.replaceChildren();
  marksOf.clear();
  const jobs = full.jobs.filter((j) => !onlyBad || isBad(j));
  $("empty").hidden = jobs.length > 0;
  $("pick").hidden = jobs.length === 0;
  if (jobs.length) {
    const axis = el("div", "line");
    axis.id = "axis";
    axis.setAttribute("aria-hidden", "true");
    const scale = el("div", "plot");
    axis.append(el("div", "job"), scale);
    chart.append(axis);
    const width = scale.clientWidth;
    const here = width * (1 - FUTURE);
    const from = full.now - span;
    const px = (t) => (here * (t - from)) / span;
    for (const t of ticks(from, full.now + span * (FUTURE / (1 - FUTURE)))) {
      const x = px(t);
      if (Math.abs(x - here) < 60 || x < 20 || x > width - 24) continue;
      const d = new Date(t * 1000);
      const s = el("span", null, span > 86400 ? d.toLocaleDateString(LOCALE, { weekday: "short", day: "numeric" }) : d.toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" }));
      s.style.left = x + "px";
      scale.append(s);
    }
    const n = el("span", "here", U("now"));
    n.style.left = here + "px";
    scale.append(n);
    for (const s of STEPS) {
      const rows = jobs.filter((j) => j.step === s);
      if (!rows.length) continue;
      const g = el("div", "group", stepName(s));
      g.dataset.group = s;
      g.dataset.focus = "g:" + s;
      g.tabIndex = -1;
      chart.append(g);
      for (const j of rows) chart.append(row(j, px, here, width));
    }
  }
  if (focus) {
    const again = chart.querySelector(`[data-focus="${focus}"]`);
    if (again) again.focus({ preventScroll: true });
  }
  renderTable(jobs);
  if (selected) refreshDetail();
}

function row(j, px, here, width) {
  const line = el("div", "line" + (j.late ? " late" : ""));
  const name = el("div", "job");
  name.append(el("span", null, jobName(j.job)));
  name.title = jobName(j.job);
  if (j.late) name.append(el("span", "late-tag", U("late")));
  const plot = el("div", "plot");
  plot.tabIndex = 0;
  plot.dataset.focus = "j:" + j.job;
  plot.setAttribute("role", "group");
  plot.setAttribute("aria-label", jobName(j.job) + " · " + lastText(j) + " · " + waitText(j.wait));
  for (const [a, b] of full.stops) {
    const x0 = Math.max(0, px(a));
    const x1 = Math.min(here, px(b));
    if (x1 <= x0) continue;
    const z = el("div", "stop hatch");
    z.style.left = x0 + "px";
    z.style.width = Math.max(2, x1 - x0) + "px";
    z.title = U("stopped_range", { from: when(a), to: when(b) });
    plot.append(z);
  }
  const now = el("div", "now");
  now.style.left = here + "px";
  plot.append(now);
  const g = svg("svg", { "aria-hidden": "true" }, plot);
  const marks = clusters(j, px).map((m) => ({ ...m, x: Math.min(here - 6, Math.max(6, px((m.from + m.to) / 2))) }));
  if (j.next && !onlyBad) marks.push({ kind: "planned", from: j.next, to: j.next, x: Math.min(width - 8, Math.max(here + 8, px(j.next))) });
  for (const m of marks) {
    m.key = m.kind === "planned" ? "next" : String(m.from);
    const e = svg("g", { class: "mark" }, g);
    m.el = e;
    shape(m.kind, m.x, e);
    svg("rect", { x: m.x - 9, y: 2, width: 18, height: 22, rx: 3, class: "hit" }, e);
    e.addEventListener("click", () => select(j.job, m.key));
    e.addEventListener("mousemove", (ev) => tip(ev, jobName(j.job) + " — " + markTitle(j, m)));
    e.addEventListener("mouseleave", () => ($("tip").hidden = true));
  }
  marksOf.set(j.job, marks);
  // Échéance au-delà du bord droit : son heure est écrite, le losange ne la situe plus.
  const far = j.next && !onlyBad && px(j.next) > width - 8;
  if (!j.next || far) {
    const w = el("div", "waiting" + (far ? " far" : ""), far ? when(j.next) + " ›" : waitFull(j));
    w.style.left = here + "px";
    w.title = w.textContent;
    plot.append(w);
  }
  plot.addEventListener("keydown", (ev) => {
    if (!marks.length) return;
    const i = selected && selected.job === j.job ? marks.findIndex((m) => m.key === selected.key) : -1;
    const to = { ArrowRight: Math.min(marks.length - 1, i + 1), ArrowLeft: i < 0 ? marks.length - 1 : Math.max(0, i - 1), Home: 0, End: marks.length - 1, Enter: i < 0 ? marks.length - 1 : i }[ev.key];
    if (to === undefined) return;
    ev.preventDefault();
    select(j.job, marks[to].key);
  });
  line.append(name, plot);
  return line;
}

function tip(ev, text) {
  const t = $("tip");
  t.textContent = text;
  t.hidden = false;
  t.style.left = Math.max(4, Math.min(ev.clientX + 12, innerWidth - t.offsetWidth - 8)) + "px";
  t.style.top = Math.min(ev.clientY + 14, innerHeight - t.offsetHeight - 8) + "px";
}

// ------------------------------------------------------------ détail

function select(job, key) {
  selected = { job, key };
  refreshDetail();
}
function closeDetail() {
  const job = selected && selected.job;
  selected = null;
  refreshDetail();
  const p = job && $("chart").querySelector(`[data-focus="j:${job}"]`);
  if (p) p.focus({ preventScroll: true });
}

function refreshDetail() {
  document.querySelectorAll(".mark.sel").forEach((e) => e.classList.remove("sel"));
  const box = $("detail");
  const marks = selected && marksOf.get(selected.job);
  // Regroupement refait depuis : le passage est cherché dans son nouveau point.
  const m = marks && (marks.find((x) => x.key === selected.key) || marks.find((x) => x.kind !== "planned" && x.from <= Number(selected.key) && x.to >= Number(selected.key)));
  const j = m && full.jobs.find((x) => x.job === selected.job);
  box.hidden = !m;
  if (!m) return;
  m.el.classList.add("sel");
  // Inchangé : pas de nouvelle annonce au lecteur d'écran.
  const sig = JSON.stringify([selected, m.from, m.to, m.ok, m.bad, m.runs, j.wait, j.backlog]);
  if (box.dataset.sig === sig) return;
  box.dataset.sig = sig;
  const top = box.scrollTop;
  box.replaceChildren();
  const x = el("button", "close", "×");
  x.type = "button";
  x.title = tr("Fermer");
  x.setAttribute("aria-label", tr("Fermer"));
  x.addEventListener("click", closeDetail);
  box.append(x, el("h2", null, jobName(j.job)));
  const dl = (rows) => {
    const d = el("dl");
    for (const [k, v] of rows) if (v) d.append(el("dt", null, k), el("dd", null, v));
    box.append(d);
  };
  if (m.kind === "planned") {
    dl([
      [U("planned"), when(m.from)],
      [U("col_wait"), waitFull(j)],
    ]);
    return;
  }
  if (m.bucket || m.runs.length > 1) box.append(el("p", "muted", markTitle(j, m)));
  const shown = m.runs.slice(-20).reverse();
  for (const r of shown)
    dl([
      [U("began"), new Date(r.at * 1000).toLocaleString(LOCALE)],
      [U("col_ms"), duration(r.busy_ms)],
      [U("col_result"), outcomeName(r.outcome) + " · " + U("counts", { ok: nf.format(r.ok), bad: nf.format(r.failed) })],
      [U("col_why"), T("schedule.why." + r.why)],
      [U("col_peers"), (r.peers || []).join(", ")],
      [U("col_error"), r.error ? tr(r.error) : ""],
    ]);
  if (m.runs.length > shown.length) box.append(el("p", "muted", "+ " + nf.format(m.runs.length - shown.length)));
  box.scrollTop = top;
}

// ------------------------------------------------------------ tableau

function renderTable(jobs) {
  const t = $("table");
  t.replaceChildren();
  t.setAttribute("aria-label", U("history"));
  const head = el("tr");
  for (const [k, c] of [["col_task"], ["col_last"], ["col_ms", "num"], ["col_result"], ["col_next"], ["col_wait"]]) {
    const h = el("th", c, U(k));
    h.scope = "col";
    head.append(h);
  }
  const th = el("thead");
  th.append(head);
  const body = el("tbody");
  for (const j of jobs) {
    const r = el("tr");
    const l = j.last;
    const ran = l && l.outcome;
    const name = el("th", null, jobName(j.job));
    name.scope = "row";
    if (j.late) name.append(el("span", "late-tag", U("late")));
    const result = el("td", null, ran ? outcomeName(l.outcome) + " · " + U("counts", { ok: nf.format(l.ok), bad: nf.format(l.failed) }) : "—");
    if (ran && l.error) result.append(el("div", "muted", tr(l.error)));
    if (j.idle) result.append(el("div", "muted", U("idle_count", { n: nf.format(j.idle) })));
    const last = el("td", null, lastRun(j) || lastText(j));
    if (l && lastIdle(j)) last.append(el("div", "muted", lastIdle(j)));
    r.append(name, last, el("td", "num", ran ? duration(l.busy_ms) : "—"), result, el("td", null, nextText(j)), el("td", null, waitFull(j)));
    body.append(r);
  }
  t.append(th, body);
}

// ------------------------------------------------------------ données

async function ask(body) {
  const r = await fetch("/api/action/planification", {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

let liveBusy = false;
let asked = 0;
function failed(e) {
  $("err").hidden = false;
  // Erreur réseau : le Nœud ne répond pas ; sinon, sa réponse.
  $("err").textContent = e instanceof TypeError ? U("unreachable") : tr(String(e.message || e));
}
async function pollLive() {
  if (document.hidden || liveBusy) return;
  liveBusy = true;
  try {
    live = await ask({ live: true });
    $("err").hidden = true;
    $("stamp").textContent = tr("mis à jour") + " " + new Date().toLocaleTimeString(LOCALE);
    renderLive();
  } catch (e) {
    failed(e);
  } finally {
    liveBusy = false;
  }
}
async function pollHistory() {
  if (document.hidden) return;
  const n = ++asked;
  try {
    const v = await ask({ span });
    // Réponse dépassée par une demande plus récente (autre période).
    if (n !== asked) return;
    full = v;
    if (!live) live = v;
    renderHistory();
  } catch (e) {
    if (n === asked) failed(e);
  }
}

// ------------------------------------------------------------ montage

document.title = $("title").textContent = T("label.schedule");
$("live-title").textContent = U("live");
$("history-title").textContent = U("history");
$("anomalies-label").textContent = U("anomalies");
$("degraded").textContent = U("degraded");
$("empty").textContent = U("no_anomaly");
$("pick").textContent = U("pick");
for (const s of SPANS) {
  const b = el("button", null, unit(...(s > 86400 ? [7, "day"] : [s / 3600, "hour"])));
  b.type = "button";
  b.setAttribute("aria-pressed", String(s === span));
  b.addEventListener("click", () => {
    span = s;
    for (const x of $("spans").children) x.setAttribute("aria-pressed", String(x === b));
    pollHistory();
  });
  $("spans").append(b);
}
for (const [k, label] of [["done", outcomeName("done")], ["partial", outcomeName("partial")], ["failed", outcomeName("failed")], ["planned", U("planned")]]) {
  const s = el("span");
  shape(k, 7, svg("svg", { viewBox: "0 0 14 14", "aria-hidden": "true" }, s), 7);
  s.append(label);
  $("legend").append(s);
}
{
  const s = el("span");
  s.append(el("i", "hatch"), U("stopped"));
  $("legend").append(s);
}
$("anomalies").addEventListener("change", (e) => {
  onlyBad = e.target.checked;
  if (full) renderHistory();
});
document.addEventListener("keydown", (e) => e.key === "Escape" && selected && closeDetail());
document.addEventListener("visibilitychange", () => {
  if (document.hidden) return;
  pollLive();
  pollHistory();
});
let drawn = 0;
new ResizeObserver(() => {
  const w = $("chart").clientWidth;
  if (full && w !== drawn) renderHistory();
  drawn = w;
}).observe($("chart"));
pollLive();
pollHistory();
setInterval(pollLive, LIVE_MS);
setInterval(pollHistory, HISTORY_MS);
