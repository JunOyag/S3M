// Écran « Monitoring » du Nœud (deploiement.monitoring) : usage de la machine
// sur 24 h, un panneau par unité, et seuils d'alerte. Tout texte passe par
// `textContent` ; les libellés viennent du catalogue (`mon.*`).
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

// Choix gardés dans ce navigateur.
function recall(k, allowed) {
  try {
    const v = localStorage.getItem("s3m-monitoring-" + k);
    return allowed.includes(v) ? v : allowed[0];
  } catch (_) {
    return allowed[0];
  }
}
function remember(k, v) {
  try {
    localStorage.setItem("s3m-monitoring-" + k, v);
  } catch (_) {}
}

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
const M = (k, p) => T("mon." + k, p);
const LANG = window.s3mLang || "fr";
const LOCALE = { fr: "fr-FR", en: "en-GB", ko: "ko-KR" }[LANG] || "fr-FR";
const UNITS = { fr: ["o", "Kio", "Mio", "Gio", "Tio"], en: ["B", "KiB", "MiB", "GiB", "TiB"], ko: ["바이트", "KiB", "MiB", "GiB", "TiB"] }[LANG] || ["o", "Kio", "Mio", "Gio", "Tio"];
document.documentElement.lang = LANG;

const DAY = 86400;
const SPANS = [DAY, 21600, 7200, 1800, 300];
const LIVE_MS = 5000;
const H = 118; // hauteur d'un panneau
const LEFT = 78; // largeur de l'échelle
const TOP = 6;
const BOTTOM = 6;
const SVG = "http://www.w3.org/2000/svg";
const $ = (id) => document.getElementById(id);
const nf1 = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 1 });
const nf2 = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 2 });

let data = null; // dernière réponse, complétée au fil du direct
let span = DAY; // fenêtre qui suit l'instant présent…
let zoom = null; // … ou période choisie { from, to }
let step = 0; // 0 : tranche automatique
let amount = recall("amount", ["pct", "size"]);
let io = recall("io", ["rate", "volume"]);
let degrees = recall("degrees", ["c", "f"]);
const hidden = new Set(); // disques masqués
let cursor = null; // tranche survolée
let busy = false;
let tableOpen = false;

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

function bytes(n) {
  let i = 0;
  while (n >= 1024 && i < UNITS.length - 1) {
    n /= 1024;
    i++;
  }
  return nf1.format(n) + " " + UNITS[i];
}
const percent = (v) => nf1.format(v) + " %";
// Débits toujours en Mio/s (deploiement.monitoring#mesures).
const speed = (v) => nf2.format(v / 1048576) + " " + UNITS[2] + "/s";
const temperature = (c) => nf1.format(degrees === "f" ? c * 1.8 + 32 : c) + (degrees === "f" ? " °F" : " °C");
function clock(t, seconds) {
  return new Date(t * 1000).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit", ...(seconds ? { second: "2-digit" } : {}) });
}
function moment(t) {
  return new Date(t * 1000).toLocaleString(LOCALE, { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", ...(data.step < 60 ? { second: "2-digit" } : {}) });
}
function lasting(s) {
  const [n, u] = s >= 3600 ? [s / 3600, "hour"] : s >= 60 ? [s / 60, "minute"] : [s, "second"];
  return new Intl.NumberFormat(LOCALE, { style: "unit", unit: u, unitDisplay: "short" }).format(n);
}

// ------------------------------------------------------------ données

async function action(name, body) {
  const r = await fetch("/api/action/" + encodeURIComponent(name), {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  if (!r.ok) throw new Error(tr(await r.text()));
  return r.json();
}

// Ajoute la fin relue à l'historique affiché : seules les dernières tranches
// circulent à chaque relevé.
function merge(old, tail) {
  const at = (tail.from - old.from) / tail.step;
  const drop = Math.max(0, at + tail.slots - old.slots);
  const join = (a, b) => (a ? a.slice(0, at) : new Array(at).fill(null)).concat(b).slice(drop);
  const all = (a, b) => Object.fromEntries(Object.keys(b).map((k) => [k, join(a && a[k], b[k])]));
  const before = new Map(old.disks.map((d) => [d.id, d.series]));
  return {
    ...tail,
    steps: old.steps,
    from: old.from + drop * tail.step,
    slots: at + tail.slots - drop,
    series: all(old.series, tail.series),
    disks: tail.disks.map((d) => ({ ...d, series: all(before.get(d.id), d.series) })),
  };
}

async function load(full) {
  if (busy) return full && setTimeout(() => load(true), 100);
  busy = true;
  try {
    const q = zoom ? { from: zoom.from, to: zoom.to } : { from: Math.floor(Date.now() / 1000) - span };
    if (zoom === null && data && !full) {
      const last = data.from + (data.slots - 1) * data.step;
      const tail = await action("monitoring", { from: last - data.step, step: data.step });
      // Trou plus long que la fenêtre (page en veille) : tout relire.
      if (tail.step !== data.step || tail.from > last || tail.from < data.from) return setTimeout(() => load(true), 0);
      data = merge(data, tail);
    } else {
      // Heure du Nœud, pas celle du navigateur.
      if (!zoom && data) q.from = data.now - span;
      if (step) q.step = step;
      data = await action("monitoring", q);
    }
    $("err").hidden = true;
    render(full);
  } catch (e) {
    $("err").textContent = M("unreachable") + " " + e.message;
    $("err").hidden = false;
  } finally {
    busy = false;
  }
}

// ------------------------------------------------------------ panneaux

// Une courbe : moyenne (trait), maximum (bande) ; `fmt` donne l'unité.
function panels() {
  const s = data.series;
  const pct = amount === "pct";
  const share = (a) => a.map((v) => (v === null || !data.mem_total ? null : (100 * v) / data.mem_total));
  const out = [
    {
      name: M("cpu"), fmt: percent, max: 100, limit: data.thresholds.cpu,
      lines: [{ name: M("machine"), v: s.cpu, m: s.cpu_max }, { name: M("s3m"), v: s.cpu_s3m, m: s.cpu_s3m_max }],
    },
    {
      name: M("temperature"), fmt: temperature, none: data.temperature ? null : M("no_temperature"),
      lines: [{ name: M("cpu"), v: s.temp, m: s.temp_max }],
    },
    {
      name: M("memory") + (data.mem_total ? " · " + bytes(data.mem_total) : ""), fmt: pct ? percent : bytes, max: pct ? 100 : data.mem_total,
      limit: pct ? data.thresholds.memory : null,
      lines: pct
        ? [{ name: M("used"), v: s.mem_pct, m: s.mem_pct_max }, { name: M("s3m"), v: share(s.mem_s3m) }]
        : [{ name: M("used"), v: s.mem }, { name: M("s3m"), v: s.mem_s3m }],
    },
  ];
  for (const d of data.disks) {
    if (hidden.has(d.id)) continue;
    const none = d.available ? null : M("no_disk");
    out.push({
      name: M("disk", { id: d.id }) + (d.total ? " · " + bytes(d.total) : ""), fmt: pct ? percent : bytes, max: pct ? 100 : d.total, none,
      limit: pct ? d.limit : null, lines: [{ name: M("used"), v: pct ? d.series.pct : d.series.used }],
    });
    out.push({
      name: M(io === "rate" ? "disk_rate" : "disk_volume", { id: d.id }), fmt: io === "rate" ? speed : bytes, floor: 1048576, none,
      lines: ["read", "write"].map((k) => (io === "rate" ? { name: M(k), v: d.series[k], m: d.series[k + "_max"] } : { name: M(k), v: d.series[k + "_bytes"] })),
    });
  }
  out.push({
    name: M("network"), fmt: speed, floor: 102400,
    lines: [{ name: M("received"), v: s.rx, m: s.rx_max }, { name: M("sent"), v: s.tx, m: s.tx_max }],
  });
  return out;
}

const x0 = () => (zoom ? zoom.from : data.now - span);
const x1 = () => (zoom ? zoom.to : data.now);
function scale(width) {
  const [a, b] = [Math.max(x0(), data.from), x1()];
  const w = width - LEFT - 8;
  return { x: (t) => LEFT + ((t - a) / (b - a)) * w, t: (x) => a + ((x - LEFT) / w) * (b - a), a, b, right: LEFT + w };
}

// Graduation ronde : 1, 2 ou 5 fois une puissance (de 1024 pour les octets).
function nice(max, fmt) {
  let k = 1;
  if (fmt === bytes || fmt === speed) while (max / k > 1024) k *= 1024;
  const raw = max / k / 2;
  const p = 10 ** Math.floor(Math.log10(raw));
  return [1, 2, 5, 10].map((m) => m * p).find((m) => m >= raw) * k;
}

function drawPanel(p, sc, box) {
  const head = el("div", "head");
  head.appendChild(el("span", "name", p.name));
  box.appendChild(head);
  if (p.none) {
    box.appendChild(el("div", "none", p.none));
    return;
  }
  p.lines.forEach((l, i) => {
    const leg = el("span", "leg");
    const key = svg("svg", { "aria-hidden": "true" }, leg);
    svg("path", { d: "M1 4H21", class: "line " + "ab"[i] }, key);
    leg.appendChild(document.createTextNode(l.name));
    head.appendChild(leg);
  });
  const g = svg("svg", { class: "plot", role: "img", "aria-label": p.name }, box);
  let min = 0;
  let max = p.max || 0;
  if (!p.max) {
    for (const l of p.lines) for (const v of l.m || l.v) if (v > max) max = v;
    max = Math.max(max, p.floor || 0);
  }
  const deg = p.fmt === temperature;
  if (deg) max = Math.max(60, Math.ceil(max / 20) * 20);
  const tick = p.fmt === percent ? 50 : deg ? max / 2 : nice(max || 1, p.fmt);
  if (!p.max) max = Math.max(max * 1.05, tick);
  const y = (v) => TOP + (1 - (v - min) / (max - min || 1)) * (H - TOP - BOTTOM);
  for (let v = 0; v <= max + 1e-9; v += tick) {
    svg("line", { x1: LEFT, x2: sc.right, y1: y(v), y2: y(v), class: "grid" }, g);
    svg("text", { x: LEFT - 8, y: y(v) + 4, "text-anchor": "end" }, g).textContent = p.fmt(v);
  }
  gaps(sc, g);
  const clip = (t) => Math.min(sc.b, Math.max(sc.a, t));
  p.lines.forEach((l, i) => {
    // Un segment par suite de relevés sans trou.
    let run = [];
    const flush = () => {
      if (!run.length) return;
      const at = (j) => sc.x(clip(data.from + (j + 0.5) * data.step));
      if (l.m) {
        const up = run.map((j) => `${at(j)} ${y(Math.min(max, l.m[j]))}`);
        const down = run.map((j) => `${at(j)} ${y(Math.min(max, l.v[j]))}`).reverse();
        svg("path", { d: "M" + up.concat(down).join("L") + "Z", class: "band f" + "ab"[i] }, g);
      }
      const pts = run.map((j) => `${at(j)} ${y(Math.min(max, l.v[j]))}`);
      if (pts.length === 1) pts.push(`${at(run[0]) + 0.01} ${y(Math.min(max, l.v[run[0]]))}`);
      svg("path", { d: "M" + pts.join("L"), class: "line " + "ab"[i] }, g);
      run = [];
    };
    l.v.forEach((v, j) => (v === null ? flush() : run.push(j)));
    flush();
  });
  if (p.limit && p.limit.on) {
    const v = p.limit.pct;
    svg("line", { x1: LEFT, x2: sc.right, y1: y(v), y2: y(v), class: "limit" }, g);
    svg("text", { x: sc.right - 4, y: y(v) + 12, "text-anchor": "end", class: "limit-t" }, g).textContent = M("limit_at", { n: v });
  }
  p.y = (v) => y(Math.min(max, v));
  p.g = g;
}

// Périodes sans relevé : Nœud arrêté ou machine en veille.
function gaps(sc, g) {
  const defs = svg("defs", {}, g);
  const h = svg("pattern", { id: "hatch", width: 7, height: 7, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, defs);
  svg("rect", { width: 3, height: 7, fill: "var(--hatch)" }, h);
  const v = data.series.cpu;
  for (let i = 0; i < v.length; i++) {
    if (v[i] !== null) continue;
    let j = i;
    while (j + 1 < v.length && v[j + 1] === null) j++;
    const a = Math.max(sc.a, data.from + i * data.step);
    // Tranche en cours pas encore relevée : pas un trou.
    const b = Math.min(sc.b, data.from + (j + 1) * data.step);
    if (b > a && !(j === v.length - 1 && data.now - a < Math.max(15, data.step))) {
      svg("rect", { x: sc.x(a), y: TOP, width: sc.x(b) - sc.x(a), height: H - TOP - BOTTOM, class: "gap" }, g);
    }
    i = j;
  }
}

function drawAxis(sc, box) {
  const g = svg("svg", { class: "axis", "aria-hidden": "true" }, box);
  const every = [5, 15, 30, 60, 300, 600, 900, 1800, 3600, 7200, 10800, 14400].find((s) => ((sc.b - sc.a) / s) * 75 < sc.right - LEFT) || 21600;
  // Heures rondes dans le fuseau du navigateur.
  const zone = new Date(sc.a * 1000).getTimezoneOffset() * 60;
  for (let t = Math.ceil((sc.a - zone) / every) * every + zone; t <= sc.b; t += every) {
    const x = sc.x(t);
    if (x < LEFT + 12 || x > sc.right - 12) continue;
    svg("line", { x1: x, x2: x, y1: 0, y2: 4, class: "grid" }, g);
    svg("text", { x, y: 15, "text-anchor": "middle" }, g).textContent = clock(t, every < 60);
  }
}

let shown = []; // panneaux dessinés
let sc = null;
function draw() {
  const box = $("charts");
  const width = box.clientWidth;
  if (!data || !width) return;
  sc = scale(width);
  box.textContent = "";
  shown = panels();
  for (const p of shown) {
    const d = el("div", "panel");
    box.appendChild(d);
    drawPanel(p, sc, d);
  }
  drawAxis(sc, box);
  point();
}

// ------------------------------------------------------------ curseur et zoom

function point(ev) {
  for (const e of document.querySelectorAll(".hair, .dot")) e.remove();
  const tip = $("tip");
  if (cursor === null || !data || cursor < 0 || cursor >= data.slots) {
    tip.hidden = true;
    return;
  }
  const t = data.from + cursor * data.step;
  const x = sc.x(Math.min(sc.b, Math.max(sc.a, t + data.step / 2)));
  tip.textContent = "";
  tip.appendChild(el("div", "t", data.step < 60 ? moment(t) : M("between", { a: moment(t), b: clock(t + data.step) })));
  const table = el("table");
  let any = false;
  for (const p of shown) {
    if (!p.g) continue;
    svg("line", { x1: x, x2: x, y1: TOP, y2: H - BOTTOM, class: "hair" }, p.g);
    p.lines.forEach((l, i) => {
      const v = l.v[cursor];
      if (v === null || v === undefined) return;
      any = true;
      svg("circle", { cx: x, cy: p.y(v), r: 4, class: "dot f" + "ab"[i] }, p.g);
      const row = el("tr");
      row.appendChild(el("td", "n", p.fmt(v)));
      row.appendChild(el("td", "", p.name.split(" · ")[0] + " · " + l.name));
      row.appendChild(el("td", "muted", l.m && data.step > 5 ? M("max", { v: p.fmt(l.m[cursor]) }) : ""));
      table.appendChild(row);
    });
  }
  tip.appendChild(any ? table : el("div", "muted", M("no_reading")));
  tip.hidden = false;
  const r = $("charts").getBoundingClientRect();
  const left = r.left + x;
  const w = tip.offsetWidth;
  tip.style.left = Math.max(6, left + 16 + w > innerWidth ? left - 16 - w : left + 16) + "px";
  const top = ev ? ev.clientY - tip.offsetHeight / 2 : Math.max(6, r.top);
  tip.style.top = Math.min(innerHeight - tip.offsetHeight - 6, Math.max(6, top)) + "px";
}
const slotAt = (x) => Math.floor((sc.t(x) - data.from) / data.step);

function setZoom(a, b) {
  // Au moins une minute, dans les 24 h.
  [a, b] = [Math.floor(Math.min(a, b)), Math.ceil(Math.max(a, b))];
  if (b - a < 60) [a, b] = [Math.round((a + b) / 2) - 30, Math.round((a + b) / 2) + 30];
  b = Math.min(b, data.now);
  a = Math.max(data.now - DAY, Math.min(a, b - 60));
  zoom = { from: a, to: b };
  fitStep(b - a);
  cursor = null;
  load(true);
}
// Tranche choisie trop fine pour la nouvelle fenêtre : retour à l'automatique.
function fitStep(s) {
  if (step && s / step > 1500) step = 0;
}
function follow(s) {
  span = s;
  zoom = null;
  fitStep(s);
  cursor = null;
  load(true);
}

function wire() {
  const box = $("charts");
  let drag = null;
  const at = (ev) => Math.min(sc.right, Math.max(LEFT, ev.clientX - box.getBoundingClientRect().left));
  box.addEventListener("pointerdown", (ev) => {
    if (!sc || ev.button || !ev.target.closest("svg.plot")) return;
    drag = at(ev);
    box.setPointerCapture(ev.pointerId);
  });
  box.addEventListener("pointermove", (ev) => {
    if (!sc) return;
    if (drag === null && !ev.target.closest("svg.plot")) return leave();
    const x = at(ev);
    cursor = Math.min(data.slots - 1, Math.max(0, slotAt(x)));
    point(ev);
    for (const e of document.querySelectorAll(".sel")) e.remove();
    if (drag !== null && Math.abs(x - drag) > 4) {
      for (const p of shown) if (p.g) svg("rect", { x: Math.min(x, drag), width: Math.abs(x - drag), y: TOP, height: H - TOP - BOTTOM, class: "sel" }, p.g);
    }
  });
  const leave = () => {
    cursor = null;
    point();
  };
  box.addEventListener("pointerleave", () => drag === null && leave());
  box.addEventListener("pointerup", (ev) => {
    if (drag === null) return;
    const [a, b] = [drag, at(ev)];
    drag = null;
    for (const e of document.querySelectorAll(".sel")) e.remove();
    if (Math.abs(a - b) > 8) setZoom(sc.t(a), sc.t(b));
  });
  box.addEventListener("pointercancel", () => {
    drag = null;
    draw();
  });
  // Clavier : flèches pour le curseur, + et − pour le zoom autour de lui.
  box.addEventListener("keydown", (ev) => {
    if (!data) return;
    const cur = cursor === null ? data.slots - 1 : cursor;
    if (ev.key === "ArrowLeft") cursor = Math.max(0, cur - 1);
    else if (ev.key === "ArrowRight") cursor = Math.min(data.slots - 1, cur + 1);
    else if (ev.key === "Home") cursor = 0;
    else if (ev.key === "End") cursor = data.slots - 1;
    else if (ev.key === "Escape") cursor = null;
    else if (ev.key === "+" || ev.key === "-") {
      const c = data.from + (cur + 0.5) * data.step;
      const half = ((sc.b - sc.a) / 2) * (ev.key === "+" ? 0.5 : 2);
      if (half * 2 >= DAY) follow(DAY);
      else setZoom(c - half, c + half);
      return ev.preventDefault();
    } else return;
    ev.preventDefault();
    point();
  });
  box.addEventListener("blur", leave);
  new ResizeObserver(() => draw()).observe(box);
}

// ------------------------------------------------------------ commandes

function segment(id, label, items, current, pick) {
  const g = $(id);
  if (!g.childElementCount) {
    g.setAttribute("aria-label", label);
    for (const [v, text] of items) {
      const b = el("button", "", text);
      b.type = "button";
      b.dataset.v = v;
      b.addEventListener("click", () => pick(v));
      g.appendChild(b);
    }
  }
  for (const b of g.children) b.setAttribute("aria-pressed", String(b.dataset.v === String(current)));
}

function controls() {
  segment("spans", M("window"), SPANS.map((s) => [s, lasting(s)]), zoom ? "" : span, follow);
  $("all").hidden = !zoom && span === DAY;
  const redraw = (k, set) => (v) => {
    set(v);
    remember(k, v);
    render(true);
  };
  segment("amount", M("occupation"), [["pct", "%"], ["size", UNITS[3]]], amount, redraw("amount", (v) => (amount = v)));
  segment("io", M("disk_activity"), [["rate", M("rate")], ["volume", M("volume")]], io, redraw("io", (v) => (io = v)));
  segment("degrees", M("temperature"), [["c", "°C"], ["f", "°F"]], degrees, redraw("degrees", (v) => (degrees = v)));
  $("degrees").hidden = !data.temperature;
  const sel = $("step");
  sel.textContent = "";
  const auto = el("option", "", M("auto", { step: lasting(data.step) }));
  auto.value = 0;
  sel.appendChild(auto);
  for (const s of data.steps) {
    const o = el("option", "", lasting(s));
    o.value = s;
    sel.appendChild(o);
  }
  sel.value = String(step);
  const box = $("disks");
  box.textContent = "";
  if (data.disks.length < 2) return;
  for (const d of data.disks) {
    const l = el("label");
    const c = el("input");
    c.type = "checkbox";
    c.checked = !hidden.has(d.id);
    c.addEventListener("change", () => {
      if (c.checked) hidden.delete(d.id);
      else hidden.add(d.id);
      render(false);
    });
    l.append(c, " " + d.id + "  ");
    box.appendChild(l);
  }
}

// Valeurs du moment : dernière tranche relevée.
function tiles() {
  const box = $("tiles");
  box.textContent = "";
  const last = (a) => {
    for (let i = a.length - 1; i >= 0; i--) if (a[i] !== null) return a[i];
    return null;
  };
  const tile = (name, value, sub, key) => {
    const over = data.exceeded.includes(key);
    const t = el("div", over ? "tile over" : "tile");
    t.appendChild(el("div", "k", name));
    t.appendChild(el("div", "v", value));
    if (over) t.appendChild(el("div", "flag", "⚠ " + M("over")));
    if (sub) t.appendChild(el("div", "k", sub));
    box.appendChild(t);
  };
  const s = data.series;
  const cpu = last(s.cpu);
  if (cpu !== null) tile(M("cpu"), percent(cpu), data.temperature ? temperature(last(s.temp)) : M("no_temperature_short"), "seuil:processeur");
  if (last(s.mem_pct) !== null) tile(M("memory"), percent(last(s.mem_pct)), M("of", { a: bytes(last(s.mem)), b: bytes(data.mem_total) }), "seuil:memoire");
  for (const d of data.disks) {
    const pct = last(d.series.pct);
    if (pct === null || !d.available) {
      tile(M("disk", { id: d.id }), "—", M("no_disk"));
      continue;
    }
    const date = d.forecast === "eta" ? M("full_on", { date: new Date(d.full_at * 1000).toLocaleDateString(LOCALE, { dateStyle: "medium" }) }) : M("full_" + d.forecast);
    tile(M("disk", { id: d.id }), percent(pct), M("of", { a: bytes(last(d.series.used)), b: bytes(d.total) }) + " · " + date, "seuil:disque:" + d.id);
  }
}

// ------------------------------------------------------------ tableau et CSV

function columns() {
  const out = [];
  for (const p of panels()) {
    if (p.none) continue;
    for (const l of p.lines) {
      const name = p.name.split(" · ")[0] + " · " + l.name;
      out.push([name, l.v, p.fmt]);
      if (l.m) out.push([name + " · " + M("maximum"), l.m, p.fmt]);
    }
  }
  return out;
}
function table() {
  if (!tableOpen) return;
  const cols = columns();
  const t = $("table");
  t.textContent = "";
  const hr = el("tr");
  for (const h of [M("time"), ...cols.map((c) => c[0])]) {
    const th = el("th", "", h);
    th.scope = "col";
    hr.appendChild(th);
  }
  const head = el("thead");
  head.appendChild(hr);
  const body = el("tbody");
  for (let i = data.slots - 1; i >= 0; i--) {
    const r = el("tr");
    const th = el("th", "", moment(data.from + i * data.step));
    th.scope = "row";
    r.appendChild(th);
    for (const [, v, fmt] of cols) r.appendChild(el("td", "", v[i] === null ? "—" : fmt(v[i])));
    body.appendChild(r);
  }
  t.append(head, body);
}
function csv() {
  // Valeurs brutes : %, °C, octets et octets/s ; instants ISO 8601.
  const names = ["time_utc"];
  const cols = [];
  const add = (prefix, series) => {
    for (const k in series) {
      const unit = /pct|cpu/.test(k) ? "percent" : /temp/.test(k) ? "celsius" : /^(rx|tx|read|write)(_max)?$/.test(k) ? "bytes_per_s" : "bytes";
      names.push(`${prefix}${k} (${unit})`);
      cols.push(series[k]);
    }
  };
  add("", data.series);
  for (const d of data.disks) add(d.id + " ", d.series);
  const cell = (s) => (/^[=+\-@]/.test(s) || /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s);
  const lines = [names.map(cell).join(",")];
  for (let i = 0; i < data.slots; i++) {
    lines.push([new Date((data.from + i * data.step) * 1000).toISOString(), ...cols.map((c) => c[i] ?? "")].join(","));
  }
  const a = el("a");
  a.href = URL.createObjectURL(new Blob([lines.join("\r\n") + "\r\n"], { type: "text/csv" }));
  a.download = "s3m-monitoring.csv";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ------------------------------------------------------------ seuils

let limitsKey = "";
function limits() {
  // Reconstruit seulement si les réglages changent : une saisie en cours reste.
  const key = JSON.stringify([data.thresholds, data.disks.map((d) => [d.id, d.own_limit, d.limit])]);
  if (key === limitsKey) return;
  limitsKey = key;
  const form = $("limits-form");
  form.textContent = "";
  const t = el("table");
  const head = el("tr");
  for (const h of [M("measure"), M("active"), M("above"), M("during")]) {
    const th = el("th", "", h);
    th.scope = "col";
    head.appendChild(th);
  }
  t.appendChild(el("thead")).appendChild(head);
  const body = t.appendChild(el("tbody"));
  const number = (label, min, max, value, unit) => {
    const i = el("input");
    i.type = "number";
    Object.assign(i, { min, max, step: 1, required: true, value });
    i.setAttribute("aria-label", label);
    const td = el("td");
    td.append(i, " " + unit);
    return [i, td];
  };
  // `own` : disque dont le seuil peut suivre celui de tous les disques.
  const line = (name, l, own) => {
    const r = body.appendChild(el("tr"));
    const th = r.appendChild(el("th", "", name));
    th.scope = "row";
    let ownBox = null;
    if (own !== undefined) {
      const lab = el("label", "muted");
      ownBox = el("input");
      ownBox.type = "checkbox";
      ownBox.checked = own;
      lab.append(ownBox, " " + M("own"));
      th.append(el("br"), lab);
    }
    const on = el("input");
    on.type = "checkbox";
    on.checked = l.on;
    on.setAttribute("aria-label", name + " · " + M("active"));
    r.appendChild(el("td")).appendChild(on);
    const [pct, td] = number(name + " · " + M("above"), 10, 99, l.pct, "%");
    r.appendChild(td);
    let min = null;
    if (l.minutes === undefined) r.appendChild(el("td", "muted", M("at_once")));
    else {
      const [i, td2] = number(name + " · " + M("during"), 1, 1440, l.minutes, "min");
      min = i;
      r.appendChild(td2);
    }
    const state = () => {
      const follows = ownBox && !ownBox.checked;
      on.disabled = pct.disabled = follows;
      r.classList.toggle("off", follows || !on.checked);
    };
    for (const e of [on, ownBox]) if (e) e.addEventListener("change", state);
    state();
    return () => (ownBox && !ownBox.checked ? null : { on: on.checked, pct: Number(pct.value), ...(min ? { minutes: Number(min.value) } : {}) });
  };
  const cpu = line(M("cpu_machine"), data.thresholds.cpu);
  const memory = line(M("memory"), data.thresholds.memory);
  const disk = line(M("all_disks"), data.thresholds.disk);
  const own = data.disks.map((d) => [d.id, line(M("disk", { id: d.id }), d.limit, d.own_limit)]);
  form.appendChild(t);
  const bar = el("div", "bar");
  bar.style.margin = "10px 0 0";
  const save = el("button", "btn main", M("save"));
  save.type = "submit";
  const said = el("span", "muted");
  said.setAttribute("role", "status");
  bar.append(save, said);
  form.appendChild(bar);
  form.onsubmit = async (ev) => {
    ev.preventDefault();
    save.disabled = true;
    try {
      const disks = Object.fromEntries(own.map(([id, get]) => [id, get()]).filter(([, l]) => l));
      const r = await action("set_monitoring", { thresholds: { cpu: cpu(), memory: memory(), disk: disk() }, disks });
      said.textContent = tr(r.message);
      setTimeout(() => load(true), 0);
    } catch (e) {
      said.textContent = e.message;
    } finally {
      save.disabled = false;
    }
  };
}

// ------------------------------------------------------------ écran

function render(full) {
  if (!data) return;
  controlsOnce(full);
  tiles();
  draw();
  if (full || !tableOpen || $("tablebox").scrollTop === 0) table();
  limits();
  $("incomplete").hidden = !data.incomplete;
  $("stamp").textContent = (zoom ? M("period", { a: moment(zoom.from), b: moment(zoom.to) }) : M("live", { at: clock(data.now, true) })) + " · " + M("slice", { step: lasting(data.step) });
}
// Une liste ouverte ne doit pas se refermer à chaque relevé.
let known = "";
function controlsOnce(full) {
  const k = data.disks.map((d) => d.id).join("\n") + data.temperature;
  if (full || k !== known) controls();
  known = k;
}

function texts() {
  document.title = M("title");
  $("title").textContent = M("title");
  $("step-label").textContent = M("step");
  $("all").textContent = M("show_all");
  $("hint").textContent = M("hint");
  $("charts").setAttribute("aria-label", M("keys"));
  $("incomplete").textContent = M("incomplete");
  $("show-table").textContent = M("table");
  $("csv").textContent = M("csv");
  $("limits-title").textContent = M("limits");
  $("limits-help").textContent = M("limits_help");
}
texts();
wire();
$("all").addEventListener("click", () => follow(DAY));
$("step").addEventListener("change", (ev) => {
  step = Number(ev.target.value);
  cursor = null;
  load(true);
});
$("show-table").addEventListener("click", () => {
  tableOpen = !tableOpen;
  $("tablebox").hidden = !tableOpen;
  $("show-table").setAttribute("aria-expanded", String(tableOpen));
  table();
});
$("csv").addEventListener("click", () => data && csv());
load(true);
// Une période passée ne change pas : seul le direct est relu.
setInterval(() => !document.hidden && !zoom && load(false), LIVE_MS);
document.addEventListener("visibilitychange", () => !document.hidden && !zoom && load(true));
