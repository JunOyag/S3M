// Écran « Flux et espace » (deploiement.packaging#flux,
// protocols.mesures-flux), commun aux tableaux de bord du Nœud et du
// Connecteur : schéma Connecteur → Nœud hôte → partenaires, Nœuds de
// secours, panneau de détail avec 288 barres de 5 min. Les données viennent
// de l'adaptateur de chaque tableau de bord (`?source=node` ou `connector`).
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
const SOURCE = new URLSearchParams(location.search).get("source") || "node";
history.replaceState(null, "", location.pathname + location.search);

const tr = window.s3mT || ((s) => s);
const T = window.T || ((k) => k);
const LANG = window.s3mLang || "fr";
const LOCALE = { fr: "fr-FR", en: "en-GB", ko: "ko-KR" }[LANG] || "fr-FR";
const UNITS = { fr: ["o", "Kio", "Mio", "Gio", "Tio"], en: ["B", "KiB", "MiB", "GiB", "TiB"], ko: ["바이트", "KiB", "MiB", "GiB", "TiB"] }[LANG] || ["o", "Kio", "Mio", "Gio", "Tio"];
const BLOCK = 65536;
const SLOT = 300;
const TOP_PARTNERS = 8;
const POLL_MS = 30000;

const nf = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 1 });
const nf0 = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 0 });

// ------------------------------------------------------------ formats

function bytes(n) {
  n = Number(n) || 0;
  let i = 0;
  while (n >= 1024 && i < UNITS.length - 1) {
    n /= 1024;
    i++;
  }
  return nf.format(n) + " " + UNITS[i];
}
function rate(n) {
  return bytes(n) + "/s";
}
function blocks(b) {
  return bytes((Number(b) || 0) * BLOCK) + " (" + T("flux.n_blocks", { n: nf0.format(Number(b) || 0) }) + ")";
}
function ms(v) {
  return v ? nf0.format(v) + " ms" : "—";
}
function when(t) {
  return t ? new Date(t * 1000).toLocaleString(LOCALE) : "";
}
function pct(a, b) {
  return b > 0 ? nf0.format((100 * a) / b) + " %" : "—";
}
function short(hex) {
  return hex ? hex.slice(0, 12) + "…" : "";
}
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

// ------------------------------------------------------------ données

async function action(name, body) {
  const r = await fetch("/api/action/" + encodeURIComponent(name), {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

let current = null; // Utilisateur choisi (Nœud) ; null : total.
let selected = null; // clé de l'acteur ou du lien ouvert dans le détail.
let model = null;
let expanded = false; // « + n autres » déplié.

const ADAPTERS = {
  node: async () => nodeModel(await action("usage", { user: current })),
  connector: async () => connectorModel(await action("usage", { subject: selectedSubject() })),
};

// Historique demandé au Connecteur pour l'acteur ouvert (un seul à la fois).
// Un lien demande l'historique de l'acteur auquel il mène ; la carte des
// Nœuds de secours, celui du premier Nœud de secours listé.
function selectedSubject() {
  if (!selected) return null;
  let parts = selected.split(":");
  if (parts[0] === "link") parts = parts.slice(1);
  const [kind, id] = parts;
  if (kind === "rescue") return model && model.rescue && model.rescue.subjectId ? { kind, id: model.rescue.subjectId } : null;
  return (kind === "host" || kind === "partner") && id ? { kind, id } : null;
}

function flowLines(f) {
  return [
    tr("débit") + " ↑ " + rate(f.rate_up) + " ↓ " + rate(f.rate_down),
    tr("24 h") + " ↑ " + bytes(f.up_24h) + " ↓ " + bytes(f.down_24h),
  ];
}
function flowCharts(f) {
  return f && f.up ? [{ title: tr("Volumes (montant / descendant)"), up: f.up, down: f.down }] : [];
}

// Vue du Nœud : total ou part d'un Utilisateur (`usage`).
function nodeModel(d) {
  const m = { selector: { users: d.users || [], current: d.user }, devices: [], hosts: [], partners: [], rescue: null, links: [], table: d.devices || [] };
  const total = !d.user;
  // Appareils : un par appareil pour un Utilisateur, une carte en total.
  if (total) {
    const n = (d.devices || []).length;
    const f = sumFlows((d.devices || []).map((x) => x.flow));
    m.devices.push({ key: "device:all", title: tr("Connecteurs"), badge: T("flux.n_devices", { n }), lines: flowLines(f), details: [], charts: [] });
    m.links.push({ from: "device:all", to: "host:self", flow: f, latency_ms: 0, key: "link:device:all", chip: true });
  } else {
    for (const x of d.devices || []) {
      const key = "device:" + x.peer;
      m.devices.push({
        key,
        title: x.label || short(x.user),
        badge: short(x.peer),
        lines: [(x.ip || "—") + (x.country ? " · " + x.country : ""), tr("dernière requête") + " " + when(x.last_at)],
        details: [[tr("Appareil"), x.peer], [tr("Adresse IP"), x.ip || "—"], [tr("Pays"), x.country || "—"], [tr("Latence"), ms(x.latency_ms)]],
        charts: [],
      });
      m.links.push({ from: key, to: "host:self", flow: x.flow, latency_ms: x.latency_ms, key: "link:" + key, chip: m.devices.length <= 3 });
    }
  }
  const h = d.host || {};
  const role = { moving_out: tr("Déménagement"), moving_in: tr("Emménagement") }[h.migration];
  m.hosts.push(hostCard("host:self", h.name || tr("Ce Nœud"), role, d.maintenance, h, total));
  const parts = (d.partners || []).map((p) => {
    const key = "partner:" + p.node_id;
    const lines = [tr("latence nœud") + " " + ms(p.latency_ms)];
    const details = [[tr("Nœud"), p.node_id], [tr("Empreinte"), p.fingerprint || "—"], [tr("Pays"), p.country || "—"], [tr("Latence nœud"), ms(p.latency_ms)]];
    const charts = [];
    if (total) {
      lines.push(tr("négociée") + " " + blocks(p.negotiated), tr("utilisée") + " " + blocks(p.fragments), tr("disponible (remplissage)") + " " + blocks(p.padding));
      details.push([tr("Capacité négociée"), blocks(p.negotiated)], [tr("Utilisée"), blocks(p.fragments)], [tr("Disponible (remplissage)"), blocks(p.padding)]);
      charts.push({ title: tr("Capacité négociée"), cap: p.negotiated_history }, { title: tr("Utilisée"), cap: p.fragments_history }, { title: tr("Disponible (remplissage)"), cap: p.padding_history });
    } else {
      lines.push(tr("fragments de l'utilisateur") + " " + blocks(p.fragments));
      details.push([tr("Fragments de l'utilisateur"), blocks(p.fragments)]);
      const t = p.node_total;
      if (t) {
        details.push([tr("Nœud entier : négociée"), blocks(t.negotiated)], [tr("Nœud entier : utilisée"), blocks(t.fragments)], [tr("Nœud entier : disponible (remplissage)"), blocks(t.padding)]);
      }
      charts.push({ title: tr("Fragments de l'utilisateur"), cap: p.fragments_history });
    }
    return { key, title: p.name || tr("Nœud"), fp: p.fingerprint || short(p.node_id), badge: p.country || "", lines, off: p.reachable === false, details, charts, volume: (p.flow.up_24h || 0) + (p.flow.down_24h || 0), flow: p.flow, latency_ms: p.latency_ms };
  });
  topPartners(m, parts, "host:self");
  m.rescue = rescueCard(d.rescue || [], total);
  if (m.rescue) m.links.push({ from: "rescue", to: "host:self", flow: { rate_up: 0, rate_down: 0, up_24h: 0, down_24h: (d.rescue || []).reduce((a, r) => a + (r.down_24h || 0), 0) }, key: "link:rescue:host", label: tr("récupération") });
  return m;
}

function hostCard(key, title, role, maintenance, h, total) {
  if (h.known === false) {
    return {
      key,
      title,
      fp: h.fingerprint || "",
      badge: [role, T("flux.offline")].filter(Boolean).join(" · "),
      lines: [T("flux.nothing_known")],
      off: true,
      details: h.fingerprint ? [[tr("Empreinte"), h.fingerprint]] : [],
      charts: [],
    };
  }
  const target = 3 * (h.used_blocks || 0);
  const free = Math.max(0, (h.quota_blocks || 0) - (h.used_blocks || 0));
  return {
    key,
    title,
    fp: h.fingerprint || "",
    badge: [role, h.off ? T("flux.offline") : maintenance ? tr("en maintenance") : tr("en ligne")].filter(Boolean).join(" · "),
    meter: { value: h.used_blocks || 0, max: h.quota_blocks || 0 },
    lines: [
      tr("utilisée") + " " + blocks(h.used_blocks),
      tr("disponible") + " " + blocks(free),
      tr("dispersée") + " " + blocks(h.dispersed_blocks) + " — " + T("flux.of_target", { pct: pct(h.dispersed_blocks || 0, target) }),
      tr("non dispersée") + " " + blocks(h.undispersed_blocks),
      ...(h.off ? [T("flux.last_known") + (h.known_at ? " — " + when(h.known_at) : "")] : []),
    ],
    off: h.off,
    details: [
      ...(h.fingerprint ? [[tr("Empreinte"), h.fingerprint]] : []),
      [total ? tr("Part des volumes pour les utilisateurs") : tr("Quota"), blocks(h.quota_blocks)],
      [tr("Utilisée"), blocks(h.used_blocks)],
      [tr("Disponible"), blocks(free)],
      [tr("Dispersée"), blocks(h.dispersed_blocks) + " / " + blocks(target) + " (" + pct(h.dispersed_blocks || 0, target) + ")"],
      [tr("Non dispersée"), blocks(h.undispersed_blocks)],
    ],
    charts: [h.used && { title: tr("Utilisée"), cap: h.used }, h.dispersed && { title: tr("Dispersée"), cap: h.dispersed }].filter(Boolean),
  };
}

function rescueCard(list, total) {
  if (!list.length) return null;
  const items = list.map((r) => [
    r.fingerprint || short(r.node_id),
    r.planned ? T("flux.rescue_planned") : (r.fetching ? tr("en cours de récupération") : tr("en attente de récupération")) + " · " + blocks(r.pending_blocks) + (r.declared_bytes ? " · " + tr("déposé") + " " + bytes(r.declared_bytes) : ""),
  ]);
  const charts = [];
  for (const r of list) {
    if (r.pending) charts.push({ title: tr("Blocs non repris") + " — " + short(r.node_id), cap: r.pending });
    if (r.down) charts.push({ title: tr("Récupéré") + " — " + short(r.node_id), up: null, down: r.down });
    if (r.up) charts.push({ title: tr("Déposé") + " — " + short(r.node_id), up: r.up, down: null });
  }
  return {
    key: "rescue",
    subjectId: list[0].node_id,
    title: tr("Nœuds de secours"),
    badge: String(list.length),
    lines: items.map((x) => x[0] + " — " + x[1]),
    details: items,
    charts,
    extraClass: "rescue",
  };
}

function topPartners(m, parts, host, stale) {
  parts.sort((a, b) => b.volume - a.volume);
  const shown = expanded ? parts : parts.slice(0, TOP_PARTNERS);
  for (const p of shown) {
    // Partenaire injoignable : liens en pointillés, sans débit actuel
    // (`protocols.mesures-flux#joignabilite`).
    const idle = (x) => ({ ...x, rate_up: 0, rate_down: 0 });
    if (p.off) {
      p.badge = [p.badge, p.checking ? T("flux.checking") : T("flux.offline")].filter(Boolean).join(" · ");
      p.flow = idle(p.flow);
    }
    const f = p.flow || {};
    p.lines = [...p.lines, "↑ " + bytes(f.up_24h) + "  ↓ " + bytes(f.down_24h) + " " + tr("sur 24 h") + (f.rate_up || f.rate_down ? " · " + rate((f.rate_up || 0) + (f.rate_down || 0)) : "")];
    m.partners.push(p);
    m.links.push({ from: host, to: p.key, flow: p.flow, latency_ms: p.latency_ms, key: "link:" + p.key, stale: stale || p.off });
    if (stale && p.direct) {
      const d = p.off ? idle(p.direct) : p.direct;
      p.lines.push(T("flux.direct") + " ↑ " + bytes(d.up_24h) + "  ↓ " + bytes(d.down_24h));
      p.details.push([T("flux.direct_title"), "↑ " + bytes(d.up_24h) + "  ↓ " + bytes(d.down_24h) + " " + tr("sur 24 h")]);
      m.links.push({ from: "device:self", to: p.key, flow: d, key: "link:direct:" + p.key, charts: flowCharts(d), label: T("flux.direct"), stale: p.off });
    }
  }
  const rest = parts.length - shown.length;
  if (rest > 0) {
    m.partners.push({ key: "others", title: T("flux.n_others", { n: rest }), lines: [tr("cliquer pour déplier")], details: [], charts: [], others: true });
  }
}

function sumFlows(list) {
  const f = { rate_up: 0, rate_down: 0, up_24h: 0, down_24h: 0 };
  for (const x of list) for (const k in f) f[k] += (x && x[k]) || 0;
  return f;
}

// Vue du Connecteur (`usage` du Connecteur, `protocols.mesures-flux#connecteur`).
function connectorModel(d) {
  const m = { selector: null, devices: [], hosts: [], partners: [], rescue: null, links: [], table: null };
  const c = d.connector || {};
  const z = c.emergency || {};
  m.devices.push({
    key: "device:self",
    title: c.pseudo || tr("Cet appareil"),
    fp: c.fingerprint || "",
    lines: [
      ...(c.ip ? [c.ip + (c.country ? " · " + c.country : "")] : []),
      c.online ? tr("en ligne") : T("flux.offline"),
      tr("zone d'urgence") + " " + bytes(z.used) + " / " + bytes((z.used || 0) + (z.available || 0)),
    ],
    meter: { value: z.used || 0, max: (z.used || 0) + (z.available || 0) },
    details: [[tr("Pseudo"), c.pseudo || "—"], [tr("Empreinte"), c.fingerprint || "—"], [tr("Adresse IP"), c.ip || "—"], [tr("Pays"), c.country || "—"], [tr("Zone d'urgence utilisée"), bytes(z.used)], [tr("Zone d'urgence disponible"), bytes(z.available)]],
    charts: [],
  });
  for (const h of d.hosts || []) {
    const key = "host:" + h.node_id;
    const role = { moving_out: tr("Déménagement"), moving_in: tr("Emménagement") }[h.migration];
    const card = hostCard(key, h.name || tr("Nœud"), role, h.maintenance, { ...h, off: !h.reachable }, false);
    m.hosts.push(card);
    if (h.reachable) m.links.push({ from: "device:self", to: key, flow: h.link, latency_ms: h.link && h.link.latency_ms, key: "link:" + key, charts: flowCharts(h.link), chip: true });
    // Nœud hôte injoignable : ses partenaires (dernier rapport), liens en
    // pointillés depuis lui et liens directs depuis cet appareil
    // (`protocols.mesures-flux#joignabilite`).
    const stale = !h.reachable;
    const parts = (h.partners || []).map((p) => ({
      key: "partner:" + p.node_id,
      title: p.name || tr("Nœud"),
      fp: p.fingerprint || short(p.node_id),
      badge: p.country || "",
      lines: [
        tr("latence nœud") + " " + ms(p.latency_ms),
        tr("latence connecteur") + " " + (p.connector_latency_ms ? ms(p.connector_latency_ms) + " (" + when(p.connector_latency_at) + ")" : tr("jamais mesurée")),
        tr("mes fragments") + " " + blocks(p.fragments),
      ],
      off: p.reachable === false,
      checking: p.checking,
      details: [[tr("Nœud"), p.node_id], [tr("Empreinte"), p.fingerprint || "—"], [tr("Pays"), p.country || "—"], [tr("Latence nœud"), ms(p.latency_ms)], [tr("Latence connecteur"), p.connector_latency_ms ? ms(p.connector_latency_ms) + " — " + when(p.connector_latency_at) : tr("jamais mesurée")], [tr("Mes fragments"), blocks(p.fragments)]],
      charts: [p.fragments_history && { title: tr("Mes fragments"), cap: p.fragments_history }].filter(Boolean),
      volume: (p.up_24h || 0) + (p.down_24h || 0) + ((p.direct && p.direct.up_24h) || 0) + ((p.direct && p.direct.down_24h) || 0),
      flow: stale ? { rate_up: 0, rate_down: 0, up_24h: p.up_24h, down_24h: p.down_24h } : { rate_up: p.rate_up, rate_down: p.rate_down, up_24h: p.up_24h, down_24h: p.down_24h, up: p.up_history, down: p.down_history },
      direct: p.direct,
      latency_ms: p.latency_ms,
    }));
    topPartners(m, parts, key, stale);
  }
  m.rescue = rescueCard(d.rescue || [], false);
  if (m.rescue) {
    const up = (d.rescue || []).reduce((a, r) => a + (r.up_24h || 0), 0);
    const down = (d.rescue || []).reduce((a, r) => a + (r.down_24h || 0), 0);
    m.links.push({ from: "device:self", to: "rescue", flow: { rate_up: 0, rate_down: 0, up_24h: up, down_24h: 0 }, key: "link:rescue:deposit", label: tr("dépôts"), vertical: true });
    const host = (d.hosts || []).find((h) => h.reachable);
    if (host) m.links.push({ from: "rescue", to: "host:" + host.node_id, flow: { rate_up: 0, rate_down: 0, up_24h: 0, down_24h: down }, key: "link:rescue:host", label: tr("récupération") });
  }
  return m;
}

// ------------------------------------------------------------ rendu

function cardNode(c) {
  const n = el("div", "card" + (c.off ? " off" : "") + (c.extraClass ? " " + c.extraClass : "") + (selected === c.key ? " selected" : ""));
  n.dataset.key = c.key;
  const h = el("h3", null, c.title);
  if (c.fp) h.append(el("span", "badge fp", c.fp));
  if (c.badge) h.append(el("span", "badge", c.badge));
  n.append(h);
  if (c.meter && c.meter.max > 0) {
    const m = el("div", "meter");
    const s = el("span");
    s.style.width = Math.min(100, (100 * c.meter.value) / c.meter.max) + "%";
    m.append(s);
    n.append(m);
  }
  for (const l of c.lines || []) n.append(el("div", "l", l));
  n.addEventListener("mouseenter", () => {
    hovered = c.key;
    drawLinks();
  });
  n.addEventListener("mouseleave", () => {
    hovered = null;
    drawLinks();
  });
  n.addEventListener("click", () => {
    if (c.others) {
      expanded = true;
      refresh();
      return;
    }
    open(c.key);
  });
  return n;
}

function render() {
  const cols = [document.getElementById("c0"), document.getElementById("c1"), document.getElementById("c2")];
  cols.forEach((c) => c.replaceChildren());
  model.devices.forEach((c) => cols[0].append(cardNode(c)));
  if (model.rescue) cols[0].append(cardNode(model.rescue));
  model.hosts.forEach((c) => cols[1].append(cardNode(c)));
  model.partners.forEach((c) => cols[2].append(cardNode(c)));
  selector();
  table();
  requestAnimationFrame(drawLinks);
  if (selected) detail(selected);
}

function cardByKey(key) {
  return document.querySelector('.card[data-key="' + CSS.escape(key) + '"]');
}

// Liens : départs répartis sur la hauteur de la carte source (dans l'ordre
// des cibles), deux traits côte à côte (montant, descendant) d'épaisseur
// liée au débit. Seuls les liens `chip` portent une étiquette, encadrée au
// milieu de l'espace entre colonnes ; les autres donnent leurs chiffres dans
// la carte de destination.
let hovered = null;
function drawLinks() {
  const svg = document.getElementById("links");
  const stageEl = document.getElementById("stage");
  const stage = stageEl.getBoundingClientRect();
  svg.setAttribute("width", stage.width);
  svg.setAttribute("height", stage.height);
  svg.replaceChildren();
  stageEl.querySelectorAll(".chip").forEach((c) => c.remove());
  const ns = "http://www.w3.org/2000/svg";
  const live = model.links.filter((l) => {
    const a = cardByKey(l.from);
    const b = cardByKey(l.to);
    return a && b && (l.stale || (!a.classList.contains("off") && !b.classList.contains("off")));
  });
  const max = Math.max(1, ...live.map((l) => (l.flow ? Math.max(l.flow.rate_up || 0, l.flow.rate_down || 0) : 0)));
  const width = (r) => 1.5 + (6 * Math.log10(1 + (r || 0))) / Math.log10(1 + max);
  // Ordre des cibles de chaque source, pour répartir les départs.
  const bySource = new Map();
  for (const l of live.filter((x) => !x.vertical)) {
    if (!bySource.has(l.from)) bySource.set(l.from, []);
    bySource.get(l.from).push(l);
  }
  const startY = new Map();
  for (const [from, list] of bySource) {
    const ra = cardByKey(from).getBoundingClientRect();
    list.sort((x, y) => cardByKey(x.to).getBoundingClientRect().top - cardByKey(y.to).getBoundingClientRect().top);
    const pad = Math.min(18, ra.height / 4);
    list.forEach((l, i) => {
      const y = list.length === 1 ? ra.top + ra.height / 2 : ra.top + pad + ((ra.height - 2 * pad) * i) / (list.length - 1);
      startY.set(l.key, y - stage.top);
    });
  }
  for (const l of live) {
    const ra = cardByKey(l.from).getBoundingClientRect();
    const rb = cardByKey(l.to).getBoundingClientRect();
    let x1, y1, x2, y2, d;
    if (l.vertical) {
      x1 = ra.left + ra.width / 2 - stage.left;
      y1 = ra.bottom - stage.top;
      x2 = rb.left + rb.width / 2 - stage.left;
      y2 = rb.top - stage.top;
      d = (o) => `M${x1 + o},${y1} L${x2 + o},${y2}`;
    } else {
      x1 = ra.right - stage.left;
      y1 = startY.get(l.key);
      x2 = rb.left - stage.left;
      y2 = rb.top + rb.height / 2 - stage.top;
      const mx = (x1 + x2) / 2;
      d = (o) => `M${x1},${y1 + o} C${mx},${y1 + o} ${mx},${y2 + o} ${x2},${y2 + o}`;
    }
    const f = l.flow || {};
    const wu = width(f.rate_up);
    const wd = width(f.rate_down);
    const focus = selected === l.key || (hovered && (hovered === l.from || hovered === l.to));
    const dim = hovered && !focus;
    for (const [color, w, o] of [["var(--up)", wu, -(wd / 2 + 0.5)], ["var(--down)", wd, wu / 2 + 0.5]]) {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d(o));
      p.setAttribute("fill", "none");
      p.setAttribute("stroke", color);
      p.setAttribute("stroke-width", w);
      p.setAttribute("stroke-linecap", "round");
      if (l.stale) p.setAttribute("stroke-dasharray", "4 5");
      p.setAttribute("opacity", focus ? "1" : dim ? ".15" : ".6");
      svg.append(p);
    }
    const hit = document.createElementNS(ns, "path");
    hit.setAttribute("d", d(0));
    hit.setAttribute("class", "hit");
    hit.setAttribute("stroke-width", 14);
    hit.setAttribute("fill", "none");
    const tip = document.createElementNS(ns, "title");
    tip.textContent = linkText(l).join("\n");
    hit.append(tip);
    hit.addEventListener("click", () => open(l.key));
    svg.append(hit);
    if (l.chip) {
      const c = el("div", "chip" + (dim ? " dim" : ""));
      for (const line of linkText(l)) c.append(el("div", null, line));
      c.addEventListener("click", () => open(l.key));
      stageEl.append(c);
      const cx = (x1 + x2) / 2;
      const cy = (y1 + y2) / 2;
      c.style.left = cx - c.offsetWidth / 2 + "px";
      c.style.top = cy - c.offsetHeight - 6 + "px";
    }
  }
}

// Chiffres d'un lien : latence, débits actuels, volumes sur 24 h.
function linkText(l) {
  const f = l.flow || {};
  const out = [];
  if (l.label) out.push(l.label);
  if (l.latency_ms) out.push(tr("latence") + " " + ms(l.latency_ms));
  if (f.rate_up || f.rate_down) out.push("↑ " + rate(f.rate_up) + "  ↓ " + rate(f.rate_down));
  out.push(tr("24 h") + "  ↑ " + bytes(f.up_24h) + "  ↓ " + bytes(f.down_24h));
  return out;
}

function open(key) {
  selected = key;
  document.querySelectorAll(".card.selected").forEach((c) => c.classList.remove("selected"));
  const c = cardByKey(key);
  if (c) c.classList.add("selected");
  detail(key);
  drawLinks();
  // Côté Connecteur : l'historique d'un acteur se demande à son ouverture.
  if (SOURCE === "connector" && selectedSubject()) refresh();
}

function detail(key) {
  const box = document.getElementById("detail");
  const body = document.getElementById("detail-body");
  const all = [...model.devices, ...model.hosts, ...model.partners, ...(model.rescue ? [model.rescue] : [])];
  let item = all.find((c) => c.key === key);
  if (!item) {
    const l = model.links.find((x) => x.key === key);
    if (!l) {
      box.style.display = "none";
      return;
    }
    const f = l.flow || {};
    const from = all.find((c) => c.key === l.from);
    const to = all.find((c) => c.key === l.to);
    item = {
      title: (from ? from.title : "") + " ↔ " + (to ? to.title : ""),
      details: [[tr("Latence"), ms(l.latency_ms)], [tr("Débit montant"), rate(f.rate_up)], [tr("Débit descendant"), rate(f.rate_down)], [tr("Montant sur 24 h"), bytes(f.up_24h)], [tr("Descendant sur 24 h"), bytes(f.down_24h)]],
      charts: l.charts || flowCharts(f),
    };
  }
  body.replaceChildren();
  body.append(el("h2", null, item.title));
  const dl = el("dl");
  for (const [k, v] of item.details || []) dl.append(el("dt", null, k), el("dd", null, v));
  body.append(dl);
  for (const c of item.charts || []) body.append(chart(c));
  box.style.display = "block";
}

// 288 barres : capacité (fin de tranche) ou volumes (montant au-dessus de
// l'axe, descendant en dessous). Échelle graduée à droite ; le survol
// affiche l'heure de la tranche et ses valeurs.
function chart(c) {
  const ns = "http://www.w3.org/2000/svg";
  const wrap = el("div", "chart");
  wrap.append(el("h4", null, c.title));
  const s = c.cap || c.up || c.down;
  if (!s || !s.values) {
    wrap.append(el("div", "l", tr("pas encore d'historique")));
    return wrap;
  }
  const n = s.values.length;
  const end = s.end_at;
  const slotStart = (i) => end - (n - i) * SLOT;
  const W = n * 3;
  const H = 100;
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("preserveAspectRatio", "none");
  const rect = (x, y, w, h, cls) => {
    const r = document.createElementNS(ns, "rect");
    r.setAttribute("x", x);
    r.setAttribute("y", y);
    r.setAttribute("width", w);
    r.setAttribute("height", Math.max(0, h));
    r.setAttribute("class", cls);
    svg.append(r);
  };
  const scale = el("div", "scale");
  const plot = el("div", "plot");
  // Graduation : (position verticale 0..H, valeur en octets, préfixe).
  const tick = (y, v, prefix) => {
    rect(0, Math.min(H - 0.5, y), W, 0.5, "grid");
    const t = el("span", null, (prefix || "") + bytes(v));
    t.style.top = (100 * y) / H + "%";
    scale.append(t);
  };
  let values; // valeurs affichées au survol, tranche par tranche.
  if (c.cap) {
    const top = niceTop(Math.max(...c.cap.values) * BLOCK, 4);
    for (let k = 0; k <= 4; k++) tick(H - (H * k) / 4, (top * k) / 4);
    c.cap.values.forEach((v, i) => {
      const h = (H * v * BLOCK) / top;
      rect(i * 3, H - h, 2.4, h, "cap");
    });
    values = (i) => [blocks(c.cap.values[i])];
  } else {
    const up = (c.up && c.up.values) || [];
    const down = (c.down && c.down.values) || [];
    const both = c.up && c.down;
    const steps = both ? 2 : 4;
    const top = niceTop(Math.max(0, ...up, ...down), steps);
    const mid = both ? H / 2 : c.up ? H : 0;
    const span = both ? H / 2 : H;
    for (let k = 0; k <= steps; k++) {
      if (c.up) tick(mid - (span * k) / steps, (top * k) / steps, k && both ? "↑ " : "");
      if (c.down && (k || !c.up)) tick(mid + (span * k) / steps, (top * k) / steps, k && both ? "↓ " : "");
    }
    up.forEach((v, i) => rect(i * 3, mid - (span * v) / top, 2.4, (span * v) / top, "up"));
    down.forEach((v, i) => rect(i * 3, mid, 2.4, (span * v) / top, "down"));
    values = (i) => [c.up && "↑ " + bytes(up[i]), c.down && "↓ " + bytes(down[i])].filter(Boolean);
  }
  const guide = el("div", "guide");
  const tip = el("div", "tip");
  plot.append(svg, guide, tip);
  const hm = (t) => new Date(t * 1000).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" });
  plot.addEventListener("mousemove", (e) => {
    const box = plot.getBoundingClientRect();
    const i = Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - box.left) / box.width) * n)));
    guide.style.left = ((i + 0.5) * 100) / n + "%";
    tip.replaceChildren(el("b", null, hm(slotStart(i)) + " – " + hm(slotStart(i) + SLOT)), ...values(i).map((v) => el("div", null, v)));
    const left = e.clientX - box.left;
    tip.style.left = left + 12 + "px";
    tip.style.transform = left > box.width - 180 ? "translateX(calc(-100% - 24px))" : "";
    plot.classList.add("hover");
  });
  plot.addEventListener("mouseleave", () => plot.classList.remove("hover"));
  const ticks = el("div", "xticks");
  ticks.append(el("span", null, "−24 h"), el("span", null, "−12 h"), el("span", null, tr("maintenant")));
  const row = el("div", "row");
  row.append(plot, scale, ticks);
  wrap.append(row);
  return wrap;
}

// Haut d'échelle « rond » en unités binaires : `steps` graduations de
// 1, 2, 2,5 ou 5 × 10^k de l'unité (o, Kio, Mio…) couvrant `max` octets.
function niceTop(max, steps) {
  if (!(max > 0)) return steps * 1024;
  let unit = 1;
  while (max / unit >= 1024 && unit < 1024 ** 4) unit *= 1024;
  const raw = max / unit / steps;
  const p = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * p).find((x) => x >= raw);
  return step * steps * unit;
}

// Sélecteur « Afficher pour » (Nœud).
function selector() {
  const box = document.getElementById("selector");
  box.replaceChildren();
  if (!model.selector) return;
  const s = el("select");
  s.append(new Option(tr("Tous les utilisateurs"), ""));
  for (const u of model.selector.users) s.append(new Option(u.label ? u.label + " — " + short(u.id) : short(u.id), u.id));
  s.value = model.selector.current || "";
  s.addEventListener("change", () => choose(s.value || null));
  box.append(el("span", null, tr("Afficher pour") + " "), s);
}

function choose(u) {
  current = u;
  selected = null;
  expanded = false;
  document.getElementById("detail").style.display = "none";
  refresh();
}

// Tableau « Liens Connecteurs » (Nœud) : une ligne par appareil, regroupée
// par Utilisateur.
function table() {
  const box = document.getElementById("table");
  box.replaceChildren();
  if (!model.table) return;
  box.append(el("h3", null, tr("Liens Connecteurs")));
  const t = el("table");
  const head = el("tr");
  for (const h of ["Pseudo / Empreinte", "Adresse IP / pays", "Latence", "Débit actuel", "Montant 24 h", "Descendant 24 h"]) head.append(el("th", null, tr(h)));
  t.append(head);
  const by = new Map();
  for (const d of model.table) {
    if (!by.has(d.user)) by.set(d.user, []);
    by.get(d.user).push(d);
  }
  for (const [u, list] of by) {
    const g = el("tr", "group");
    const td = el("td", null, (list[0].label || "") + " " + short(u));
    td.colSpan = 6;
    g.append(td);
    t.append(g);
    for (const d of list) {
      const r = el("tr", "row");
      r.append(
        el("td", null, short(d.peer)),
        el("td", null, (d.ip || "—") + (d.country ? " / " + d.country : "")),
        el("td", "num", ms(d.latency_ms)),
        el("td", "num", "↑ " + rate(d.flow.rate_up) + " ↓ " + rate(d.flow.rate_down)),
        el("td", "num", bytes(d.flow.up_24h)),
        el("td", "num", bytes(d.flow.down_24h)),
      );
      r.addEventListener("click", () => choose(u));
      t.append(r);
    }
  }
  if (!model.table.length) {
    const r = el("tr");
    const td = el("td", null, tr("aucun appareil dans les dernières 24 h"));
    td.colSpan = 6;
    r.append(td);
    t.append(r);
  }
  box.append(t);
}

async function refresh() {
  const err = document.getElementById("err");
  try {
    model = await ADAPTERS[SOURCE]();
    err.hidden = true;
    document.getElementById("stamp").textContent = tr("mis à jour") + " " + new Date().toLocaleTimeString(LOCALE);
    render();
  } catch (e) {
    err.textContent = String(e.message || e);
    err.hidden = false;
  }
}

document.getElementById("close").addEventListener("click", () => {
  selected = null;
  document.getElementById("detail").style.display = "none";
  document.querySelectorAll(".card.selected").forEach((c) => c.classList.remove("selected"));
  drawLinks();
});
addEventListener("resize", () => model && drawLinks());
refresh();
setInterval(refresh, POLL_MS);
