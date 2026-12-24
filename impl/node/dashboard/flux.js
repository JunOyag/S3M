// Écran « Flux et espace » (deploiement.packaging#flux,
// protocols.mesures-flux), commun aux tableaux de bord du Nœud et du
// Connecteur : partenaires et Nœuds de secours entre le Connecteur et son
// Nœud hôte (aucun flux ne passe sous une carte), panneau de détail toujours
// visible avec 288 barres de 5 min. Les données viennent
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
// « pseudo · empreinte », ou l'empreinte seule (`deploiement.pseudos`).
function named(label, fingerprint, hex) {
  const fp = fingerprint || short(hex);
  return label ? label + " · " + fp : fp;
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
        title: x.label || x.user_fingerprint || short(x.user),
        fp: x.label ? x.user_fingerprint || short(x.user) : "",
        badge: tr("Appareil") + " " + (x.fingerprint || short(x.peer)),
        lines: [(x.ip || "—") + (x.country ? " · " + x.country : ""), tr("dernière requête") + " " + when(x.last_at)],
        details: [[tr("Appareil"), x.peer], [tr("Empreinte"), x.fingerprint || "—"], [tr("Adresse IP"), x.ip || "—"], [tr("Pays"), x.country || "—"], [tr("Latence"), ms(x.latency_ms)]],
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
  topPartners(m, parts, m.hosts[0]);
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
    // Même empreinte que dans la liste au-dessus des graphiques.
    const node = r.fingerprint || short(r.node_id);
    if (r.pending) charts.push({ title: T("flux.rescue_not_taken", { node }), cap: r.pending });
    if (r.down) charts.push({ title: T("flux.rescue_fetched", { node }), up: null, down: r.down });
    if (r.up) charts.push({ title: T("flux.rescue_sent", { node }), up: r.up, down: null });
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
  host.group = [];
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
    const volumes = "↑ " + bytes(f.up_24h) + "  ↓ " + bytes(f.down_24h);
    p.lines = [...p.lines, volumes + " " + tr("sur 24 h") + (f.rate_up || f.rate_down ? " · " + rate((f.rate_up || 0) + (f.rate_down || 0)) : "")];
    p.details.push(...flowDetails(f));
    // Ligne du schéma : latence et volumes du chemin utilisé.
    p.row = { latency: p.latency_ms, volumes };
    m.partners.push(p);
    host.group.push(p);
    m.links.push({ from: host.key, to: p.key, flow: p.flow, latency_ms: p.latency_ms, key: "link:" + p.key, stale: stale || p.off });
    if (stale && p.direct) {
      const d = p.off ? idle(p.direct) : p.direct;
      const direct = "↑ " + bytes(d.up_24h) + "  ↓ " + bytes(d.down_24h);
      p.lines.push(T("flux.direct") + " " + direct);
      p.details.push([T("flux.direct_title"), direct + " " + tr("sur 24 h")]);
      p.row = { latency: p.direct_latency_ms, volumes: direct };
      m.links.push({ from: "device:self", to: p.key, flow: d, latency_ms: p.direct_latency_ms, key: "link:direct:" + p.key, charts: flowCharts(d), label: T("flux.direct"), stale: p.off });
    }
  }
  const rest = parts.length - shown.length;
  if (rest > 0) host.group.push({ key: "others:" + host.key, title: T("flux.n_others", { n: rest }), row: { volumes: tr("cliquer pour déplier") }, others: true });
}

function flowDetails(f) {
  return [
    [tr("Débit montant"), rate(f.rate_up)],
    [tr("Débit descendant"), rate(f.rate_down)],
    [tr("Montant sur 24 h"), bytes(f.up_24h)],
    [tr("Descendant sur 24 h"), bytes(f.down_24h)],
  ];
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
      // Le dépôt ne vide pas la zone : copie gardée jusqu'au retour du Nœud.
      ...(z.held ? [T("flux.emergency_held")] : z.deposited ? [T("flux.emergency_deposited")] : []),
    ],
    meter: { value: z.used || 0, max: (z.used || 0) + (z.available || 0) },
    details: [[tr("Pseudo"), c.pseudo || "—"], [tr("Empreinte"), c.fingerprint || "—"], [tr("Adresse IP"), c.ip || "—"], [tr("Pays"), c.country || "—"], [tr("Zone d'urgence utilisée"), bytes(z.used)], [tr("Zone d'urgence disponible"), bytes(z.available)], ...(z.held ? [[T("flux.emergency_state"), T("flux.emergency_held")]] : z.deposited ? [[T("flux.emergency_state"), T("flux.emergency_deposited")]] : [])],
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
      // Partenaire commun à deux Nœuds hôtes (déménagement) : une ligne pour
      // chacun.
      key: "partner:" + p.node_id + (d.hosts.length > 1 ? ":" + h.node_id.slice(0, 12) : ""),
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
      direct_latency_ms: p.connector_latency_ms,
    }));
    topPartners(m, parts, card, stale);
  }
  m.rescue = rescueCard(d.rescue || [], false);
  if (m.rescue) {
    const up = (d.rescue || []).reduce((a, r) => a + (r.up_24h || 0), 0);
    const down = (d.rescue || []).reduce((a, r) => a + (r.down_24h || 0), 0);
    m.links.push({ from: "device:self", to: "rescue", flow: { rate_up: 0, rate_down: 0, up_24h: up, down_24h: 0 }, key: "link:rescue:deposit", label: tr("dépôts") });
    const host = (d.hosts || []).find((h) => h.reachable);
    if (host) m.links.push({ from: "rescue", to: "host:" + host.node_id, flow: { rate_up: 0, rate_down: 0, up_24h: 0, down_24h: down }, key: "link:rescue:host", label: tr("récupération") });
  }
  return m;
}

// ------------------------------------------------------------ rendu

// Partenaire : une ligne (nom, empreinte, pays, état, latence, volumes) ; le
// reste est dans l'infobulle et dans le détail.
function rowNode(c, n) {
  n.append(el("h3", null, c.title));
  if (c.fp) n.append(el("span", "badge fp", c.fp));
  if (c.badge) n.append(el("span", "badge", c.badge));
  n.append(el("span", "space"));
  if (c.row.latency) n.append(el("span", "l lat", ms(c.row.latency)));
  n.append(el("span", "l", c.row.volumes));
  if (c.lines) n.title = c.lines.join("\n");
}

function cardNode(c) {
  const n = el("div", "card" + (c.row ? " line" : "") + (c.off ? " off" : "") + (c.extraClass ? " " + c.extraClass : "") + (selected === c.key ? " selected" : ""));
  n.dataset.key = c.key;
  // Motif de fond : device, host, partner ou rescue.
  n.dataset.kind = c.others ? "partner" : c.key.split(":")[0];
  n.tabIndex = 0;
  c.node = n;
  if (c.row) rowNode(c, n);
  else {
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
  }
  n.addEventListener("mouseenter", () => {
    hovered = c.key;
    drawLinks();
  });
  n.addEventListener("mouseleave", () => {
    hovered = null;
    drawLinks();
  });
  const act = () => {
    if (c.others) {
      expanded = true;
      refresh();
    } else open(c.key);
  };
  n.addEventListener("click", act);
  n.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    e.preventDefault();
    act();
  });
  return n;
}

// Place d'une colonne ; `stick` : contenu centré, gardé visible au défilement.
function cell(column, row, cards, stick) {
  const c = el("div", "cell" + (stick ? " pole" : ""));
  c.style.gridColumn = column;
  c.style.gridRow = row;
  const box = el("div", "stack");
  cards.forEach((x) => box.append(cardNode(x)));
  c.append(box);
  return c;
}

// Écart entre deux liaisons qui contournent les partenaires.
const LANE_CHIP = 30;
const LANE = 11;
let lanes = { top: [], bottom: [], gap: LANE };

// Même disposition partout (Connecteur, Nœud en total ou pour un
// Utilisateur) : appareils à gauche, partenaires et Nœuds de secours au
// milieu, Nœud hôte à droite ; les liaisons appareil ↔ Nœud hôte contournent
// le milieu, par-dessus (premier Nœud hôte) ou par-dessous (second, pendant un
// déménagement). Aucun flux n'en croise un autre ni ne passe sous une carte.
function render() {
  const cols = document.getElementById("cols");
  const focus = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.key : null;
  const n = Math.max(1, model.hosts.length);
  const groups = model.hosts.map((h) => [...(h.group || [])]);
  if (model.rescue && groups.length) {
    const i = model.hosts.findIndex((h) => !h.off);
    groups[i < 0 ? n - 1 : i].push(model.rescue);
  }
  cols.replaceChildren(cell(1, "1 / span " + n, model.devices, true));
  model.hosts.forEach((h, i) => {
    cols.append(cell(2, i + 1, groups[i]), cell(3, i + 1, [h], true));
  });
  lanes = { top: [], bottom: [], gap: LANE };
  const order = (l) => model.devices.findIndex((c) => c.key === l.from);
  for (const l of shownLinks().filter((x) => isLane(x))) (l.to === model.hosts[0].key ? lanes.top : lanes.bottom).push(l);
  lanes.top.sort((a, b) => order(a) - order(b));
  if ([...lanes.top, ...lanes.bottom].some((l) => l.chip)) lanes.gap = LANE_CHIP;
  const room = (list) => (list.length ? list.length * lanes.gap + 14 : 0) + "px";
  cols.style.paddingTop = room(lanes.top);
  cols.style.paddingBottom = room(lanes.bottom);
  // Cartes de bout : assez hautes pour écarter leurs départs.
  for (const c of [...model.devices, ...model.hosts]) {
    const ends = model.links.filter((l) => !isLane(l) && (l.from === c.key || l.to === c.key)).length;
    if (ends > 4) c.node.style.minHeight = Math.min(240, ends * 13) + "px";
  }
  if (focus && cardByKey(focus)) cardByKey(focus).focus({ preventScroll: true });
  selector();
  table();
  requestAnimationFrame(drawLinks);
  if (selected) detail(selected);
}

function cardByKey(key) {
  return document.querySelector('.card[data-key="' + CSS.escape(key) + '"]');
}

// Liaison entre un appareil et un Nœud hôte, partenaires entre les deux.
function isLane(l) {
  return l.from.startsWith("device:") && l.to.startsWith("host:");
}

// Un lien n'est tracé que si ses deux bouts répondent, sauf en pointillés.
function shownLinks() {
  return model.links.filter((l) => {
    const a = cardByKey(l.from);
    const b = cardByKey(l.to);
    return a && b && (l.stale || (!a.classList.contains("off") && !b.classList.contains("off")));
  });
}

// Ligne brisée à angles droits, coins arrondis, décalée de `o` vers sa
// droite (dans le sens du tracé) : deux traits côte à côte restent parallèles.
function ortho(pts, o) {
  const dir = pts.slice(1).map((p, i) => [Math.sign(p[0] - pts[i][0]), Math.sign(p[1] - pts[i][1])]);
  const at = pts.map(([x, y], i) => {
    for (const [dx, dy] of new Set([dir[Math.max(0, i - 1)], dir[Math.min(dir.length - 1, i)]])) {
      x -= dy * o;
      y += dx * o;
    }
    return [x, y];
  });
  let d = `M${at[0]}`;
  for (let i = 1; i < at.length - 1; i++) {
    const r = 10;
    const [x, y] = at[i];
    const [a, b] = [dir[i - 1], dir[i]];
    d += ` L${x - a[0] * r},${y - a[1] * r} Q${x},${y} ${x + b[0] * r},${y + b[1] * r}`;
  }
  return d + ` L${at[at.length - 1]}`;
}

// Liens : deux traits côte à côte (montant, descendant) d'épaisseur liée au
// débit. Les départs sont répartis sur le côté de chaque carte, dans l'ordre
// des cartes d'en face. Seuls les liens `chip` portent une étiquette ; les
// autres donnent leurs chiffres sur la ligne du partenaire.
let hovered = null;
function drawLinks() {
  const svg = document.getElementById("links");
  const stageEl = document.getElementById("stage");
  const stage = stageEl.getBoundingClientRect();
  svg.setAttribute("width", stageEl.offsetWidth);
  svg.setAttribute("height", stageEl.offsetHeight);
  svg.replaceChildren();
  stageEl.querySelectorAll(".chip").forEach((c) => c.remove());
  const ns = "http://www.w3.org/2000/svg";
  const rects = new Map();
  const rect = (key) => {
    if (!rects.has(key)) {
      const r = cardByKey(key).getBoundingClientRect();
      rects.set(key, { left: r.left - stage.left, right: r.right - stage.left, top: r.top - stage.top, bottom: r.bottom - stage.top, cx: r.left + r.width / 2 - stage.left, cy: r.top + r.height / 2 - stage.top, h: r.height });
    }
    return rects.get(key);
  };
  const live = shownLinks();
  const max = Math.max(1, ...live.map((l) => (l.flow ? Math.max(l.flow.rate_up || 0, l.flow.rate_down || 0) : 0)));
  const width = (r) => 1.5 + (4.5 * Math.log10(1 + (r || 0))) / Math.log10(1 + max);
  // Côtés : liens de chaque côté de chaque carte, dans l'ordre des cartes
  // d'en face.
  const sides = new Map();
  for (const l of live.filter((x) => !isLane(x))) {
    l.ltr = rect(l.from).cx < rect(l.to).cx;
    for (const [key, side, other] of [[l.from, l.ltr ? "right" : "left", l.to], [l.to, l.ltr ? "left" : "right", l.from]]) {
      const k = key + " " + side;
      if (!sides.has(k)) sides.set(k, []);
      sides.get(k).push({ l, key, other });
    }
  }
  const port = new Map();
  for (const list of sides.values()) {
    list.sort((x, y) => rect(x.other).cy - rect(y.other).cy);
    const r = rect(list[0].key);
    const pad = Math.min(14, r.h / 4);
    list.forEach((x, i) => port.set(x.l.key + " " + x.key, list.length === 1 ? r.cy : r.top + pad + ((r.h - 2 * pad) * i) / (list.length - 1)));
  }
  for (const l of live) {
    const ra = rect(l.from);
    const rb = rect(l.to);
    let d;
    let cx;
    let cy;
    if (isLane(l)) {
      const top = lanes.top.includes(l);
      const list = top ? lanes.top : lanes.bottom;
      const i = list.indexOf(l);
      const H = stageEl.offsetHeight;
      // Le premier appareil passe le plus à l'extérieur : pas de croisement.
      const y = top ? 8 + lanes.gap * (i + 0.5) : H - 8 - lanes.gap * (i + 0.5);
      const end = rb.cx + (list.length - 1 - 2 * i) * 8;
      const arrive = [[end, y], [end, top ? rb.top : rb.bottom]];
      const x = ra.right + 12 + 11 * i;
      const pts = list.length === 1 ? [[ra.cx, top ? ra.top : ra.bottom], [ra.cx, y], ...arrive] : [[ra.right, ra.cy], [x, ra.cy], [x, y], ...arrive];
      d = (o) => ortho(pts, o);
      cx = stageEl.offsetWidth / 2;
      cy = y;
    } else {
      const x1 = l.ltr ? ra.right : ra.left;
      const x2 = l.ltr ? rb.left : rb.right;
      const y1 = port.get(l.key + " " + l.from);
      const y2 = port.get(l.key + " " + l.to);
      const mx = (x1 + x2) / 2;
      d = (o) => `M${x1},${y1 + o} C${mx},${y1 + o} ${mx},${y2 + o} ${x2},${y2 + o}`;
      cx = mx;
      cy = (y1 + y2) / 2;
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
      if (l.stale) p.setAttribute("stroke-dasharray", "4 5");
      p.setAttribute("opacity", focus ? "1" : dim ? ".15" : l.stale ? ".5" : ".75");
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
      c.textContent = linkText(l).join(" · ");
      c.addEventListener("click", () => open(l.key));
      stageEl.append(c);
      c.style.left = cx - c.offsetWidth / 2 + "px";
      c.style.top = cy - c.offsetHeight / 2 + "px";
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

let later = null;
function open(key, wait) {
  selected = key;
  document.querySelectorAll(".card.selected").forEach((c) => c.classList.remove("selected"));
  const c = cardByKey(key);
  if (c) c.classList.add("selected");
  if (detail(key)) document.getElementById("detail").scrollTop = 0;
  // Le détail vient de prendre de la place : l'élément choisi reste visible.
  if (c) c.scrollIntoView({ block: "nearest" });
  drawLinks();
  // Côté Connecteur : l'historique d'un acteur se demande à son ouverture.
  clearTimeout(later);
  if (SOURCE === "connector" && selectedSubject()) later = setTimeout(refresh, wait || 0);
}

function close() {
  selected = null;
  document.getElementById("work").classList.remove("split");
  document.querySelectorAll(".card.selected").forEach((c) => c.classList.remove("selected"));
}

function actors() {
  return [...model.devices, ...model.hosts, ...model.partners, ...(model.rescue ? [model.rescue] : [])];
}

function detail(key) {
  const body = document.getElementById("detail-body");
  const all = actors();
  let item = all.find((c) => c.key === key);
  if (!item) {
    const l = model.links.find((x) => x.key === key);
    if (!l) {
      document.getElementById("work").classList.remove("split");
      return false;
    }
    const f = l.flow || {};
    const from = all.find((c) => c.key === l.from);
    const to = all.find((c) => c.key === l.to);
    item = {
      title: (from ? from.title : "") + " ↔ " + (to ? to.title : ""),
      details: [[tr("Latence"), ms(l.latency_ms)], ...flowDetails(f)],
      charts: l.charts || flowCharts(f),
    };
  }
  const values = el("div");
  values.append(el("h2", null, item.title));
  const dl = el("dl");
  for (const [k, v] of item.details || []) dl.append(el("dt", null, k), el("dd", null, v));
  values.append(dl);
  const charts = el("div");
  for (const c of item.charts || []) charts.append(chart(c));
  body.replaceChildren(values, charts);
  document.getElementById("work").classList.add("split");
  return true;
}

// Taille du détail : réglée par la poignée (souris ou flèches), retenue pour
// chaque disposition (à droite sur un écran large, sinon en bas).
const wide = matchMedia("(min-width: 1400px)");
const sizeKey = () => (wide.matches ? "s3m-flux-right" : "s3m-flux-bottom");
function setSize(percent, save) {
  const v = Math.min(75, Math.max(20, percent));
  document.getElementById("work").style.setProperty("--detail", v + "%");
  if (!save) return;
  try {
    localStorage.setItem(sizeKey(), String(v));
  } catch (_) {}
}
function loadSize() {
  let v = 0;
  try {
    v = Number(localStorage.getItem(sizeKey()));
  } catch (_) {}
  setSize(v > 0 ? v : wide.matches ? 33 : 45);
}
function splitter() {
  const bar = document.getElementById("split");
  const work = document.getElementById("work");
  bar.title = tr("Glisser pour régler la taille du détail");
  bar.setAttribute("aria-label", bar.title);
  const from = (e) => {
    const r = work.getBoundingClientRect();
    return wide.matches ? (100 * (r.right - e.clientX)) / r.width : (100 * (r.bottom - e.clientY)) / r.height;
  };
  bar.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    bar.setPointerCapture(e.pointerId);
  });
  bar.addEventListener("pointermove", (e) => bar.hasPointerCapture(e.pointerId) && setSize(from(e)));
  bar.addEventListener("pointerup", (e) => setSize(from(e), true));
  bar.addEventListener("keydown", (e) => {
    const step = { ArrowUp: 3, ArrowLeft: 3, ArrowDown: -3, ArrowRight: -3 }[e.key];
    if (!step) return;
    e.preventDefault();
    e.stopPropagation();
    setSize(parseFloat(work.style.getPropertyValue("--detail")) + step, true);
  });
  wide.addEventListener("change", loadSize);
  loadSize();
}

// Flèches haut et bas : partenaire précédent ou suivant, détail ouvert.
addEventListener("keydown", (e) => {
  if (!model || !selected || (e.key !== "ArrowUp" && e.key !== "ArrowDown") || /^(SELECT|INPUT)$/.test(e.target.tagName)) return;
  const list = model.partners;
  const i = list.findIndex((c) => c.key === selected);
  if (i < 0) return;
  e.preventDefault();
  const next = list[i + (e.key === "ArrowDown" ? 1 : -1)];
  if (!next) return;
  open(next.key, 250);
  cardByKey(next.key).focus({ preventScroll: true });
});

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
  for (const u of model.selector.users) s.append(new Option(named(u.label, u.fingerprint, u.id), u.id));
  s.value = model.selector.current || "";
  s.addEventListener("change", () => choose(s.value || null));
  box.append(el("span", null, tr("Afficher pour") + " "), s);
}

function choose(u) {
  current = u;
  expanded = false;
  close();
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
    const td = el("td", null, named(list[0].label, list[0].user_fingerprint, u));
    td.title = u;
    td.colSpan = 6;
    g.append(td);
    t.append(g);
    for (const d of list) {
      const r = el("tr", "row");
      const device = el("td", null, tr("Appareil") + " " + (d.fingerprint || short(d.peer)));
      device.title = d.peer;
      r.append(
        device,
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

let asked = 0;
async function refresh() {
  const err = document.getElementById("err");
  const n = ++asked;
  try {
    const m = await ADAPTERS[SOURCE]();
    // Réponse dépassée par une demande plus récente.
    if (n !== asked) return;
    model = m;
    err.hidden = true;
    document.getElementById("stamp").textContent = tr("mis à jour") + " " + new Date().toLocaleTimeString(LOCALE);
    render();
  } catch (e) {
    if (n !== asked) return;
    err.textContent = String(e.message || e);
    err.hidden = false;
  }
}

document.getElementById("close").addEventListener("click", () => {
  close();
  drawLinks();
});
splitter();
// Cartes de bout gardées visibles au défilement : les liens les suivent.
document.getElementById("scroll").addEventListener("scroll", () => model && drawLinks(), { passive: true });
new ResizeObserver(() => model && drawLinks()).observe(document.getElementById("stage"));
refresh();
setInterval(refresh, POLL_MS);
