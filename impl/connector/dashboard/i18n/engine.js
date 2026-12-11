// Traduction de l'affichage (`deploiement.packaging#langues`) : le texte
// français, source des libellés, est remplacé à l'affichage par sa
// traduction dans la langue choisie (Français, English, 한국어). Les textes
// composés à la volée (nombres, noms) restent en français s'ils n'ont pas
// d'entrée exacte.
(function () {
  "use strict";
  const LANGS = [
    ["fr", "Français", '<rect width="1" height="2" fill="#0055a4"/><rect x="1" width="1" height="2" fill="#fff"/><rect x="2" width="1" height="2" fill="#ef4135"/>', "0 0 3 2"],
    ["en", "English", '<rect width="60" height="30" fill="#012169"/><path d="M0 0l60 30M60 0L0 30" stroke="#fff" stroke-width="6"/><path d="M0 0l60 30M60 0L0 30" stroke="#c8102e" stroke-width="2"/><path d="M30 0v30M0 15h60" stroke="#fff" stroke-width="10"/><path d="M30 0v30M0 15h60" stroke="#c8102e" stroke-width="6"/>', "0 0 60 30"],
    ["ko", "한국어", '<rect width="36" height="24" fill="#fff"/><circle cx="18" cy="12" r="6" fill="#cd2e3a"/><path d="M12 12a6 6 0 0 0 12 0a3 3 0 0 0-6 0a3 3 0 0 1-6 0" fill="#0047a0"/><g stroke="#000" stroke-width="1.2"><path d="M6 4l3 4M5 5l3 4M4 6l3 4"/><path d="M30 4l-3 4M31 5l-3 4M32 6l-3 4"/><path d="M6 20l3-4M5 19l3-4M4 18l3-4"/><path d="M30 20l-3-4M31 19l-3-4M32 18l-3-4"/></g>', "0 0 36 24"],
  ];
  // Choix fait dans ce navigateur (propre à l'adresse, donc à l'identité),
  // sinon langue de S3m donnée par le moteur (`lang.js`), sinon anglais
  // (`deploiement.packaging#langue-tableau-de-bord`).
  const known = (l) => LANGS.some((x) => x[0] === l);
  let lang = known(window.S3M_DEFAULT_LANG) ? window.S3M_DEFAULT_LANG : "en";
  try {
    const saved = localStorage.getItem("s3m-lang");
    if (known(saved)) lang = saved;
  } catch (_) {}
  document.documentElement.lang = lang;
  const col = { fr: 0, en: 1, ko: 2 }[lang];
  // Libellés fixes : texte français → traduction ; modèles : expression
  // reconnaissant le texte français, et ses paramètres dans l'ordre.
  const D = col === 0 ? null : {};
  const TPL = [];
  const PARAM = /\{([A-Za-z0-9_]*)(?::[^}]*)?\}/g;
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  for (const k in S3M_CATALOG) {
    const row = S3M_CATALOG[k];
    if (!D) break;
    if (row[0].indexOf("{") < 0) {
      D[row[0]] = row[col];
      continue;
    }
    const names = [];
    let re = "^";
    let last = 0;
    row[0].replace(PARAM, (m, name, at) => {
      re += esc(row[0].slice(last, at)) + "([\\s\\S]*?)";
      names.push(name || String(names.length));
      last = at + m.length;
      return m;
    });
    re += esc(row[0].slice(last)) + "$";
    // Modèle très court à plusieurs paramètres (« {0} sur {1} ») : ses
    // paramètres restent courts, sans quoi il avalerait n'importe quelle phrase.
    const literal = row[0].replace(PARAM, "").replace(/\s+/g, "").length;
    // Unités (« {n} jour ») : paramètres numériques seulement, sinon toute
    // phrase finissant par « jour » serait prise pour une durée.
    TPL.push([new RegExp(re), names, row[col], names.length > 1 && literal < 12, k.startsWith("unit.")]);
  }
  // Paramètres d'un modèle : `{nom}` ou `{0}` ; `{}` : par position.
  function fill(t, params) {
    let i = 0;
    return t.replace(PARAM, (m, name) => {
      const key = name || String(i++);
      return params[key] !== undefined ? String(params[key]) : m;
    });
  }
  // Libellé du catalogue par sa clé anglaise, dans la langue choisie.
  function byKey(key, params) {
    const row = S3M_CATALOG[key];
    if (!row) return key;
    return fill(row[col] || row[0], params || {});
  }

  // Résultats gardés : les mêmes textes reviennent à chaque rafraîchissement.
  const memo = new Map();
  function lookup(k) {
    if (memo.has(k)) return memo.get(k);
    const v = search(k);
    if (memo.size > 5000) memo.clear();
    memo.set(k, v);
    return v;
  }
  function search(k) {
    const v = exact(k);
    if (v !== undefined) return v;
    if (!/[A-Za-zÀ-ÿ]{2}/.test(k)) return undefined;
    // Pictogramme ou ponctuation autour d'un libellé (« 📷 Scanner… »,
    // « ‹ Précédent », « Suivant › ») : le libellé est traduit seul.
    const pad = /^([^\p{L}\p{N}«“"(]*?)(\p{L}[\s\S]*?)([^\p{L}\p{N}.…)»”"]*)$/u.exec(k);
    if (pad && (pad[1] || pad[3])) {
      const inner = exact(pad[2]);
      if (inner !== undefined) return pad[1] + inner + pad[3];
    }
    const v2 = template(k);
    if (v2 !== undefined) return v2;
    // Modèle en minuscule affiché avec une majuscule (« Inconnu (…) »).
    const lo = k.charAt(0).toLowerCase() + k.slice(1);
    if (lo === k) return undefined;
    const v3 = template(lo);
    return v3 === undefined ? undefined : v3.charAt(0).toUpperCase() + v3.slice(1);
  }
  function template(k) {
    for (const [re, names, target, short, unit] of TPL) {
      const m = re.exec(k);
      if (m && short && m.slice(1).some((x) => x.length > 40)) continue;
      if (m && unit && !m.slice(1).every((x) => /^[\d.,\s  −-]+$/.test(x))) continue;
      if (m) {
        const p = {};
        // Paramètres eux-mêmes traduits s'ils sont au catalogue (aide d'un
        // champ suivie de « (appliqué immédiatement) »…).
        names.forEach((n, j) => {
          if (p[n] === undefined) {
            const x = m[j + 1];
            const t = x.trim() && x.trim() !== k ? lookup(x.trim()) : undefined;
            p[n] = t === undefined ? x : x.replace(x.trim(), t);
          }
        });
        return fill(target, p);
      }
    }
    return undefined;
  }
  function exact(k) {
    let v = D[k];
    if (v !== undefined) return v;
    // Clé en minuscule affichée avec une majuscule (et l'inverse).
    const lo = k.charAt(0).toLowerCase() + k.slice(1);
    if ((v = D[lo]) !== undefined) return v.charAt(0).toUpperCase() + v.slice(1);
    const up = k.charAt(0).toUpperCase() + k.slice(1);
    if ((v = D[up]) !== undefined) return v;
    return undefined;
  }
  // Clés envoyées par les moteurs : `⟦clé⟧` ou `⟦clé|{paramètres}⟧`,
  // paramètres eux-mêmes à clés ; un instant Unix devient une date locale.
  const OPEN = "⟦", CLOSE = "⟧";
  // Tailles écrites en français par les moteurs (« 1,5 Gio ») : unités de la langue.
  const SIZE_UNITS = { o: "unit.b", Ko: "unit.kb", Kio: "unit.kb", Mo: "unit.mb", Mio: "unit.mb", Go: "unit.gb", Gio: "unit.gb", To: "unit.tb", Tio: "unit.tb", Po: "unit.pb" };
  function sizes(v) {
    if (col === 0) return v;
    return v.replace(/(\d+(?:[.,]\d+)?)\s?(Kio|Mio|Gio|Tio|Ko|Mo|Go|To|Po|o)(?![A-Za-zÀ-ÿ])/g, (m, n, u) => n.replace(",", ".") + " " + byKey(SIZE_UNITS[u]));
  }
  function param(v) {
    if (/^\d{10}$/.test(v) && +v > 1.4e9 && +v < 4.2e9) return new Date(+v * 1000).toLocaleString(lang);
    return sizes(decode(v));
  }
  function decode(s) {
    if (s.indexOf(OPEN) < 0) return s;
    let out = "";
    let i = 0;
    while (i < s.length) {
      const a = s.indexOf(OPEN, i);
      if (a < 0) {
        out += s.slice(i);
        break;
      }
      out += s.slice(i, a);
      let depth = 0;
      let e = -1;
      for (let j = a + 1; j < s.length; j++) {
        if (s[j] === OPEN) depth++;
        else if (s[j] === CLOSE) {
          if (depth === 0) {
            e = j;
            break;
          }
          depth--;
        }
      }
      if (e < 0) {
        out += s.slice(a);
        break;
      }
      const body = s.slice(a + 1, e);
      const bar = body.indexOf("|");
      let key = body;
      let params = {};
      if (bar >= 0) {
        key = body.slice(0, bar);
        try {
          params = JSON.parse(body.slice(bar + 1));
        } catch (_) {}
      }
      const p = {};
      for (const n in params) p[n] = param(String(params[n]));
      out += byKey(key, p);
      i = e + 1;
    }
    return out;
  }
  function tr(s) {
    if (typeof s !== "string") return s;
    // Infobulle de plusieurs lignes (aide + « Cliquer pour trier ») : ligne par ligne.
    if (s.trim().indexOf("\n") >= 0) return s.split("\n").map(tr1).join("\n");
    return tr1(s);
  }
  function tr1(s) {
    if (s.indexOf(OPEN) >= 0) {
      const d = decode(s);
      // Texte affiché en tête de cellule : majuscule initiale, comme ailleurs.
      return s.trimStart().startsWith(OPEN) ? d.replace(/^(\s*)(\S)/, (m, w, c) => w + c.toUpperCase()) : d;
    }
    if (!D) return s;
    const k = s.trim();
    if (!k) return s;
    const v = lookup(k);
    // Tailles écrites en français (« 100.0 Gio ») : unités de la langue.
    return v === undefined ? sizes(s) : s.replace(k, v);
  }
  const ATTRS = ["title", "placeholder", "aria-label"];
  // Textes déjà traduits : jamais retraduits (« au » → « to », que
  // l'observateur reverrait et prendrait pour « To », téraoctet).
  const done = new WeakMap();
  function translate(node) {
    if (node.nodeType === 3) {
      if (done.get(node) === node.nodeValue) return;
      if (node.parentElement && node.parentElement.closest('[translate="no"]')) return;
      const t = tr(node.nodeValue);
      if (t !== node.nodeValue) node.nodeValue = t;
      done.set(node, t);
      return;
    }
    if (node.nodeType !== 1 || node.tagName === "SCRIPT" || node.tagName === "STYLE" || node.tagName === "TEXTAREA") return;
    // `translate="no"` : contenu laissé tel quel (journal, en anglais).
    if (node.closest('[translate="no"]')) return;
    let mine = done.get(node);
    for (const a of ATTRS) {
      const x = node.getAttribute && node.getAttribute(a);
      if (x && !(mine && mine[a] === x)) {
        const t = tr(x);
        if (t !== x) node.setAttribute(a, t);
        if (!mine) done.set(node, (mine = {}));
        mine[a] = t;
      }
    }
    if (node.tagName === "INPUT" && (node.type === "button" || node.type === "submit") && node.value) node.value = tr(node.value);
    for (const c of node.childNodes) translate(c);
  }
  {
    const start = () => {
      translate(document.body);
      document.title = tr(document.title);
      new MutationObserver((list) => {
        for (const m of list) {
          if (m.type === "characterData") translate(m.target);
          else if (m.type === "attributes") translate(m.target);
          else m.addedNodes.forEach(translate);
        }
        const t = tr(document.title);
        if (t !== document.title) document.title = t;
      }).observe(document.body, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTRS });
    };
    if (document.body) start();
    else document.addEventListener("DOMContentLoaded", start);
  }

  // Sélecteur de langue (drapeaux), pour l'en-tête du tableau de bord.
  function flag(l) {
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("viewBox", l[3]);
    s.setAttribute("class", "flag");
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = l[2];
    return s;
  }
  function langSwitch() {
    const box = document.createElement("div");
    box.className = "lang-switch";
    const cur = LANGS.find((l) => l[0] === lang);
    const b = document.createElement("button");
    b.type = "button";
    b.className = "lang-current";
    b.title = tr("Langue de l'affichage");
    b.setAttribute("aria-haspopup", "listbox");
    b.append(flag(cur), document.createTextNode(cur[1]));
    const list = document.createElement("div");
    list.className = "lang-list";
    list.setAttribute("role", "listbox");
    list.hidden = true;
    for (const l of LANGS) {
      const o = document.createElement("button");
      o.type = "button";
      o.setAttribute("role", "option");
      o.setAttribute("aria-selected", String(l[0] === lang));
      o.append(flag(l), document.createTextNode(l[1]));
      o.addEventListener("click", () => {
        try {
          localStorage.setItem("s3m-lang", l[0]);
        } catch (_) {}
        location.reload();
      });
      list.appendChild(o);
    }
    b.addEventListener("click", (ev) => {
      ev.stopPropagation();
      list.hidden = !list.hidden;
    });
    document.addEventListener("click", () => (list.hidden = true));
    box.append(b, list);
    return box;
  }
  window.s3mT = tr;
  window.T = byKey;
  window.s3mLang = lang;
  window.s3mLangSwitch = langSwitch;
})();
