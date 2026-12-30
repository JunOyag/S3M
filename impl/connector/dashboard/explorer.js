"use strict";
// Libellés : `T("clé anglaise", { paramètres })` (i18n.js), en français par défaut.
const T = window.T || ((k) => k);
// Explorateur de l'espace S3m (dashboard Connecteur) : navigation, dossiers,
// envoi par glisser-déposer, sélection multiple, déplacement, téléchargement,
// partage, suppression, « garder sur cet appareil », couleurs de dossier.

const token = (() => {
  const t = new URLSearchParams(location.hash.slice(1)).get("token");
  try {
    if (t) localStorage.setItem("s3m-token", t);
    return t || localStorage.getItem("s3m-token") || "";
  } catch (_) {
    return t || "";
  }
})();

// Thème choisi dans le dashboard (clair / foncé / système).
function applyTheme() {
  let t = "systeme";
  try {
    t = localStorage.getItem("s3m-theme") || "systeme";
  } catch (_) {}
  if (t === "clair") document.documentElement.dataset.theme = "light";
  else if (t === "fonce") document.documentElement.dataset.theme = "dark";
  else delete document.documentElement.dataset.theme;
}
applyTheme();
addEventListener("storage", (ev) => ev.key === "s3m-theme" && applyTheme());

// Morceau envoyé ou lu (octets), comme `explorer::CHUNK`.
const CHUNK = 512 * 1024;
// Dossier des partages reçus : toujours « .shared », nom réservé à la racine.
const SHARED = "/.shared";
const PRESETS = ["#e05a4f", "#f08c2e", "#e0b100", "#3fa34d", "#2a9d8f", "#3b7dd8", "#8a5cd0", "#d0549a"];

let cwd = "/";
let folderMode = false;
let readOnly = false;
let busy = 0;
// Import en cours : lu par le tableau de bord (cadre gardé pendant la visite
// d'une autre page) ; fermer l'onglet demande confirmation.
let importing = 0;
window.s3mImporting = () => importing > 0;
window.addEventListener("beforeunload", (ev) => {
  if (importing > 0) {
    ev.preventDefault();
    ev.returnValue = "";
  }
});
let contacts = [];
let entries = [];
// Sélection : chemins choisis et ancre du shift+clic.
let selected = new Set();
let anchor = null;
// Pagination : lignes par page (mémorisé) et page affichée.
let pageSize = 50;
try {
  pageSize = Number(localStorage.getItem("s3m-explorer-lignes")) || 50;
} catch (_) {}
let pageNo = 0;
const pageCount = () => Math.max(1, Math.ceil(entries.length / pageSize));
const shown = () => entries.slice(pageNo * pageSize, (pageNo + 1) * pageSize);
// Identité changée : « Rechiffrer avec la nouvelle clé » proposé.
let reencryptable = false;
// Version passée parcourue (`protocols.historique-versions`) : hash de sa
// racine et libellé ; null : version actuelle.
let version = null;
let versionLabel = "";
const when = (t) => (t > 1.4e9 ? new Date(t * 1000).toLocaleString() : "date inconnue");

const $ = (id) => document.getElementById(id);
function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}
const join = (dir, name) => (dir === "/" ? "/" + name : dir + "/" + name);
const parent = (p) => (p.lastIndexOf("/") <= 0 ? "/" : p.slice(0, p.lastIndexOf("/")));
const base = (p) => p.slice(p.lastIndexOf("/") + 1);
const inShared = (p) => p === SHARED || p.startsWith(SHARED + "/");

async function call(nom, body) {
  const r = await fetch("/api/action/" + encodeURIComponent(nom), {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  }).catch(() => {
    // Aucune réponse : S3m est arrêté ou redémarre (l'explorateur réessaie).
    throw new Error("● S3m arrêté — nouvelle tentative…");
  });
  if (!r.ok) throw new Error((await r.text()) || r.statusText);
  return r.json().catch(() => ({}));
}

function status(text, err) {
  const s = $("status");
  s.textContent = text || "";
  s.classList.toggle("err", !!err);
}

function size(n) {
  const u = ["unit.b", "unit.kb", "unit.mb", "unit.gb", "unit.tb"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  const v = Number(n).toLocaleString(window.s3mLang || "fr", { maximumFractionDigits: i && n < 10 ? 1 : 0 });
  return v + " " + T(u[i]);
}

// Icônes (SVG : un dossier prend sa couleur).
const SVG = "http://www.w3.org/2000/svg";
function icon(kind, color) {
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("class", "ico");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(SVG, "path");
  const d = {
    folder: "M3 6.5A1.5 1.5 0 0 1 4.5 5h4.6l2 2h8.4A1.5 1.5 0 0 1 21 8.5v9a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5z",
    file: "M6 3h8l5 5v12a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1zm8 0v5h5",
    up: "M12 5l-6 6h4v8h4v-8h4z",
    share: "M16 5a3 3 0 1 1 0 .01zM6 12a3 3 0 1 1 0 .01zM16 19a3 3 0 1 1 0 .01zM8.6 10.7l4.8-2.9M8.6 13.3l4.8 2.9",
    people: "M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zm-6 9c0-3.3 2.7-6 6-6s6 2.7 6 6M16 11a3 3 0 1 0 0-6M18 14c2 .6 3.5 2.6 3.5 5",
    down: "M12 4v11m-5-5 5 5 5-5M5 20h14",
    edit: "M4 20h4L19 9l-4-4L4 16zM14 6l4 4",
    star: "M12 3.5l2.6 5.4 5.9.8-4.3 4.1 1 5.8-5.2-2.8-5.2 2.8 1-5.8-4.3-4.1 5.9-.8z",
  }[kind];
  p.setAttribute("d", d);
  if (kind === "folder" || kind === "up") {
    p.setAttribute("fill", color || "var(--folder)");
  } else if (kind === "star" && color) {
    p.setAttribute("fill", color);
    p.setAttribute("stroke", color);
  } else {
    p.setAttribute("fill", "none");
    p.setAttribute("stroke", "currentColor");
    p.setAttribute("stroke-width", "1.7");
    p.setAttribute("stroke-linejoin", "round");
    p.setAttribute("stroke-linecap", "round");
  }
  s.appendChild(p);
  return s;
}

// ------------------------------------------------------------ hexadécimal

function toHex(bytes) {
  const h = new Array(bytes.length);
  for (let i = 0; i < bytes.length; i++) h[i] = (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
  return h.join("");
}
function fromHex(s) {
  const b = new Uint8Array(s.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(s.substr(i * 2, 2), 16);
  return b;
}

// ------------------------------------------------------------ fenêtres

// Fenêtre générique : `build(form)` remplit le contenu ; `buttons` =
// [{ label, value, cls }] — le dernier est le bouton par défaut (Entrée).
// `check(value)` (async) peut refuser la validation en rendant un message,
// affiché dans la fenêtre qui reste ouverte. Rend la valeur du bouton, ou
// null (Échap, Annuler, croix). Boutons et croix sont dans une barre fixe en
// bas : toujours visibles, même si le contenu défile.
function modal(title, build, buttons, check) {
  return new Promise((resolve) => {
    const d = $("dlg");
    const f = $("dlgform");
    f.replaceChildren(el("h3", title));
    build(f);
    const err = el("p", "", "dlg-err");
    err.hidden = true;
    f.appendChild(err);
    const row = el("div", undefined, "row-btns");
    let done = false;
    const finish = (v) => {
      if (done) return;
      done = true;
      d.close();
      resolve(v);
    };
    const cross = el("button", "✕", "act secondary cross");
    cross.type = "button";
    cross.title = "Fermer";
    cross.setAttribute("aria-label", "Fermer");
    cross.addEventListener("click", () => finish(null));
    // Bouton par défaut ; la croix tient lieu de « Fermer ».
    let main = cross;
    buttons.forEach((b, i) => {
      if (b.label === "Fermer") return;
      const last = i === buttons.length - 1;
      const x = el("button", b.label, "act" + (b.cls ? " " + b.cls : last ? "" : " secondary"));
      x.type = last ? "submit" : "button";
      if (!last) x.addEventListener("click", () => finish(b.value));
      if (last) main = x;
      row.appendChild(x);
    });
    row.appendChild(cross);
    f.appendChild(row);
    f.onsubmit = async (ev) => {
      ev.preventDefault();
      const v = buttons[buttons.length - 1].value;
      if (check) {
        main.disabled = true;
        let msg = null;
        try {
          msg = await check(v);
        } catch (e) {
          msg = e.message;
        }
        main.disabled = false;
        if (msg) {
          err.textContent = msg;
          err.hidden = false;
          return;
        }
      }
      finish(v);
    };
    d.oncancel = (ev) => {
      ev.preventDefault();
      finish(null);
    };
    d.onclose = null;
    d.showModal();
    d.scrollTop = 0;
    const first = f.querySelector("input, textarea, select") || main;
    first.focus({ preventScroll: true });
    if (first.select && first.dataset.sel) first.setSelectionRange(0, Number(first.dataset.sel));
    else if (first.select) first.select();
  });
}

function uiConfirm(title, text, okLabel, danger) {
  return modal(title, (f) => f.appendChild(el("p", text)), [
    { label: "Annuler", value: null },
    { label: okLabel || "Confirmer", value: true, cls: danger ? "danger" : "" },
  ]).then((v) => v === true);
}

function uiAlert(title, text) {
  return modal(title, (f) => f.appendChild(el("p", text)), [{ label: "OK", value: true }]);
}

// Champs texte : [[libellé, valeur, aide, suggestions]] ; rend les valeurs.
function dialog(title, fields, okLabel, check) {
  const inputs = [];
  return modal(
    title,
    (f) => {
      for (const [label, value, help, suggestions, sel] of fields) {
        const l = el("label", label);
        const i = el("input");
        i.value = value || "";
        if (help) i.placeholder = help;
        if (sel !== undefined) i.dataset.sel = String(sel);
        if (suggestions && suggestions.length) {
          const list = el("datalist");
          list.id = "dl-" + Math.random().toString(36).slice(2);
          suggestions.forEach((s) => {
            const o = el("option");
            o.value = s;
            list.appendChild(o);
          });
          i.setAttribute("list", list.id);
          l.appendChild(list);
        }
        l.appendChild(i);
        f.appendChild(l);
        inputs.push(i);
      }
    },
    [
      { label: "Annuler", value: null },
      { label: okLabel || "OK", value: true },
    ],
    check ? () => check(inputs.map((i) => i.value.trim())) : undefined,
  ).then((v) => (v ? inputs.map((i) => i.value.trim()) : null));
}

function copyButton(text) {
  const b = el("button", "", "copy");
  b.type = "button";
  b.title = "Copier";
  b.setAttribute("aria-label", "Copier");
  b.textContent = "⧉";
  b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const t = el("textarea");
      t.value = text;
      document.body.appendChild(t);
      t.select();
      document.execCommand("copy");
      t.remove();
    }
    b.title = "Copié !";
    setTimeout(() => (b.title = "Copier"), 1500);
    status("Copié dans le presse-papiers");
  });
  return b;
}

function reveal(title, text) {
  return modal(
    title,
    (f) => {
      const box = el("div", undefined, "copyrow");
      const t = el("textarea");
      t.rows = 4;
      t.readOnly = true;
      t.value = text;
      box.append(t, copyButton(text));
      f.appendChild(box);
      f.appendChild(el("p", "Le destinataire l'ajoute dans S3m, page Partages, « Ajouter un partage reçu ».", "muted"));
    },
    [{ label: "Fermer", value: true }],
  );
}

// ------------------------------------------------------------ affichage

async function load(path) {
  try {
    const r = await call("explorer_list", version ? { chemin: path, version } : { chemin: path });
    if (r["chemin"] !== cwd) {
      selected.clear();
      anchor = null;
      pageNo = 0;
    }
    cwd = r["chemin"];
    if (!version) {
      folderMode = !!r["mode dossier"];
      contacts = r["contacts"] || [];
      reencryptable = !!r["rechiffrer"];
      document.title = "Explorateur S3m" + (r["pseudo"] ? " — " + r["pseudo"] : "");
    }
    readOnly = !!version || !!r["lecture seule"] || inShared(cwd);
    $("banner").hidden = !version;
    const old = version ? 0 : r["éléments à l'ancienne clé"] || 0;
    $("oldkey").hidden = !old;
    $("oldkeytext").textContent = old
      ? T("explorer.old_key_items", { n: old })
      : "";
    $("bannertext").textContent = version ? T("explorer.version_readonly", { date: versionLabel }) : "";
    $("restoredir").hidden = !version || cwd === "/";
    try {
      sessionStorage.setItem("s3m-explorer", cwd);
    } catch (_) {}
    crumbs();
    entries = (r["entrées"] || []).map((e) => Object.assign({ path: join(cwd, e["nom"]) }, e));
    const exist = new Set(entries.map((e) => e.path));
    selected = new Set([...selected].filter((p) => exist.has(p)));
    rows();
    for (const id of ["mkdir", "upfiles", "upfolder"]) $(id).disabled = readOnly;
    $("hint").hidden = readOnly;
    if (!busy) status("");
  } catch (e) {
    status(e.message, true);
  }
}

function crumbs() {
  const nav = $("crumbs");
  nav.replaceChildren();
  const parts = cwd.split("/").filter(Boolean);
  const add = (label, path) => {
    const b = el("button", label);
    b.type = "button";
    b.addEventListener("click", () => load(path));
    dropTarget(b, path);
    nav.appendChild(b);
  };
  add("Mon espace", "/");
  let acc = "";
  for (const p of parts) {
    acc += "/" + p;
    nav.appendChild(el("span", "›"));
    add(p, acc);
  }
}

const byPath = (p) => entries.find((e) => e.path === p);
const writableEntry = (e) => !version && !e["lecture seule"];

function open(e) {
  if (e["dossier"]) return load(e.path);
  if (kindOf(e.path)) return preview(e);
  save(e);
}

function offline(e) {
  if (e["indisponible"]) status("Fichier indisponible hors ligne : votre Nœud et ses partenaires sont injoignables, et ce fichier n'est pas sur cet appareil.", true);
  return !!e["indisponible"];
}

function save(e) {
  if (!offline(e)) download(e.path, e["taille"]);
}

function selectClick(ev, e) {
  const idx = entries.indexOf(e);
  if (ev.shiftKey && anchor !== null && byPath(anchor)) {
    const a = entries.indexOf(byPath(anchor));
    const [lo, hi] = a < idx ? [a, idx] : [idx, a];
    if (!(ev.ctrlKey || ev.metaKey)) selected.clear();
    for (let i = lo; i <= hi; i++) selected.add(entries[i].path);
  } else if (ev.ctrlKey || ev.metaKey) {
    if (selected.has(e.path)) selected.delete(e.path);
    else selected.add(e.path);
    anchor = e.path;
  } else if (selected.size === 1 && selected.has(e.path) && ev.detail === 1) {
    // Reclic simple sur la seule ligne sélectionnée : désélection (pas le
    // second clic d'un double-clic).
    selected.clear();
    anchor = null;
  } else {
    selected = new Set([e.path]);
    anchor = e.path;
  }
  paintSelection();
}

function paintSelection() {
  for (const tr of $("rows").querySelectorAll("tr.row[data-path]")) {
    const on = selected.has(tr.dataset.path);
    tr.classList.toggle("sel", on);
    const c = tr.querySelector("input.check");
    if (c) c.checked = on;
  }
  // Case d'en-tête : la page affichée.
  const page = shown();
  const onPage = page.filter((e) => selected.has(e.path)).length;
  const all = $("checkall");
  all.checked = page.length > 0 && onPage === page.length;
  all.indeterminate = onPage > 0 && onPage < page.length;
  const bar = $("selbar");
  bar.hidden = selected.size === 0;
  document.body.classList.toggle("has-sel", selected.size > 0);
  $("selall").hidden = selected.size >= entries.length;
  const allTitle = T("explorer.selection_all", { n: entries.length });
  $("selall").title = allTitle;
  $("selall").setAttribute("aria-label", allTitle);
  if (selected.size) {
    const list = [...selected].map(byPath).filter(Boolean);
    const files = list.filter((e) => !e["dossier"]);
    const dirs = list.length - files.length;
    const vol = files.reduce((s, e) => s + (e["taille"] || 0), 0);
    $("seltext").textContent =
      dirs ? T("explorer.outside_folders", { n: list.length, size: size(vol), d: dirs }) : T("explorer.selected", { n: list.length, size: size(vol) });
    const w = list.every(writableEntry);
    for (const id of ["selmove", "seldelete", "selkeep", "selfree"]) $(id).hidden = !w;
    $("seldownload").hidden = !files.length;
  }
}

function quick(label, kind, fn, color) {
  const b = el("button", "", "qa");
  b.type = "button";
  b.title = label;
  b.setAttribute("aria-label", label);
  b.appendChild(icon(kind, color));
  b.addEventListener("click", (ev) => {
    ev.stopPropagation();
    fn();
  });
  return b;
}

function rows() {
  const tb = $("rows");
  tb.replaceChildren();
  // « Dossier parent » : toujours en tête, sauf à la racine.
  if (cwd !== "/") {
    const tr = el("tr", undefined, "row up");
    tr.appendChild(el("td"));
    const td = el("td", undefined, "name");
    td.appendChild(icon("up"));
    td.appendChild(document.createTextNode("Dossier parent"));
    td.colSpan = 4;
    tr.appendChild(td);
    tr.title = T("explorer.go_up_to", { name: parent(cwd) === "/" ? T("label.my_space") : base(parent(cwd)) });
    tr.addEventListener("dblclick", () => load(parent(cwd)));
    tr.addEventListener("click", () => {
      selected.clear();
      paintSelection();
    });
    dropTarget(tr, parent(cwd));
    tb.appendChild(tr);
  }
  if (!entries.length) {
    const tr = el("tr");
    const td = el("td", readOnly ? "Dossier vide." : "Dossier vide : glissez des fichiers ici.", "muted");
    td.colSpan = 5;
    tr.appendChild(td);
    tb.appendChild(tr);
    pageNo = 0;
    pager();
    paintSelection();
    return;
  }
  pageNo = Math.min(pageNo, pageCount() - 1);
  pager();
  for (const e of shown()) {
    const path = e.path;
    const tr = el("tr", undefined, "row");
    tr.dataset.path = path;
    tr.tabIndex = 0;
    const ck = el("td", undefined, "ck");
    const c = el("input", undefined, "check");
    c.type = "checkbox";
    c.setAttribute("aria-label", T("explorer.select_one", { name: e["nom"] }));
    c.addEventListener("click", (ev) => {
      ev.stopPropagation();
      if (c.checked) selected.add(path);
      else selected.delete(path);
      anchor = path;
      paintSelection();
    });
    ck.appendChild(c);
    tr.appendChild(ck);
    const name = el("td", undefined, "name");
    if (e["partages"]) {
      const s = el("button", "", "shared");
      s.type = "button";
      s.title = T("explorer.shared_edit", { n: e["partages"] });
      s.appendChild(icon("people"));
      s.addEventListener("click", (ev) => {
        ev.stopPropagation();
        editShares(path);
      });
      name.appendChild(s);
    }
    name.appendChild(icon(e["dossier"] ? "folder" : "file", e["couleur"]));
    const label = el("span", e["nom"], "label");
    // Noms de fichiers : jamais traduits.
    label.translate = false;
    if (path === SHARED) label.title = T("label.shared_folder_tip");
    name.appendChild(label);
    if (e["favori"]) name.appendChild(el("span", "★", "fav"));
    if (e["gardé"]) name.appendChild(el("span", "sur cet appareil", "tag"));
    (e["buckets s3"] || []).forEach((b) => {
      const t = el("span", "bucket " + b, "tag");
      t.translate = false;
      t.title = "Dossier présenté par l'API S3 sous ce nom de bucket";
      name.appendChild(t);
    });
    if (e["indisponible"]) {
      const t = el("span", "indisponible hors ligne", "tag");
      t.title = "Votre Nœud et ses partenaires sont injoignables, et ce fichier n'est pas sur cet appareil : il sera lisible à leur retour.";
      name.appendChild(t);
      tr.classList.add("dim");
    }
    if (e["ancienne clé"]) {
      const t = el("span", "🔓 ancienne clé", "tag old");
      t.title = "Encore protégé par votre ancienne clé, compromise : rechiffrez-le (menu ⋯)";
      name.appendChild(t);
    }
    tr.title = e["dossier"] ? "Double-clic : ouvrir" : kindOf(path) ? "Double-clic : afficher" : "Double-clic : télécharger";
    tr.addEventListener("click", (ev) => selectClick(ev, e));
    tr.addEventListener("dblclick", () => open(e));
    tr.addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") open(e);
      else if (ev.key === "F2" && writableEntry(e)) rename(path);
      else if (ev.key === "Delete" && writableEntry(e)) removeMany(selected.has(path) ? [...selected] : [path]);
    });
    tr.appendChild(name);
    tr.appendChild(el("td", e["dossier"] ? "" : size(e["taille"] || 0), "num"));
    const t = e["modifié"];
    tr.appendChild(el("td", t > 1.4e9 ? new Date(t * 1000).toLocaleString() : "", "num date"));
    const acts = el("td", undefined, "acts");
    // Actions rapides (ligne survolée ou sélectionnée).
    const qa = el("span", undefined, "quick");
    if (writableEntry(e)) qa.appendChild(quick("Partager", "share", () => share(path)));
    if (!e["dossier"]) qa.appendChild(quick("Télécharger", "down", () => save(e)));
    if (writableEntry(e)) qa.appendChild(quick("Renommer", "edit", () => rename(path)));
    if (!version)
      qa.appendChild(quick(e["favori"] ? "Retirer des favoris" : "Ajouter aux favoris", "star", () => favorite(e), e["favori"] ? "#e0a800" : undefined));
    acts.appendChild(qa);
    const items = menuItems(e);
    if (writableEntry(e)) {
      // Glisser l'élément (ou la sélection) sur un dossier : déplacement.
      tr.draggable = true;
      tr.addEventListener("dragstart", (ev) => {
        const list = selected.has(path) ? [...selected] : [path];
        ev.dataTransfer.setData("application/x-s3m-path", JSON.stringify(list));
        ev.dataTransfer.effectAllowed = "move";
      });
    }
    if (e["dossier"]) dropTarget(tr, path);
    if (items.length) {
      const more = el("button", "⋯", "more");
      more.type = "button";
      more.title = "Actions";
      more.setAttribute("aria-label", T("explorer.actions_on", { name: e["nom"] }));
      more.setAttribute("aria-haspopup", "menu");
      more.addEventListener("click", (ev) => {
        ev.stopPropagation();
        const r = more.getBoundingClientRect();
        openMenu(menuItems(e), r.right, r.bottom, more);
      });
      tr.addEventListener("contextmenu", (ev) => {
        ev.preventDefault();
        // Clic droit hors sélection : la ligne seule devient la sélection.
        if (!selected.has(path)) {
          selected = new Set([path]);
          anchor = path;
          paintSelection();
        }
        openMenu(selected.size > 1 ? selectionItems() : menuItems(e), ev.clientX, ev.clientY, more);
      });
      acts.appendChild(more);
    }
    tr.appendChild(acts);
    tb.appendChild(tr);
  }
  paintSelection();
}

// Pied de liste : lignes par page (10, 50, 100, autre) et numéro de page.
function pager() {
  const box = $("pager");
  box.replaceChildren();
  if (!entries.length) return;
  const n = pageCount();
  const l = el("label", "Lignes par page ");
  const s = el("select");
  const sizes = [10, 50, 100];
  for (const v of sizes) {
    const o = el("option", String(v));
    o.value = String(v);
    s.appendChild(o);
  }
  if (!sizes.includes(pageSize)) {
    const o = el("option", String(pageSize));
    o.value = String(pageSize);
    s.appendChild(o);
  }
  const other = el("option", "Autre…");
  other.value = "autre";
  s.appendChild(other);
  s.value = String(pageSize);
  s.addEventListener("change", async () => {
    let v = Number(s.value);
    if (s.value === "autre") {
      const r = await dialog("Lignes par page", [["Nombre de lignes", String(pageSize)]], "Appliquer", async ([x]) =>
        Number.isInteger(Number(x)) && Number(x) >= 1 && Number(x) <= 10000 ? null : "Saisissez un nombre entier entre 1 et 10 000.",
      );
      v = r ? Number(r[0]) : pageSize;
    }
    const first = pageNo * pageSize;
    pageSize = v;
    pageNo = Math.floor(first / pageSize);
    try {
      localStorage.setItem("s3m-explorer-lignes", String(pageSize));
    } catch (_) {}
    rows();
  });
  l.appendChild(s);
  box.appendChild(l);
  const nav = el("span", undefined, "pages");
  const btn = (label, to, disabled) => {
    const b = el("button", label, "small");
    b.type = "button";
    b.disabled = disabled;
    b.addEventListener("click", () => {
      pageNo = to;
      rows();
    });
    nav.appendChild(b);
  };
  btn("‹ Précédente", pageNo - 1, pageNo === 0);
  const lp = el("label", " Page ");
  const num = el("input", undefined, "pageno");
  num.type = "number";
  num.min = "1";
  num.max = String(n);
  num.value = String(pageNo + 1);
  num.addEventListener("change", () => {
    const v = Math.min(n, Math.max(1, Math.round(Number(num.value)) || 1));
    pageNo = v - 1;
    rows();
  });
  lp.append(num, document.createTextNode(" / " + n + " "));
  nav.appendChild(lp);
  btn("Suivante ›", pageNo + 1, pageNo >= n - 1);
  box.appendChild(nav);
  box.appendChild(el("span", T("explorer.items_n", { n: entries.length }), "muted"));
}

function menuItems(e) {
  const path = e.path;
  const items = [];
  const btn = (label, fn, cls) => items.push({ label, fn, cls });
  if (e["dossier"]) btn("Ouvrir", () => load(path));
  else {
    if (kindOf(path)) btn("Afficher", () => preview(e));
    btn("Télécharger", () => save(e));
  }
  if (version) {
    btn("Restaurer cette version", () => restore(path, version, versionLabel));
    return items;
  }
  if (!inShared(cwd)) btn("Historique des versions…", () => versionsOf(path, e["dossier"]));
  if (!e["lecture seule"]) {
    btn("Partager", () => share(path));
    if (e["partages"]) btn("Modifier le partage…", () => editShares(path));
    btn("Renommer", () => rename(path));
    const org = [
      { label: "Déplacer…", fn: () => moveMany([path]) },
      { label: e["favori"] ? "Retirer des favoris" : "Ajouter aux favoris", fn: () => favorite(e) },
    ];
    if (e["dossier"]) org.push({ label: "Couleur de dossier…", fn: () => pickColor(e) });
    items.push({ label: "Organiser", sub: org });
    if (e["dossier"] && path !== "/S3" && !path.startsWith("/S3/")) {
      const s3 = (e["buckets s3"] || []).map((b) => ({ label: T("explorer.s3_remove", { name: b }), fn: () => s3Unlink(b) }));
      s3.unshift({ label: "Créer un bucket vers ce dossier…", fn: () => s3Link(e) });
      items.push({ label: "API S3", sub: s3 });
    }
    if (e["ancienne clé"]) btn("Rechiffrer avec la nouvelle clé", () => run(T("explorer.reencrypting", { name: e["nom"] }), () => call("explorer_reencrypt", { chemin: path })));
    btn(e["gardé"] ? "Ne plus garder hors connexion" : "Rendre disponible hors connexion", () => keep([path], !e["gardé"]));
    if (!e["gardé"]) btn("Libérer l'espace", () => freeSpace([path]));
    btn("Supprimer", () => removeMany([path]), "danger");
  } else {
    btn(e["favori"] ? "Retirer des favoris" : "Ajouter aux favoris", () => favorite(e));
  }
  return items;
}

function selectionItems() {
  const list = [...selected];
  const items = [];
  const w = list.map(byPath).filter(Boolean).every(writableEntry);
  if (list.some((p) => byPath(p) && !byPath(p)["dossier"])) items.push({ label: "Télécharger", fn: downloadMany });
  if (w) {
    items.push({ label: "Déplacer…", fn: () => moveMany(list) });
    items.push({ label: "Rendre disponible hors connexion", fn: () => keep(list, true) });
    items.push({ label: "Libérer l'espace", fn: () => freeSpace(list) });
    items.push({ label: "Supprimer", fn: () => removeMany(list), cls: "danger" });
  }
  return items;
}

// Menu contextuel : `items` = [{ label, fn, cls, sub }], aligné à droite
// sur (x, y) et gardé dans la fenêtre ; un sous-menu (`sub`) s'ouvre à
// droite, ou à gauche faute de place. Fermé par un clic ailleurs, Échap,
// le défilement ou un choix. Flèches entre les entrées.
let menuEl = null;
let subEl = null;
function closeMenu(refocus) {
  if (subEl) {
    subEl.remove();
    subEl = null;
  }
  if (!menuEl) return;
  const back = menuEl._opener;
  menuEl.remove();
  menuEl = null;
  if (refocus && back) back.focus();
}
function buildMenu(items, isSub) {
  const m = el("div", undefined, "menu");
  m.setAttribute("role", "menu");
  for (const it of items) {
    const b = el("button", it.label + (it.sub ? "" : ""), (it.cls || "") + (it.sub ? " has-sub" : ""));
    b.type = "button";
    b.setAttribute("role", "menuitem");
    if (it.sub) {
      b.setAttribute("aria-haspopup", "menu");
      const show = () => openSub(it.sub, b);
      b.addEventListener("mouseenter", show);
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        show();
        subEl.querySelector("button").focus();
      });
      b.addEventListener("keydown", (ev) => {
        if (ev.key === "ArrowRight") {
          ev.preventDefault();
          show();
          subEl.querySelector("button").focus();
        }
      });
    } else {
      if (!isSub) b.addEventListener("mouseenter", () => subEl && (subEl.remove(), (subEl = null)));
      b.addEventListener("click", (ev) => {
        ev.stopPropagation();
        closeMenu();
        it.fn();
      });
    }
    m.appendChild(b);
  }
  m.addEventListener("keydown", (ev) => {
    const list = [...m.querySelectorAll("button")];
    const i = list.indexOf(document.activeElement);
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      if (isSub) {
        const opener = m._opener;
        m.remove();
        subEl = null;
        opener.focus();
      } else closeMenu(true);
    } else if (ev.key === "ArrowLeft" && isSub) {
      ev.preventDefault();
      const opener = m._opener;
      m.remove();
      subEl = null;
      opener.focus();
    } else if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      const n = list.length;
      list[(i + (ev.key === "ArrowDown" ? 1 : n - 1)) % n].focus();
    } else if (ev.key === "Tab") {
      closeMenu();
    }
  });
  m.addEventListener("click", (ev) => ev.stopPropagation());
  return m;
}
function openSub(items, opener) {
  if (subEl && subEl._opener === opener) return;
  if (subEl) subEl.remove();
  const m = buildMenu(items, true);
  m._opener = opener;
  document.body.appendChild(m);
  subEl = m;
  const r = opener.getBoundingClientRect();
  const w = m.offsetWidth;
  const h = m.offsetHeight;
  const left = r.right + w + 4 > innerWidth ? r.left - w : r.right;
  m.style.left = Math.max(4, left) + "px";
  m.style.top = Math.max(4, Math.min(r.top - 4, innerHeight - h - 4)) + "px";
}
function openMenu(items, x, y, opener) {
  closeMenu();
  if (!items.length) return;
  const m = buildMenu(items, false);
  m._opener = opener;
  document.body.appendChild(m);
  menuEl = m;
  const w = m.offsetWidth;
  const h = m.offsetHeight;
  m.style.left = Math.max(4, Math.min(x - w, innerWidth - w - 4)) + "px";
  m.style.top = Math.max(4, y + h > innerHeight - 4 ? y - h : y) + "px";
  m.querySelector("button").focus();
}
document.addEventListener("click", () => closeMenu());
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") closeMenu(true);
});
addEventListener("scroll", () => closeMenu(), true);
addEventListener("resize", () => closeMenu());

// Cible de dépôt : éléments déplacés dedans, ou fichiers envoyés dedans.
function dropTarget(node, dir) {
  if (inShared(dir)) return;
  node.addEventListener("dragover", (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    node.classList.add("drop-target");
  });
  node.addEventListener("dragleave", () => node.classList.remove("drop-target"));
  node.addEventListener("drop", (ev) => {
    ev.preventDefault();
    ev.stopPropagation();
    node.classList.remove("drop-target");
    $("zone").classList.remove("dragover");
    const raw = ev.dataTransfer.getData("application/x-s3m-path");
    if (raw) {
      const list = JSON.parse(raw).filter((p) => p !== dir && parent(p) !== dir);
      if (list.length) moveTo(list, dir);
      return;
    }
    dropFiles(ev.dataTransfer, dir);
  });
}

// ------------------------------------------------------------ actions

async function run(label, fn) {
  busy++;
  status(label + "…");
  try {
    const r = await fn();
    status((r && r.message) || "");
    return true;
  } catch (e) {
    status(e.message, true);
    uiAlert("Échec", label + " : " + e.message);
    return false;
  } finally {
    busy--;
    load(cwd);
  }
}

async function mkdir() {
  const v = await dialog("Nouveau dossier", [["Nom", "", "Nouveau dossier"]], "Créer", async ([n]) => {
    if (!n) return "Saisissez un nom.";
    await call("explorer_mkdir", { chemin: n.startsWith("/") ? n : join(cwd, n) });
    return null;
  });
  if (v) load(cwd);
}

// Renommer : nouveau nom, ou chemin (relatif au dossier, ou absolu) ; une
// destination inexistante est signalée dans la fenêtre.
async function rename(path) {
  const n = base(path);
  const dot = n.lastIndexOf(".");
  const e = byPath(path);
  const sel = e && !e["dossier"] && dot > 0 ? dot : n.length;
  const v = await dialog(T("explorer.rename_one", { name: n }), [["Nouveau nom (ou chemin)", n, "", null, sel]], "Renommer", async ([x]) => {
    if (!x) return "Saisissez un nom.";
    if (x === n) return null;
    const to = x.startsWith("/") ? x : join(parent(path), x);
    await call("explorer_move", { de: path, vers: to });
    return null;
  });
  if (v) {
    selected.clear();
    load(cwd);
  }
}

// Déplacer : fenêtre de navigation dans les dossiers de l'espace.
async function moveMany(list) {
  if (!list.length) return;
  let at = parent(list[0]);
  let dirs = [];
  const title = list.length > 1 ? T("explorer.move_n", { n: list.length }) : T("explorer.move_one", { name: base(list[0]) });
  const picked = await modal(
    title,
    (f) => {
      const where = el("div", "", "pick-where");
      const box = el("div", undefined, "pick");
      f.append(where, box);
      const show = async (dir) => {
        at = dir;
        where.replaceChildren();
        const parts = dir.split("/").filter(Boolean);
        const add = (label, p) => {
          const b = el("button", label, "crumb");
          b.type = "button";
          b.addEventListener("click", () => show(p));
          where.appendChild(b);
        };
        add("Mon espace", "/");
        let acc = "";
        for (const p of parts) {
          acc += "/" + p;
          where.appendChild(el("span", "›", "muted"));
          add(p, acc);
        }
        box.replaceChildren(el("p", "Chargement…", "muted"));
        try {
          const r = await call("explorer_list", { chemin: dir });
          dirs = (r["entrées"] || []).filter((e) => e["dossier"]).map((e) => join(dir, e["nom"]));
        } catch (e) {
          box.replaceChildren(el("p", e.message, "dlg-err"));
          return;
        }
        box.replaceChildren();
        if (dir !== "/") {
          const up = el("button", "", "pick-row");
          up.type = "button";
          up.append(icon("up"), document.createTextNode("Dossier parent"));
          up.addEventListener("click", () => show(parent(dir)));
          box.appendChild(up);
        }
        const usable = dirs.filter((d) => !inShared(d) && !list.some((p) => d === p || d.startsWith(p + "/")));
        if (!usable.length) box.appendChild(el("p", "Aucun sous-dossier.", "muted"));
        for (const d of usable) {
          const b = el("button", "", "pick-row");
          b.type = "button";
          b.append(icon("folder"), document.createTextNode(base(d)));
          b.addEventListener("click", () => show(d));
          box.appendChild(b);
        }
      };
      show(at);
    },
    [
      { label: "Annuler", value: null },
      { label: "Déplacer ici", value: true },
    ],
    async () => {
      if (inShared(at)) return "Impossible de déplacer dans « .shared ».";
      if (list.every((p) => parent(p) === at)) return "Les éléments sont déjà dans ce dossier.";
      return null;
    },
  );
  if (picked) moveTo(list, at);
}

async function moveTo(list, dir) {
  busy++;
  const errs = [];
  let n = 0;
  for (const p of list) {
    if (parent(p) === dir) continue;
    status(T("explorer.moving", { name: base(p) }));
    try {
      await call("explorer_move", { de: p, vers: join(dir, base(p)) });
      n++;
    } catch (e) {
      errs.push(base(p) + " : " + e.message);
    }
  }
  busy--;
  selected.clear();
  status(T("explorer.moved_n", { n }), errs.length > 0);
  if (errs.length) uiAlert("Déplacement incomplet", errs.join("\n"));
  load(cwd);
}

async function removeMany(list) {
  if (!list.length) return;
  const one = list.length === 1 ? byPath(list[0]) : null;
  const question = one
    ? one["dossier"]
      ? T("explorer.delete_confirm_folder", { name: one["nom"] })
      : T("explorer.delete_confirm_one", { name: one["nom"] })
    : T("explorer.delete_confirm_n", { n: list.length });
  if (!(await uiConfirm("Supprimer", question, "Supprimer", true))) return;
  busy++;
  const errs = [];
  for (const p of list) {
    status(T("explorer.deleting", { name: base(p) }));
    try {
      await call("explorer_delete", { chemin: p });
    } catch (e) {
      errs.push(base(p) + " : " + e.message);
    }
  }
  busy--;
  selected.clear();
  status(errs.length ? "Suppression incomplète" : T("explorer.deleted_n", { n: list.length }), errs.length > 0);
  if (errs.length) uiAlert("Suppression incomplète", errs.join("\n"));
  load(cwd);
}

async function each(label, list, fn) {
  busy++;
  const errs = [];
  for (const p of list) {
    status(label + " : " + base(p) + "…");
    try {
      await fn(p);
    } catch (e) {
      errs.push(base(p) + " : " + e.message);
    }
  }
  busy--;
  status(errs.length ? label + " incomplète" : T("explorer.done_n", { label, n: list.length }), errs.length > 0);
  if (errs.length) uiAlert(label + " incomplète", errs.join("\n"));
  load(cwd);
}

function keep(list, on) {
  each(on ? "Mise hors connexion" : "Retrait du hors connexion", list, (p) => call(on ? "keep_offline" : "unkeep_offline", { "élément": p }));
}

// Retire de ce disque le contenu déjà envoyé au Nœud (reste visible,
// revient à l'ouverture).
function freeSpace(list) {
  each("Libération de l'espace", list, (p) => call("free_space", { "élément": p }));
}

function favorite(e) {
  run(e["favori"] ? "Retrait du favori" : "Ajout aux favoris", () => call("explorer_favorite", { chemin: e.path }));
}

function recentColors() {
  try {
    return JSON.parse(localStorage.getItem("s3m-couleurs") || "[]").slice(0, 8);
  } catch (_) {
    return [];
  }
}

async function pickColor(e) {
  let chosen = e["couleur"] || "";
  const v = await modal(
    T("explorer.folder_colour_of", { name: e["nom"] }),
    (f) => {
      const swatches = (label, list) => {
        if (!list.length) return;
        f.appendChild(el("p", label, "muted"));
        const row = el("div", undefined, "swatches");
        for (const c of list) {
          const b = el("button", "", "swatch" + (c === chosen ? " on" : ""));
          b.type = "button";
          b.style.background = c;
          b.title = c;
          b.setAttribute("aria-label", T("explorer.colour", { c }));
          b.addEventListener("click", () => {
            chosen = c;
            f.querySelectorAll(".swatch").forEach((x) => x.classList.toggle("on", x.title === c));
            custom.value = c;
          });
          row.appendChild(b);
        }
        f.appendChild(row);
      };
      const custom = el("input");
      custom.type = "color";
      custom.value = chosen || "#3b7dd8";
      swatches("Couleurs récentes", recentColors());
      swatches("Couleurs prédéfinies", PRESETS);
      const l = el("label", "Autre couleur ");
      l.className = "inline";
      custom.addEventListener("input", () => {
        chosen = custom.value;
        f.querySelectorAll(".swatch").forEach((x) => x.classList.remove("on"));
      });
      l.appendChild(custom);
      f.appendChild(l);
    },
    [
      { label: "Annuler", value: null },
      { label: "Couleur par défaut", value: "aucune" },
      { label: "Appliquer", value: "ok" },
    ],
  );
  if (!v) return;
  const c = v === "aucune" ? "" : chosen;
  if (c) {
    try {
      const r = [c, ...recentColors().filter((x) => x !== c)].slice(0, 8);
      localStorage.setItem("s3m-couleurs", JSON.stringify(r));
    } catch (_) {}
  }
  run("Couleur du dossier", () => call("explorer_color", { chemin: e.path, couleur: c }));
}

// Bucket S3 posé sur un dossier (`protocols.api-s3#buckets-relies`).
async function s3Link(e) {
  let info;
  try {
    info = await call("s3_link_info", { chemin: e.path });
  } catch (x) {
    return uiAlert("API S3", x.message);
  }
  const field = (f, label, node) => {
    const l = el("label", label);
    l.appendChild(node);
    f.appendChild(l);
    return node;
  };
  const select = (list) => {
    const s = el("select");
    list.forEach(([v, t]) => {
      const o = el("option", t);
      o.value = v;
      s.appendChild(o);
    });
    return s;
  };
  let bucket, key, right, done;
  const ok = await modal(
    T("explorer.s3_title", { name: e["nom"] }),
    (f) => {
      f.appendChild(el("p", "Les logiciels S3 verront ce dossier comme un bucket. Il reste à sa place : rien n'est copié ni déplacé."));
      bucket = field(f, "Nom du bucket", el("input"));
      bucket.value = info["proposé"] || "";
      bucket.placeholder = "3 à 63 caractères : minuscules sans accent, chiffres, tirets et points. Exemple : sauvegarde";
      key = field(f, "Clé autorisée", select([...info["clés"], ["", "Aucune pour l'instant"]]));
      right = field(f, "Droit de cette clé", select([["lecture", "Lecture seule"], ["ecriture", "Lecture et écriture"]]));
      const warn = el("p", "Avec l'écriture, un logiciel S3 peut modifier et supprimer les fichiers de ce dossier.");
      const sync = () => {
        right.disabled = !key.value;
        warn.hidden = right.disabled || right.value !== "ecriture";
      };
      key.addEventListener("change", sync);
      right.addEventListener("change", sync);
      f.appendChild(warn);
      sync();
    },
    [{ label: "Annuler", value: null }, { label: "Créer", value: true }],
    async () => {
      done = await call("s3_link", { chemin: e.path, "nom du bucket": bucket.value.trim(), "clé": key.value, droit: right.value });
      return null;
    },
  );
  if (!ok) return;
  await load(cwd);
  status(done.message || "");
}

async function s3Unlink(bucket) {
  if (!(await uiConfirm("Retirer ce bucket ?", "Les logiciels n'y auront plus accès ; le dossier et ses fichiers restent en place.", "Retirer"))) return;
  try {
    const r = await call("s3_unlink", { bucket });
    await load(cwd);
    status(r.message || "");
  } catch (x) {
    uiAlert("API S3", x.message);
  }
}

async function share(path) {
  const v = await dialog(
    T("explorer.share_one", { name: base(path) }),
    [
      ["Destinataire (pseudo d'un contact ou code de contact ; vide : lien public)", "", "pseudo ou code de contact", contacts],
      ["Expiration (jours, vide : jamais)", "", "0"],
    ],
    "Partager",
  );
  if (!v) return;
  busy++;
  status("Création du partage…");
  try {
    const r = await call("create_share", { "élément": path, destinataire: v[0], "expiration (jours)": v[1] || "0" });
    status(r.message || "");
    const rv = r["révéler"];
    if (rv && rv["à copier"]) await reveal(rv["titre"] || "Partage", rv["à copier"]);
  } catch (e) {
    status(e.message, true);
    uiAlert("Partage refusé", e.message);
  } finally {
    busy--;
    load(cwd);
  }
}

// Partages actifs d'un élément : afficher le lien / l'invitation, retirer,
// ou en créer un nouveau.
async function editShares(path) {
  let r;
  try {
    r = await call("explorer_shares", { chemin: path });
  } catch (e) {
    return uiAlert("Partages", e.message);
  }
  let action = null;
  const v = await modal(
    T("explorer.shares_of", { name: base(path) }),
    (f) => {
      const list = r["partages"] || [];
      if (!list.length) f.appendChild(el("p", "Aucun partage actif.", "muted"));
      const t = el("table");
      for (const s of list) {
        const tr = el("tr");
        tr.appendChild(el("td", s["pour"]));
        tr.appendChild(el("td", s["expire le"] ? "expire le " + when(s["expire le"]) : "sans expiration", "muted"));
        tr.appendChild(el("td", s["état"], "muted"));
        const td = el("td", undefined, "acts");
        const b1 = el("button", s["lien public"] ? "Lien" : "Invitation", "small");
        b1.type = "button";
        b1.addEventListener("click", () => {
          action = { kind: "show", id: s["id"] };
          $("dlgform").requestSubmit();
        });
        const b2 = el("button", "Retirer", "small danger");
        b2.type = "button";
        b2.addEventListener("click", () => {
          action = { kind: "revoke", id: s["id"], pour: s["pour"] };
          $("dlgform").requestSubmit();
        });
        td.append(b1, b2);
        tr.appendChild(td);
        t.appendChild(tr);
      }
      if (list.length) f.appendChild(t);
    },
    [
      { label: "Fermer", value: null },
      { label: "Nouveau partage", value: "new" },
    ],
  );
  if (!v) return;
  if (!action) return share(path);
  if (action.kind === "show") {
    try {
      const x = await call("show_share", { id: action.id });
      const rv = x["révéler"];
      if (rv) await reveal(rv["titre"] || "Partage", rv["à copier"]);
    } catch (e) {
      uiAlert("Partage", e.message);
    }
    return editShares(path);
  }
  if (await uiConfirm("Retirer le partage", T("explorer.revoke_confirm", { who: action.pour }), "Retirer", true)) {
    await run("Retrait du partage", () => call("revoke_share", { id: action.id }));
  }
}

// Contenu d'un fichier, morceau par morceau. `o` : `version`, `view`
// (affichage, pas téléchargement), `max` (octets voulus), `on(lus)` avant
// chaque morceau, qui arrête la lecture en rendant `false` (résultat : null).
async function readFile(path, o) {
  const parts = [];
  let off = 0;
  for (;;) {
    if (o.on(off) === false) return null;
    const q = { chemin: path, offset: off };
    if (o.version) q.version = o.version;
    if (o.view) q["affichage"] = true;
    const r = await call("explorer_read", q);
    const b = fromHex(r["données"] || "");
    parts.push(b);
    off += b.length;
    if (r["fin"] || !b.length || (o.max && off >= o.max)) return o.on(off) === false ? null : parts;
  }
}

async function download(path, total, v = version) {
  busy++;
  try {
    const parts = await readFile(path, {
      version: v,
      on: (off) => status(total ? T("explorer.downloading_pct", { name: base(path), p: Math.min(100, Math.round((100 * off) / total)) }) : T("explorer.downloading", { name: base(path) })),
    });
    const a = el("a");
    a.href = URL.createObjectURL(new Blob(parts));
    a.download = base(path);
    document.body.appendChild(a);
    a.click();
    setTimeout(() => {
      URL.revokeObjectURL(a.href);
      a.remove();
    }, 1000);
    status(T("explorer.downloaded_one", { name: base(path) }));
    return true;
  } catch (e) {
    status(e.message, true);
    return false;
  } finally {
    busy--;
  }
}

// ------------------------------------------------------------ affichage d'un fichier

// Types affichés dans la page, par extension. Le type MIME vient d'ici,
// jamais du fichier : HTML et SVG sont montrés en texte, sinon leurs scripts
// agiraient avec les droits du tableau de bord.
const MIME = {
  image: { jpg: "jpeg", jpeg: "jpeg", jfif: "jpeg", png: "png", gif: "gif", webp: "webp", avif: "avif", bmp: "bmp", ico: "x-icon" },
  audio: { mp3: "mpeg", m4a: "mp4", aac: "aac", wav: "wav", ogg: "ogg", oga: "ogg", opus: "ogg", flac: "flac", weba: "webm" },
  video: { mp4: "mp4", m4v: "mp4", mov: "mp4", webm: "webm", ogv: "ogg" },
};
const TEXT = new Set(
  ("txt text md markdown rst adoc csv tsv json jsonl json5 ndjson geojson log ini cfg conf config toml yaml yml xml xsl xsd svg html htm xhtml css scss sass less " +
    "js mjs cjs jsx ts mts cts tsx vue svelte py rs go java kt kts scala c h cc cpp cxx hpp cs fs vb swift m mm rb php pl lua r jl dart ex exs erl hs clj sql graphql gql proto fbs " +
    "sh bash zsh fish ps1 psm1 bat cmd env properties gradle cmake mk makefile dockerfile gitignore gitattributes editorconfig lock tex bib srt vtt ass diff patch ics vcf eml asc pem crt csr pub").split(" "),
);
// Texte : début du fichier seulement. Autres types, entiers : confirmation
// au-delà de cette taille (octets), tout passe par la mémoire du navigateur.
const TEXT_MAX = 2 * 1024 * 1024;
const VIEW_ASK = 100 * 1024 * 1024;

function kindOf(path) {
  const n = base(path).toLowerCase();
  const dot = n.lastIndexOf(".");
  // Sans extension (« LICENSE », « .env ») : texte, vérifié à la lecture.
  if (dot < 0) return "text";
  const ext = n.slice(dot + 1);
  if (ext === "pdf") return "pdf";
  for (const k in MIME) if (Object.hasOwn(MIME[k], ext)) return k;
  return TEXT.has(ext) || dot === 0 ? "text" : null;
}

// Texte décodé, ou null si le contenu n'en est pas un.
function decodeText(bytes, cut) {
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : null;
  if (utf16) return new TextDecoder(utf16).decode(bytes);
  if (bytes.subarray(0, 8192).includes(0)) return null;
  try {
    // Fichier coupé : dernier caractère incomplet admis.
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes, { stream: cut });
  } catch (_) {
    return new TextDecoder("windows-1252").decode(bytes);
  }
}

// Affichage en cours : un nouveau, ou la fermeture, arrête la lecture du
// précédent.
let viewing = 0;
let viewUrl = null;
function viewReset() {
  viewing++;
  $("viewbody").replaceChildren();
  $("viewtools").replaceChildren();
  $("viewnote").hidden = true;
  if (viewUrl) URL.revokeObjectURL(viewUrl);
  viewUrl = null;
}

// `e` : élément de la liste (ou { path, taille }) ; `v` : version lue.
async function preview(e, v = version) {
  if (offline(e)) return;
  const path = e.path;
  const kind = kindOf(path);
  const total = e["taille"] || 0;
  if (kind !== "text" && total > VIEW_ASK && !(await uiConfirm("Gros fichier", T("explorer.view_big", { name: base(path), size: size(total) }), "Afficher"))) return;
  viewReset();
  const mine = viewing;
  const body = $("viewbody");
  const msg = (text, cls) => body.replaceChildren(el("p", text, "msg " + (cls || "muted")));
  $("viewname").textContent = base(path);
  $("viewname").title = path;
  $("viewdown").onclick = () => download(path, total, v);
  if (!$("view").open) $("view").showModal();
  // Pas sur un bouton : Entrée, qui vient d'ouvrir le fichier, l'activerait.
  body.focus();
  if (kind === "image") imageNav(e, v);
  let parts;
  try {
    parts = await readFile(path, {
      version: v,
      view: true,
      max: kind === "text" ? TEXT_MAX : 0,
      on: (off) => {
        if (viewing !== mine) return false;
        msg(total ? T("explorer.view_loading_pct", { p: Math.min(100, Math.round((100 * off) / total)) }) : "Chargement…");
      },
    });
  } catch (x) {
    if (viewing === mine) msg(x.message, "dlg-err");
    return;
  }
  if (!parts) return;
  const unreadable = () => {
    if (viewing === mine) msg("Ce fichier ne peut pas être affiché ici. Téléchargez-le pour l'ouvrir avec son application.");
  };
  if (kind === "text") {
    const bytes = new Uint8Array(await new Blob(parts).arrayBuffer());
    if (viewing !== mine) return;
    const cut = bytes.length < total;
    const text = decodeText(bytes, cut);
    if (text === null) return unreadable();
    const t = el("textarea");
    t.readOnly = true;
    t.spellcheck = false;
    t.value = text;
    t.setAttribute("aria-label", base(path));
    body.replaceChildren(t);
    t.setSelectionRange(0, 0);
    t.focus();
    if (cut) {
      $("viewnote").textContent = T("explorer.view_cut", { size: size(bytes.length), total: size(total) });
      $("viewnote").hidden = false;
    }
    return;
  }
  if (kind === "pdf" && !String.fromCharCode(...(parts[0] || []).slice(0, 1024)).includes("%PDF-")) return unreadable();
  const ext = path.slice(path.lastIndexOf(".") + 1).toLowerCase();
  viewUrl = URL.createObjectURL(new Blob(parts, { type: kind === "pdf" ? "application/pdf" : kind + "/" + MIME[kind][ext] }));
  const x = el(kind === "image" ? "img" : kind === "pdf" ? "iframe" : kind);
  if (kind === "image") {
    x.alt = base(path);
    x.className = "fit";
    x.onload = () => viewing === mine && zoomTools(x);
  } else if (kind === "pdf") x.title = base(path);
  else x.controls = x.autoplay = true;
  if (kind !== "pdf") x.onerror = unreadable;
  x.src = viewUrl;
  body.replaceChildren(x);
}

// Image précédente ou suivante du dossier affiché.
let viewStep = null;
function imageNav(e, v) {
  const list = v === version ? entries.filter((x) => !x["dossier"] && !x["indisponible"] && kindOf(x.path) === "image") : [];
  const i = list.findIndex((x) => x.path === e.path);
  viewStep = (d) => i >= 0 && list[i + d] && preview(list[i + d], v);
  if (i < 0 || list.length < 2) return;
  for (const [d, sign, label] of [[-1, "‹", "Image précédente"], [1, "›", "Image suivante"]]) {
    const b = toolButton(sign, label, () => viewStep(d));
    b.disabled = !list[i + d];
  }
}

function toolButton(text, label, fn) {
  const b = el("button", text, "icon-btn");
  b.type = "button";
  b.title = label;
  b.setAttribute("aria-label", label);
  b.addEventListener("click", fn);
  $("viewtools").appendChild(b);
  return b;
}

// Image : ajustée à la fenêtre (sans agrandir), ou à l'échelle choisie.
let viewZoom = null;
function zoomTools(img) {
  const set = (k) => {
    const fit = k === null;
    img.classList.toggle("fit", fit);
    img.classList.toggle("big", !fit);
    img.style.width = fit ? "" : Math.round(img.naturalWidth * k) + "px";
  };
  viewZoom = (f) => {
    if (f === null) return set(null);
    const k = img.naturalWidth ? img.clientWidth / img.naturalWidth : 1;
    set(Math.min(16, Math.max(0.05, k * f)));
  };
  img.addEventListener("click", () => set(img.classList.contains("fit") ? 1 : null));
  toolButton("−", "Réduire", () => viewZoom(1 / 1.25));
  toolButton("+", "Agrandir", () => viewZoom(1.25));
  toolButton("⤢", "Ajuster à la fenêtre", () => viewZoom(null));
}

$("viewclose").addEventListener("click", () => $("view").close());
$("view").addEventListener("close", () => {
  viewStep = viewZoom = null;
  viewReset();
});
$("view").addEventListener("keydown", (ev) => {
  if (ev.ctrlKey || ev.metaKey || ev.altKey || !$("viewbody").querySelector("img")) return;
  if (ev.key === "ArrowLeft") viewStep(-1);
  else if (ev.key === "ArrowRight") viewStep(1);
  else if (viewZoom && (ev.key === "+" || ev.key === "-")) viewZoom(ev.key === "+" ? 1.25 : 1 / 1.25);
  else if (viewZoom && ev.key === "0") viewZoom(null);
});

// Téléchargement de tous les fichiers sélectionnés (un par un).
async function downloadMany() {
  const files = [...selected].map(byPath).filter((e) => e && !e["dossier"] && !e["indisponible"]);
  let ok = 0;
  for (const e of files) if (await download(e.path, e["taille"])) ok++;
  status(T("explorer.downloaded_of", { ok, n: files.length }), ok < files.length);
}

// ------------------------------------------------------------ envoi

// Échec : `e.wrote` dit si une partie du fichier a déjà été écrite.
async function upload(file, dir) {
  const path = join(dir, file.name);
  let off = 0;
  let wrote = false;
  try {
    do {
      const slice = new Uint8Array(await file.slice(off, off + CHUNK).arrayBuffer());
      const last = off + slice.length >= file.size;
      status(T("explorer.uploading_pct", { name: file.name, p: file.size ? Math.round((100 * off) / file.size) : 0 }));
      await call("explorer_write", { chemin: path, offset: off, "données": toHex(slice), fin: last, import: true });
      wrote = true;
      off += slice.length;
    } while (off < file.size);
  } catch (e) {
    e.wrote = wrote;
    throw e;
  }
}

// Dossiers intermédiaires créés au besoin (envoi d'une arborescence).
async function ensureDir(path, made) {
  if (path === "/" || made.has(path)) return;
  await ensureDir(parent(path), made);
  try {
    await call("explorer_mkdir", { chemin: path, import: true });
  } catch (_) {
    // Déjà présent.
  }
  made.add(path);
}

// `items` : [{ file, rel }] où `rel` est le chemin relatif (« a/b/c.txt »).
// Fichier illisible par le navigateur (DOMException : souvent un fichier
// « en ligne uniquement » d'OneDrive ou de Google Drive) : ignoré, l'import
// continue. Erreur du Connecteur (quota, Nœud…) : import arrêté. Un fichier
// à moitié écrit est retiré.
async function sendAll(items, dir) {
  if (!items.length) return;
  busy++;
  importing++;
  const made = new Set();
  const unreadable = [];
  let done = 0;
  try {
    for (const { file, rel } of items) {
      const sub = rel.includes("/") ? join(dir, rel.slice(0, rel.lastIndexOf("/"))) : dir;
      await ensureDir(sub, made);
      try {
        await upload(file, sub);
        done++;
      } catch (e) {
        if (e.wrote) {
          try {
            await call("explorer_delete", { chemin: join(sub, file.name) });
          } catch (_) {
            // Déjà absent.
          }
        }
        if (!(e instanceof DOMException)) throw e;
        unreadable.push(rel);
      }
    }
    if (unreadable.length) {
      const names = unreadable.slice(0, 3).join(", ") + (unreadable.length > 3 ? ", …" : "");
      status(T("explorer.import_unreadable", { n: done, k: unreadable.length, names }), true);
    } else {
      status(T("explorer.imported_n", { n: done }));
    }
  } catch (e) {
    status(T("explorer.import_stopped", { n: done, e: e.message }), true);
  } finally {
    // Une seule synchronisation pour tout l'import.
    if (done) call("sync_now").catch(() => {});
    importing--;
    busy--;
    load(cwd);
  }
}

// Fichiers et dossiers déposés (arborescences comprises).
async function dropFiles(dt, dir) {
  const items0 = [...(dt.items || [])]
    .map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null))
    .filter(Boolean);
  if (!items0.length) {
    return sendAll([...(dt.files || [])].map((f) => ({ file: f, rel: f.name })), dir);
  }
  const items = [];
  const walk = async (entry, prefix) => {
    if (entry.isFile) {
      const file = await new Promise((res, rej) => entry.file(res, rej));
      items.push({ file, rel: prefix + file.name });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      for (;;) {
        const batch = await new Promise((res, rej) => reader.readEntries(res, rej));
        if (!batch.length) break;
        for (const c of batch) await walk(c, prefix + entry.name + "/");
      }
    }
  };
  for (const e of items0) await walk(e, "");
  sendAll(items, dir);
}

// ------------------------------------------------------------ démarrage

$("mkdir").addEventListener("click", mkdir);
$("upfiles").addEventListener("click", () => $("pickfiles").click());
$("upfolder").addEventListener("click", () => $("pickfolder").click());
$("pickfiles").addEventListener("change", (ev) => {
  sendAll([...ev.target.files].map((f) => ({ file: f, rel: f.name })), cwd);
  ev.target.value = "";
});
$("pickfolder").addEventListener("change", (ev) => {
  sendAll([...ev.target.files].map((f) => ({ file: f, rel: f.webkitRelativePath || f.name })), cwd);
  ev.target.value = "";
});
// Case d'en-tête : toute la page affichée (ajoutée à la sélection, ou retirée).
$("checkall").addEventListener("change", (ev) => {
  for (const e of shown()) {
    if (ev.target.checked) selected.add(e.path);
    else selected.delete(e.path);
  }
  paintSelection();
});
$("selall").addEventListener("click", () => {
  selected = new Set(entries.map((e) => e.path));
  paintSelection();
});
$("selnone").addEventListener("click", () => {
  selected.clear();
  paintSelection();
});
$("selmove").addEventListener("click", () => moveMany([...selected]));
$("seldelete").addEventListener("click", () => removeMany([...selected]));
$("selkeep").addEventListener("click", () => keep([...selected], true));
$("selfree").addEventListener("click", () => freeSpace([...selected]));
$("seldownload").addEventListener("click", downloadMany);
document.addEventListener("keydown", (ev) => {
  if ($("dlg").open || $("view").open || ev.target.closest("input, textarea")) return;
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "a") {
    ev.preventDefault();
    selected = new Set(entries.map((e) => e.path));
    paintSelection();
  } else if (ev.key === "Escape" && selected.size && !menuEl) {
    selected.clear();
    paintSelection();
  } else if (ev.key === "Backspace" && cwd !== "/") {
    load(parent(cwd));
  }
});

// ------------------------------------------------------------ versions

function browse(v, label, path) {
  version = v;
  versionLabel = label;
  load(path);
}

async function restore(path, v, label) {
  if (!(await uiConfirm("Restaurer", T("explorer.restore_confirm", { path, date: label }), "Restaurer"))) return;
  const keepVersion = version;
  version = null;
  run(T("explorer.restoring", { name: base(path) }), () => call("explorer_restore", { chemin: path, version: v })).then(() => {
    version = keepVersion;
    load(cwd);
  });
}

// Fenêtre listant les versions d'un élément (ou de tout l'espace),
// regroupées par jour ; pour un dossier, ce que chaque version a ajouté,
// supprimé et modifié par rapport à la précédente.
async function versionsOf(path, isDir) {
  let r;
  try {
    status("Lecture de l'historique…");
    r = await call("explorer_versions", { chemin: path });
    status("");
  } catch (e) {
    status(e.message, true);
    return;
  }
  let then = null;
  await modal(
    path === "/" ? "Historique des versions : mon espace" : T("explorer.history_of", { name: base(path) }),
    (f) => {
      f.appendChild(el("p", T("explorer.versions_kept", { n: r["conservation (jours)"] || 0 }), "muted"));
      // Nœud injoignable : dernière liste connue de cet appareil.
      if (r["hors ligne"]) f.appendChild(el("p", T("explorer.versions_offline", { date: when(r["relevées le"]) })));
      const list = r["versions"] || [];
      if (!list.length) f.appendChild(el("p", "Aucune version passée."));
      const days = [];
      for (const v of list) {
        const t = v["du"] > 1.4e9 ? new Date(v["du"] * 1000) : null;
        const day = t ? t.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long", year: "numeric" }) : "date inconnue";
        let g = days.find((x) => x.day === day);
        if (!g) days.push((g = { day, rows: [] }));
        g.rows.push(v);
      }
      const num = (x) => (x === null || x === undefined ? "—" : String(x));
      days.forEach((g, gi) => {
        const det = el("details", undefined, "day");
        det.open = gi === 0;
        det.appendChild(el("summary", T("explorer.day_versions", { day: g.day.charAt(0).toUpperCase() + g.day.slice(1), n: g.rows.length })));
        const t = el("table");
        const head = el("tr");
        const cols = isDir ? ["Heure", "Ajouts", "Suppressions", "Modifications", ""] : ["Heure", "Taille", ""];
        for (const h of cols) head.appendChild(el("th", h));
        t.appendChild(head);
        for (const v of g.rows) {
          const tr = el("tr");
          const hour = v["du"] > 1.4e9 ? new Date(v["du"] * 1000).toLocaleTimeString() : "—";
          tr.appendChild(el("td", v["actuelle"] ? "Version actuelle" : hour));
          if (isDir) {
            tr.appendChild(el("td", num(v["ajouts"]), "num"));
            tr.appendChild(el("td", num(v["suppressions"]), "num"));
            tr.appendChild(el("td", num(v["modifications"]), "num"));
          } else {
            tr.appendChild(el("td", v["indisponible"] ? "—" : size(v["taille"] || 0), "num"));
          }
          const td = el("td", undefined, "acts");
          const add = (txt, fn) => {
            const b = el("button", txt, "small");
            b.type = "button";
            b.addEventListener("click", () => {
              then = fn;
              $("dlgform").requestSubmit();
            });
            td.appendChild(b);
          };
          const label = when(v["du"]);
          if (v["indisponible"]) td.appendChild(el("span", "Lisible au retour de votre Nœud", "muted"));
          else if (!v["actuelle"]) {
            if (isDir) add("Parcourir", () => browse(v["version"], label, path));
            else {
              if (kindOf(path)) add("Afficher", () => preview({ path, taille: v["taille"] }, v["version"]));
              add("Télécharger", () => download(path, v["taille"], v["version"]));
            }
            if (path !== "/") add("Restaurer", () => restore(path, v["version"], label));
          }
          tr.appendChild(td);
          t.appendChild(tr);
        }
        det.appendChild(t);
        f.appendChild(det);
      });
    },
    [{ label: "Fermer", value: true }],
  );
  if (then) then();
}

$("versions").addEventListener("click", () => versionsOf("/", true));
$("reencryptall").addEventListener("click", () =>
  run("Rechiffrement de ce dossier", () => call("explorer_reencrypt", { chemin: cwd })));
$("current").addEventListener("click", () => browse(null, "", cwd));
$("restoredir").addEventListener("click", () => restore(cwd, version, versionLabel));
$("restoreall").addEventListener("click", async () => {
  if (!(await uiConfirm("Restaurer tout l'espace", T("explorer.restore_all_confirm", { date: versionLabel }), "Tout restaurer", true))) return;
  const v = version;
  version = null;
  run(T("explorer.restore_all_to", { date: versionLabel }), () => call("explorer_restore_all", { version: v }));
});

const zone = $("zone");
zone.addEventListener("dragover", (ev) => {
  if (readOnly) return;
  ev.preventDefault();
  zone.classList.add("dragover");
});
zone.addEventListener("dragleave", (ev) => {
  if (!zone.contains(ev.relatedTarget)) zone.classList.remove("dragover");
});
zone.addEventListener("drop", (ev) => {
  ev.preventDefault();
  zone.classList.remove("dragover");
  if (readOnly) return;
  if (ev.dataTransfer.getData("application/x-s3m-path")) return;
  dropFiles(ev.dataTransfer, cwd);
});

let start = "/";
try {
  start = sessionStorage.getItem("s3m-explorer") || "/";
} catch (_) {}
load(start);
// Changements faits ailleurs (autre appareil, dossier synchronisé).
setInterval(() => {
  if (!busy && !document.hidden && !$("dlg").open && !menuEl) load(cwd);
}, 15000);
