// Vérifie ce qu'envoient les boutons d'une ligne de tableau (node test.js ;
// lancé aussi par tests/dashboard_shared.rs).
"use strict";
const fs = require("fs");
const path = require("path");
const assert = require("assert");
const src = fs.readFileSync(path.join(__dirname, "app.js"), "utf8").replace(/\r\n/g, "\n");
const from = src.indexOf("function rowActions(");
const code = src.slice(from, src.indexOf("\n}\n", from) + 2);

// Juste assez de page pour construire une ligne et cliquer.
const el = (tag, text, cls) => ({
  tag, text, cls, kids: [], on: {},
  appendChild(k) { this.kids.push(k); },
  addEventListener(n, f) { this.on[n] = f; },
});
const sent = [];
const rowActions = new Function("el", "lab", "checkFormats", "askConfirm", "runAction", "keyButton", "openPanel", code + "; return rowActions;")(
  el, (n) => ({ text: n }), () => true, async () => true, (nom, v) => sent.push([nom, v]), () => null, () => {});

(async () => {
  const row = rowActions([
    { nom: "fixe", "libellé": "A", infobulle: "Effet", champs: [], fixes: { "clé": "K1" }, confirmer: "?" },
    { nom: "valeur", "libellé": "B", valeurs: { id: "7" } },
    { nom: "saisie", "libellé": "C", champs: ["note"], fixes: { "clé": "K2" }, valeurs: { id: "8" } },
  ]);
  row.kids.filter((k) => k.tag === "input").forEach((i) => (i.value = "texte"));
  for (const b of row.kids.filter((k) => k.tag === "button")) await b.on.click({ stopPropagation() {} });
  assert.deepStrictEqual(sent, [
    ["fixe", { "clé": "K1" }],
    ["valeur", { id: "7" }],
    ["saisie", { "clé": "K2", id: "8", note: "texte" }],
  ]);
  const tips = row.kids.filter((k) => k.tag === "button").map((b) => b.title);
  assert.deepStrictEqual(tips, ["Effet", undefined, undefined], "infobulle du bouton");
  console.log("ok : boutons de ligne");

  // Export CSV : aucune cellule n'est une formule pour un tableur.
  const at = src.indexOf("function csvCell(");
  const csvCell = new Function(src.slice(at, src.indexOf("\n}\n", at) + 2) + "; return csvCell;")();
  const cells = { "=1+1": "\"'=1+1\"", "@x": "\"'@x\"", "-5 Ko": "\"'-5 Ko\"", "-5,2": '"-5,2"', "+33 1": '"+33 1"', 'a"b': '"a""b"', "3 Go": '"3 Go"' };
  for (const [v, want] of Object.entries(cells)) assert.strictEqual(csvCell(v), want, v);
  console.log("ok : cellules CSV");

  // Phrase notée : 4 mots demandés par la page, à des positions distinctes.
  const grab = (name, ...args) => {
    const i = src.indexOf(`function ${name}(`);
    return new Function(...args, src.slice(i, src.indexOf("\n}\n", i) + 2) + `; return ${name};`);
  };
  const sameWord = grab("sameWord")();
  for (const [typed, want] of [["abandon", true], [" ABAN ", true], ["aba", false], ["about", false], ["", false]])
    assert.strictEqual(sameWord(typed, "abandon"), want, typed);
  assert.ok(sameWord("act", "act") && !sameWord("acti", "act"), "mot court : en entier");
  const drawPositions = grab("drawPositions")();
  for (let n = 0; n < 500; n++) {
    const p = drawPositions(24);
    assert.ok(p.length === 4 && new Set(p).size === 4 && p.every((x, i) => x >= 1 && x <= 24 && (!i || x > p[i - 1])), String(p));
  }
  console.log("ok : mots demandés par la page");

  // Complétion des mots : la fin du mot est surlignée, le curseur reste dans
  // la case ; espace, Entrée ou Tab passe à la suivante.
  const WORDS = ["abandon", "ability", "able", "about", "act", "action", "donate", "zoo"];
  const node = (tag, text) => ({
    tag, text, value: "", bad: false, on: {}, children: [], setAttribute() {}, append() {}, scrollIntoView() {},
    classList: { toggle() {} },
    addEventListener(n, f) { this.on[n] = f; },
    appendChild(k) { this.children.push(k); },
    setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; },
    focus() { focused = this; },
  });
  let focused = null;
  const complete = grab("bip39Complete", "el", "BIP39_WORDS")(node, WORDS);
  // Frappe comme au clavier, dans le champ actif : la lettre remplace la partie surlignée.
  const put = (i, text, from, to, inputType) => {
    i.value = i.value.slice(0, from) + text + i.value.slice(to);
    i.selectionStart = i.selectionEnd = from + text.length;
    i.on.input({ inputType });
  };
  const type = (text) => { for (const c of text) put(focused, c, focused.selectionStart, focused.selectionEnd, "insertText"); };
  const back = () => {
    const [a, b] = [focused.selectionStart, focused.selectionEnd];
    put(focused, "", a === b ? Math.max(0, a - 1) : a, b, "deleteContentBackward");
  };
  const press = (key, shiftKey) => {
    let stopped = false;
    focused.on.keydown({ key, shiftKey, preventDefault() { stopped = true; } });
    return stopped;
  };
  const boxes = (n) => {
    const all = Array.from({ length: n }, () => Object.assign(node("input"), { selectionStart: 0, selectionEnd: 0 }));
    all.forEach((c, i) => complete(c, false, all[i + 1]));
    focused = all[0];
    return all;
  };
  const values = (all) => all.map((c) => c.value);
  let all = boxes(3);
  type("aban");
  assert.ok(focused === all[0] && all[0].value === "abandon", "complété, curseur dans la case");
  assert.deepStrictEqual([all[0].selectionStart, all[0].selectionEnd], [4, 7], "fin surlignée");
  type("don");
  assert.deepStrictEqual(values(all), ["abandon", "", ""], "mot tapé en entier : rien ne déborde");
  type(" donate zoo");
  assert.deepStrictEqual(values(all), ["abandon", "donate", "zoo"], "abandon puis donate");
  all = boxes(3);
  type("aban dona zoo ");
  assert.deepStrictEqual(values(all), ["abandon", "donate", "zoo"], "4 lettres puis espace");
  all = boxes(2);
  type("aban"); back();
  assert.strictEqual(all[0].value, "aban", "retour arrière : fin surlignée");
  back();
  assert.strictEqual(all[0].value, "aba", "puis lettre par lettre");
  press("ArrowDown");
  assert.ok(all[0].value === "aba" && focused === all[0], "flèche dans la liste");
  assert.ok(press("Enter") && all[0].value === "abandon" && focused === all[1], "Entrée : mot de la liste, case suivante");
  all = boxes(2);
  type("act ");
  assert.ok(all[0].value === "act" && focused === all[1], "mot court, début d'un autre");
  all = boxes(2);
  type("ab ");
  assert.ok(all[0].value === "ab" && focused === all[0], "plusieurs mots possibles : rien de deviné");
  all = boxes(2);
  type(" ");
  assert.ok(all[0].value === "" && focused === all[0], "espace seul");
  type("zoo");
  assert.ok(press("Enter") && focused === all[1], "Entrée : case suivante");
  assert.ok(!press("Enter"), "dernière case : Entrée envoie");
  all = boxes(2);
  type("aba");
  assert.ok(!press("Tab", true) && all[0].value === "aba", "Maj+Tab revient en arrière");
  // Phrase dans un seul champ (clé d'annonce).
  const line = Object.assign(node("input"), { selectionStart: 0, selectionEnd: 0 });
  complete(line, true);
  focused = line;
  type("aban donate abando zoo");
  assert.strictEqual(line.value, "abandon donate abandon zoo");
  console.log("ok : complétion des mots");

  // Phrase collée : toute la grille d'un coup.
  const spread = grab("spreadWords")();
  const many = Array.from({ length: 24 }, (_, i) => WORDS[i % WORDS.length]);
  assert.deepStrictEqual(spread(many.map((w, i) => `${i + 1}. ${w.toUpperCase()}`).join("\r\n"), 5, 24), { from: 0, words: many });
  assert.deepStrictEqual(spread("able zoo", 5, 24), { from: 5, words: ["able", "zoo"] });
  assert.strictEqual(spread("able", 5, 24), null, "un seul mot : collage ordinaire");
  assert.deepStrictEqual(spread("able zoo act", 22, 24), { from: 22, words: ["able", "zoo", "act"], extra: 1 });
  // Case oubliée ; `short` : phrase plus courte acceptée.
  const firstHole = grab("firstHole")();
  const filled = (n, size) => Array.from({ length: size }, (_, i) => (i < n ? "zoo" : " "));
  assert.deepStrictEqual([[24, 0], [23, 0], [12, 0], [12, 12], [13, 12], [0, 12]].map(([n, short]) => firstHole(filled(n, 24), short)), [-1, 23, 12, -1, 13, 0]);
  console.log("ok : phrase collée");

  // QR code animé : morceaux dans n'importe quel ordre, répétés ou non.
  const collectPart = grab("collectPart")();
  const part = (i, id, data) => `S3MQ1:${i}/3:${id}:${data}`;
  let s = null;
  for (const [text, count] of [[part(2, "AA", "B:"), 1], [part(2, "AA", "B:"), 1], [part(3, "AA", "C"), 2]]) {
    s = collectPart(s, text);
    assert.deepStrictEqual([s.count, s.max, s.whole], [count, 3, undefined]);
  }
  s = collectPart(s, part(1, "BB", "X"));
  assert.strictEqual(s.count, 1, "QR code d'une autre personne : on recommence");
  for (const [i, d] of [[3, "C"], [1, "A"], [2, "B:"]]) s = collectPart(s, part(i, "AA", d));
  assert.strictEqual(s.whole, "AB:C");
  assert.strictEqual(collectPart(null, " S3MC1:ABC ").whole, "S3MC1:ABC", "code en un seul QR code");
  assert.strictEqual(collectPart(null, "S3MQ1:4/3:AA:X").whole, undefined, "morceau impossible");
  console.log("ok : QR code animé");

  // Le moteur demande une confirmation : rien n'est annoncé comme fait avant ;
  // acceptée, l'action repart avec `valeurs` ; refusée, la fenêtre reste ouverte.
  const ra = src.indexOf("async function runAction(");
  for (const accept of [true, false]) {
    const posts = [], toasts = [];
    const fetch = async (_, o) => {
      const v = JSON.parse(o.body);
      posts.push(v);
      return { ok: true, json: async () => (v.sûr ? { message: "Fait" } : { "à confirmer": { texte: "Continuer ?", oui: "Oui", valeurs: { "sûr": true } } }) };
    };
    const asked = [];
    const runAction = new Function("withWizardLang", "fetch", "token", "toast", "showReveal", "refresh", "askConfirm",
      src.slice(ra, src.indexOf("\n}\n", ra) + 2) + "; return runAction;")(
      (_, b) => b, fetch, "t", (m) => toasts.push(m), () => {}, () => {}, async (...a) => (asked.push(a), accept));
    const button = {};
    assert.strictEqual(await runAction("x", { a: 1 }, button, "X"), accept);
    assert.deepStrictEqual(asked, [["Continuer ?", "Oui"]]);
    assert.deepStrictEqual(posts, accept ? [{ a: 1 }, { a: 1, "sûr": true }] : [{ a: 1 }]);
    assert.deepStrictEqual(toasts, accept ? ["Fait"] : []);
    assert.strictEqual(button.disabled, false);
  }
  console.log("ok : confirmation demandée par le moteur");
})().catch((e) => { console.error(e.message); process.exit(1); });
