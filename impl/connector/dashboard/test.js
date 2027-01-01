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
})().catch((e) => { console.error(e.message); process.exit(1); });
