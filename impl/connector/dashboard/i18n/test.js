// Vérifie le catalogue et le moteur de traduction (node i18n/test.js).
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const src = fs.readFileSync(path.join(__dirname, "..", "i18n.js"), "utf8");
let failed = 0;
function load(lang) {
  const store = { "s3m-lang": lang };
  const ctx = {
    localStorage: { getItem: (k) => store[k] || null, setItem() {} },
    navigator: { language: "fr" },
    document: { documentElement: {}, body: null, addEventListener() {}, title: "" },
    window: {},
    MutationObserver: function () { this.observe = () => {}; },
  };
  vm.createContext(ctx);
  vm.runInContext(src, ctx);
  return ctx.window;
}
function eq(a, b, what) {
  if (a !== b) {
    failed++;
    console.log("ÉCHEC", what, "\n  obtenu :", a, "\n  attendu :", b);
  }
}
const en = load("en"), ko = load("ko"), fr = load("fr");
// Libellés fixes, par texte français (moteur) et par clé (code).
eq(en.s3mT("Mes fichiers"), "My files", "exact");
eq(en.s3mT("  Mes fichiers "), "  My files ", "espaces conservés");
eq(en.s3mT("Configuration — Journal"), "Configuration — Log", "titre d'onglet");
eq(ko.T("label.my_space"), "내 공간", "clé");
eq(fr.T("label.my_space"), "Mon espace", "clé en français");
// Modèles : paramètres repris, réordonnés selon la langue.
eq(en.s3mT("12 élément(s) déplacé(s)"), "12 item(s) moved", "modèle simple");
eq(ko.s3mT("utilisateur ab12cd… supprimé définitivement (durée d'inactivité écoulée)"), "사용자 ab12cd… 영구 삭제됨(비활성 기간 경과)", "modèle positionnel");
eq(ko.s3mT("3 utilisés sur 10 (30 %)"), "10 중 3 사용(30%)", "paramètres réordonnés");
eq(en.T("explorer.selected", { n: 2, size: "3 Mo" }), "2 item(s) selected — 3 Mo", "clé et paramètres");
eq(fr.T("explorer.move_one", { name: "a.txt" }), "Déplacer « a.txt »", "clé en français avec paramètre");
eq(en.s3mT("Texte inconnu 42"), "Texte inconnu 42", "inconnu inchangé");
// Clés envoyées par les moteurs (paramètres imbriqués), dans chaque langue.
eq(en.s3mT("⟦label.save⟧"), "Save", "marqueur");
eq(fr.s3mT("⟦label.save⟧"), "Enregistrer", "marqueur en français");
eq(ko.s3mT('⟦node2fa.done|{"0":"⟦label.save⟧"}⟧'), "지연 작업 실행됨: 저장", "marqueur imbriqué");
eq(en.s3mT('⟦explorer.moved_n|{"n":"3"}⟧ !'), "3 item(s) moved !", "marqueur dans un texte");
// Retours de la passe de traduction (2026-11-30).
const hint = "Double-clic : ouvrir un dossier ou télécharger un fichier. Clic : sélectionner (Ctrl+clic : ajouter, Maj+clic : intervalle, Ctrl+A : tout, toutes pages). Glissez des fichiers ou des dossiers ici pour les importer ; glissez des éléments sur un dossier (ou sur l'emplacement en haut) pour les y déplacer.";
eq(ko.s3mT(hint).startsWith("두 번 클릭"), true, "aide de l'explorateur, pas avalée par « {0} sur {1} »");
eq(en.s3mT("Favoris"), "Favourites", "titre de section");
eq(en.s3mT("État"), "State", "colonne");
eq(en.s3mT("Phrase de passe\nCliquer pour trier"), "Passphrase\nClick to sort", "infobulle de plusieurs lignes");
eq(en.T("unit.minutes", { n: 5 }), "5 minutes", "unité");
eq(ko.T("unit.b"), "바이트", "octets en coréen");
eq(en.s3mT('⟦space.used_of|{"0":"1,5 Gio","1":"10 Gio","2":"15"}⟧'), "1.5 GB used of 10 GB (15 %)", "tailles des moteurs");
eq(en.s3mT("Périphérique"), "Device", "accès Périphérique");
// Catalogue : chaque modèle a les mêmes paramètres dans toutes les langues.
const cat = vm.runInNewContext(src.slice(0, src.indexOf(";\n") + 1) + "; S3M_CATALOG");
const P = /\{([A-Za-z0-9_]*)(?::[^}]*)?\}/g;
for (const [k, row] of Object.entries(cat)) {
  const names = (s) => [...s.matchAll(P)].map((m) => m[1]).filter((n) => n && !/^\d+$/.test(n)).sort().join(",");
  if (row[0].includes("{")) {
    for (const i of [1, 2]) if (names(row[i]) && names(row[i]) !== names(row[0])) {
      failed++;
      console.log("ÉCHEC paramètres", k, row[i]);
    }
  }
}
console.log(failed ? failed + " échec(s)" : "ok : " + Object.keys(cat).length + " libellés");
process.exit(failed ? 1 : 0);
