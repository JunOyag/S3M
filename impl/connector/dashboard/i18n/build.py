"""Génère dashboard/i18n.js (Connecteur et Nœud) depuis le catalogue de
libellés de ce dossier.

Catalogue : chaque ligne est [clé anglaise, français, anglais, coréen].
- part*.json : libellés fixes ;
- templates.json : modèles paramétrés ({n}, {name}, {0}… ; l'ordre des
  paramètres peut changer d'une langue à l'autre).

Le code du tableau de bord appelle `T("clé", { n: 3 })`. Les textes
envoyés en français par le moteur sont reconnus à l'affichage (texte exact,
ou modèle dont les paramètres sont repris).
Ajouter un libellé = ajouter une ligne, puis relancer :
    python impl/connector/dashboard/i18n/build.py
"""
import json, pathlib, sys

here = pathlib.Path(__file__).resolve().parent
dash = here.parent
cat = {}
for p in sorted(here.glob("part*.json")) + [here / "templates.json"]:
    for row in json.loads(p.read_text(encoding="utf-8")):
        if len(row) != 4:
            sys.exit(f"{p.name} : ligne sans clé {row!r}")
        k, fr, en, ko = row
        if k in cat:
            sys.exit(f"{p.name} : clé en double {k}")
        cat[k] = [fr, en, ko]
engine = (here / "engine.js").read_text(encoding="utf-8")
out = ("// Généré par i18n/build.py — ne pas éditer : modifier i18n/part*.json et templates.json.\n"
       "const S3M_CATALOG = " + json.dumps(cat, ensure_ascii=False, separators=(",", ":")) + ";\n" + engine)
for target in [dash / "i18n.js", dash.parents[1] / "node" / "dashboard" / "i18n.js"]:
    target.write_text(out, encoding="utf-8", newline="\n")
# Moteurs (Rust) : texte français → clé, pour qu'aucun texte français ne
# transite (`s3m_protocol::i18n`).
def lit(x):
    return json.dumps(x, ensure_ascii=False)
exact = sorted(((v[0], k) for k, v in cat.items() if "{" not in v[0]), key=lambda x: x[0].encode("utf-8"))
seen = set()
exact = [x for x in exact if not (x[0] in seen or seen.add(x[0]))]
tpls = sorted(((v[0], k) for k, v in cat.items() if "{" in v[0] and not k.startswith("date.")), key=lambda x: -len(x[0]))
rs = ["// Généré par connector/dashboard/i18n/build.py — ne pas éditer.",
      "pub static EXACT: &[(&str, &str)] = &["]
rs += [f"    ({lit(a)}, {lit(b)})," for a, b in exact]
rs += ["];", "pub static TEMPLATES: &[(&str, &str)] = &["]
rs += [f"    ({lit(a)}, {lit(b)})," for a, b in tpls]
rs += ["];", "/// Texte anglais de chaque clé (journaux, toujours en anglais).", "pub static ENGLISH: &[(&str, &str)] = &["]
rs += [f"    ({lit(k)}, {lit(cat[k][1])})," for k in sorted(cat, key=lambda x: x.encode("utf-8"))]
rs += ["];", "/// Texte coréen de chaque clé (menus, notifications et console dans la langue choisie).", "pub static KOREAN: &[(&str, &str)] = &["]
rs += [f"    ({lit(k)}, {lit(cat[k][2])})," for k in sorted(cat, key=lambda x: x.encode("utf-8"))]
rs += ["];", ""]
(dash.parents[1] / "protocol" / "src" / "i18n_catalog.rs").write_text("\n".join(rs), encoding="utf-8", newline="\n")
print(len(cat), "libellés,", len(tpls), "modèles")
