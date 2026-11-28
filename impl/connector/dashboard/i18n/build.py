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
print(len(cat), "libellés,", sum(1 for v in cat.values() if "{" in v[0]), "modèles")
