"""Génère dashboard/i18n.js (Connecteur et Nœud) depuis les libellés
traduits de ce dossier (partN.json : [français, anglais, coréen]).

Le français est la langue source : il sert de clé (à la manière de gettext).
Ajouter un libellé = ajouter une ligne dans un partN.json, puis relancer :
    python impl/connector/dashboard/i18n/build.py
"""
import json, pathlib

here = pathlib.Path(__file__).resolve().parent
dash = here.parent
rows = []
for p in sorted(here.glob("part*.json")):
    rows += json.loads(p.read_text(encoding="utf-8"))
dic = {"en": {}, "ko": {}}
for fr, en, ko in rows:
    dic["en"][fr] = en
    dic["ko"][fr] = ko
engine = (here / "engine.js").read_text(encoding="utf-8")
out = ("// Généré par i18n/build.py — ne pas éditer : modifier i18n/part*.json.\n"
       "const S3M_DICT = " + json.dumps(dic, ensure_ascii=False, separators=(",", ":")) + ";\n" + engine)
for target in [dash / "i18n.js", dash.parents[1] / "node" / "dashboard" / "i18n.js"]:
    target.write_text(out, encoding="utf-8", newline="\n")
print(len(rows), "libellés")
