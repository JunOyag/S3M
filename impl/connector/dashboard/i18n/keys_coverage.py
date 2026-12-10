"""Contrôle : titres de section et de colonne (identifiants des moteurs,
affichés par le tableau de bord avec leur libellé de app.js, ou avec une
majuscule) sans traduction au catalogue.
    python impl/connector/dashboard/i18n/keys_coverage.py [--json fichier]
"""
import json, re, pathlib, sys

root = pathlib.Path(__file__).resolve().parents[3]
here = pathlib.Path(__file__).resolve().parent
STR = r'"((?:[^"\\]|\\.)*)"'
cat = set()
for p in sorted(here.glob('*.json')):
    for r in json.loads(p.read_text(encoding='utf-8')):
        if '{' not in r[1]:
            cat.add(r[1])
low = {k[0].lower() + k[1:] for k in cat} | {k[0].upper() + k[1:] for k in cat} | cat
app = (root / 'connector/dashboard/app.js').read_text(encoding='utf-8')
labels = {k: (t, tip) for k, t, tip in re.findall(r'^  "([^"]+)": \["([^"]*)", "((?:[^"\\]|\\.)*)"\]', app, re.M)}
src = ''.join(p.read_text(encoding='utf-8') for d in ('connector/src', 'node/src') for p in (root / d).rglob('*.rs'))
keys = set(re.findall(STR + r'\s*:\s', src))
keys |= set(re.findall(r'v\[' + STR + r'\]\s*=', src))
FR = re.compile(r'[a-zA-Zéèêàçùôîœ]')
# Clés de structure des pages (jamais affichées).
IGNORE = set(['Alert', 'Inactifs', 'Bandeau', 'Bouton', 'Cadre', 'Champs', 'Detail', 'Différer', 'Fixes', 'Formulaires', 'Id', 'K', 'Kind', 'Label', 'Large', 'Lat', 'Le', 'Libellé', 'Libellés', 'List', 'Lon', 'Mise_en_avant', 'N', 'Node', 'Noeud', 'Non_localises', 'Ok', 'Onglet', 'Onglets', 'Onglets de sections', 'Options', 'Ouverture', 'Page des réglages', 'Page simple', 'Pages', 'Pages simples', 'Panneau', 'Parent', 'Points', 'Révéler', 'Scanner', 'Sections', 'Style', 'Séparateur', 'Titre', 'Token', 'Types', 'Unités', 'Valeurs', 'Visible_si'])
miss = {}
for k in sorted(keys):
    if not FR.search(k) or (k[0].upper() + k[1:]) in IGNORE or k.startswith('_') or '/' in k:
        continue
    text, tip = labels.get(k, (None, ''))
    shown = (text or (k[0].upper() + k[1:])).replace(' (octets)', '')
    if shown not in low:
        miss[shown] = k
    if tip and tip.replace('\\"', '"') not in low:
        miss[tip.replace('\\"', '"')] = k
# Libellés de app.js eux-mêmes.
for k, (t, tip) in labels.items():
    for x in (t, tip.replace('\\"', '"')):
        if x and x not in low:
            miss[x] = k
if '--json' in sys.argv:
    json.dump(sorted(miss), open(sys.argv[sys.argv.index('--json') + 1], 'w', encoding='utf-8'), ensure_ascii=False, indent=0)
for x in sorted(miss):
    print(x)
print(len(miss), 'titre(s) ou infobulle(s) sans traduction')
