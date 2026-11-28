"""Contrôle de couverture du catalogue : textes français du code Rust (Nœud,
Connecteur) qui n'ont ni entrée exacte ni modèle. Les identifiants (clés de
section ou de champ, chemins JSON) et la sortie console des exécutables ne
transitent pas : ils sont écartés. Quelques fragments assemblés ailleurs
peuvent rester : à juger au cas par cas.
    python impl/connector/dashboard/i18n/coverage.py
"""
import json, re, pathlib

root = pathlib.Path(__file__).resolve().parents[3]
here = pathlib.Path(__file__).resolve().parent
STR = r'"((?:[^"\\]|\\.)*)"'
cat = {}
for p in sorted(here.glob('*.json')):
    for r in json.loads(p.read_text(encoding='utf-8')):
        cat[r[1]] = r[0]
exact = {k for k in cat if '{' not in k}
exact |= {k[0].lower() + k[1:] for k in exact} | {k[0].upper() + k[1:] for k in exact}
tpl = {re.sub(r'\{[^{}]*\}', '{}', k) for k in cat if '{' in k}
FR = re.compile(r"[éèêàçùôîœ«»]|\b(le|la|les|des|du|une|est|pas|vos|votre|vous|aucun|aucune|pour|avec|sans|dans|sur)\b", re.I)
files = [p for d in ('connector/src', 'node/src') for p in (root / d).rglob('*.rs') if p.parent.name != 'bin']
src = {p: re.sub(r'^\s*//.*$', '', p.read_text(encoding='utf-8'), flags=re.M) for p in files}
allsrc = ''.join(src.values())
app = (root / 'connector/dashboard/app.js').read_text(encoding='utf-8')
ident = set(re.findall(r'^  "([^"]+)": \[', app, re.M))
ident |= set(re.findall(STR + r'\s*:\s', allsrc)) | set(re.findall(r'\[' + STR + r'\]', allsrc)) | set(re.findall(r'\.get\(' + STR + r'\)', allsrc))
left = {}
for p, s in src.items():
    for m in re.finditer(STR, s):
        x = m.group(1).replace('\\"', '"').replace('\\n', '\n')
        t = x.strip()
        if len(t) < 4 or ' ' not in t or not FR.search(t) or t.startswith(('/', '_')) or x in ident:
            continue
        if t in exact or ('{' in t and re.sub(r'\{[^{}]*\}', '{}', t) in tpl):
            continue
        left.setdefault(x, p.name)
for x, f in sorted(left.items(), key=lambda kv: kv[1]):
    print(f'{f}: {x}')
print(len(left), 'texte(s) français sans entrée au catalogue')
