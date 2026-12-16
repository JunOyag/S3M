#!/usr/bin/env python3
"""
consolidate_spec.py — génère ST-S3M-2026-V3.md, spécification consolidée
en un seul document autonome, depuis docs/ (ordre de manifest.yml).

Le document produit est GÉNÉRÉ : ne pas le modifier à la main, corriger les
pages de docs/ puis relancer ce script.

Prérequis : `mkdocs build` déjà lancé une fois (les tableaux de champs des
schémas, build/schemas/**/*.table.md, sont produits par gen_docs.py).

Usage, depuis la racine du dépôt :
    python scripts/consolidate_spec.py            # écrit ST-S3M-2026-V3.md
    python scripts/consolidate_spec.py --out X.md

Transformations, et rien d'autre :
  - en-tête YAML et bloc « Référencé par » généré retirés de chaque page ;
  - `--8<-- "fichier"` remplacé par le contenu du fichier (build/schemas, docs) ;
  - titres décalés d'un niveau sous le titre de partie ;
  - ancres `{: #x }` remplacées par <a id="<id de page>--x"> ;
  - liens vers une autre page de docs/ réécrits en liens internes ;
    liens hors de docs/ (impl/, schemas/…) rendus en texte (chemin cité) ;
  - admonitions `!!! type "titre"` rendues en citations.
"""
from __future__ import annotations

import argparse
import datetime as dt
import posixpath
import re
import subprocess
import sys
from pathlib import Path

import yaml
from markdown.extensions.toc import slugify

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SNIPPET_BASES = [ROOT / "build" / "schemas", DOCS]

PARTS = [
    ("00-overview", "Vue d'ensemble et architecture"),
    ("01-network-dht", "Réseau et annuaire (DHT)"),
    ("03-crypto", "Cryptographie"),
    ("04-protocols", "Protocoles"),
    ("05-securite", "Sécurité"),
    ("06-procedures-secours", "Procédures de secours"),
    ("07-deploiement", "Déploiement"),
    ("08-agilite-crypto", "Agilité cryptographique (post-quantique)"),
    ("02-schemas", "Annexe — Structures de données (schémas FlatBuffers)"),
]

LINK = re.compile(r"(?<!!)\[([^\]]*)\]\(([^)\s]+)\)")
ATTR = re.compile(r"\s*\{:\s*#([\w-]+)\s*\}\s*$")
FENCE = re.compile(r"^\s*(```|~~~)")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True,
                          text=True, check=True).stdout.strip()


def load_pages() -> list[dict]:
    m = yaml.safe_load((ROOT / "manifest.yml").read_text(encoding="utf-8"))
    pages: list[dict] = []

    def walk(o):
        if isinstance(o, dict):
            if "id" in o and "path" in o:
                pages.append(o)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for x in o:
                walk(x)

    walk(m)
    return pages


def strip_page(text: str) -> str:
    text = text.replace("\r\n", "\n")
    if text.startswith("---\n"):
        end = text.index("\n---\n", 4)
        text = text[end + 5:]
    text = re.sub(r"\n?<!-- GENERATED:BACKLINKS:START.*?GENERATED:BACKLINKS:END -->\n?",
                  "\n", text, flags=re.S)
    return text


def snippet(name: str) -> str:
    for base in SNIPPET_BASES:
        p = base / name
        if p.is_file():
            return p.read_text(encoding="utf-8").replace("\r\n", "\n").rstrip("\n")
    sys.exit(f"extrait introuvable : {name} (lancer `mkdocs build` d'abord)")


def admonitions(lines: list[str]) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(lines):
        m = re.match(r'^(\s*)(!!!|\?\?\?\+?)\s+(\w+)(?:\s+"([^"]*)")?\s*$', lines[i])
        if not m:
            out.append(lines[i])
            i += 1
            continue
        indent = m.group(1)
        title = m.group(4) or m.group(3).capitalize()
        out.append(f"{indent}> **{title}**")
        out.append(f"{indent}>")
        i += 1
        while i < len(lines) and (lines[i].startswith(indent + "    ") or not lines[i].strip()):
            if not lines[i].strip():
                # ligne vide : fin du bloc si la suivante n'est plus indentée
                if i + 1 >= len(lines) or not lines[i + 1].startswith(indent + "    "):
                    break
                out.append(f"{indent}>")
            else:
                out.append(f"{indent}> {lines[i][len(indent) + 4:]}")
            i += 1
    return out


def convert(page: dict, by_path: dict[str, str]) -> str:
    pid = page["id"]
    src = DOCS / page["path"]
    here = posixpath.dirname(page["path"])
    text = strip_page(src.read_text(encoding="utf-8"))
    # ancres HTML écrites dans la page : préfixées par l'id de la page
    text = re.sub(r'<a id="([\w-]+)"></a>', lambda m: f'<a id="{pid}--{m.group(1)}"></a>', text)
    lines = admonitions(text.split("\n"))
    out: list[str] = []
    in_fence = False
    first_h1 = True

    def relink(m: re.Match) -> str:
        label, target = m.group(1), m.group(2)
        if re.match(r"^[a-z]+:", target):
            return m.group(0)
        if target.startswith("#"):
            return f"[{label}](#{pid}--{target[1:]})"
        path, _, frag = target.partition("#")
        norm = posixpath.normpath(posixpath.join(here, path))
        if norm in by_path:
            tid = by_path[norm]
            return f"[{label}](#{tid}--{frag})" if frag else f"[{label}](#{tid})"
        # hors de docs/ : texte seul, chemin cité depuis la racine du dépôt
        repo = posixpath.normpath(posixpath.join("docs", here, path))
        return f"{label} (`{repo}{'#' + frag if frag else ''}`)"

    for line in lines:
        if FENCE.match(line):
            in_fence = not in_fence
            out.append(line)
            continue
        if in_fence:
            m = re.match(r'^\s*--8<--\s+"([^"]+)"\s*$', line)
            out.append(snippet(m.group(1)) if m else line)
            continue
        m = re.match(r'^\s*--8<--\s+"([^"]+)"\s*$', line)
        if m:
            out.append(snippet(m.group(1)))
            continue
        h = re.match(r"^(#{1,5})\s+(.*)$", line)
        if h:
            title = h.group(2)
            a = ATTR.search(title)
            if a:
                title = title[: a.start()]
                out.append(f'<a id="{pid}--{a.group(1)}"></a>')
            else:
                # ancre calculée par mkdocs (extension toc) depuis le titre
                out.append(f'<a id="{pid}--{slugify(LINK.sub(lambda x: x.group(1), title).replace("`", ""), "-")}"></a>')
            if len(h.group(1)) == 1 and first_h1:
                first_h1 = False
                out.append(f'<a id="{pid}"></a>')
                out.append(f"## {title}")
                out.append("")
                out.append(f"*Id `{pid}` — `docs/{page['path']}`*")
                continue
            out.append("#" * (len(h.group(1)) + 1) + " " + title)
            continue
        out.append(ATTR.sub("", line) if line.lstrip().startswith("{:") else line)
    # liens réécrits sur le texte entier (un libellé peut tenir sur deux
    # lignes), hors blocs de code
    parts = re.split(r"(^\s*(?:```|~~~).*?^\s*(?:```|~~~)[^\n]*$)",
                     "\n".join(out), flags=re.S | re.M)
    return "".join(s if i % 2 else LINK.sub(relink, s)
                   for i, s in enumerate(parts)).strip("\n")


def open_points() -> list[str]:
    gaps = (ROOT / "impl" / "SPEC_GAPS.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    m = re.search(r"## Questions encore ouvertes[^\n]*\n(.*?)\nFormat d'entrée", gaps, re.S)
    items = []
    if m:
        body = m.group(1)
        items = [re.sub(r"\s+", " ", x).strip()
                 for x in re.findall(r"^\d+\.\s+(.*?)(?=^\d+\.\s|\Z)", body, re.S | re.M)]
    status = yaml.safe_load((ROOT / "impl" / "status.yml").read_text(encoding="utf-8"))["entries"]
    pending = [f"`{k}` : {v['status']}" for k, v in status.items() if v["status"] != "done"]
    return items, pending


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="ST-S3M-2026-V3.md")
    args = ap.parse_args()

    pages = load_pages()
    by_path = {p["path"]: p["id"] for p in pages}
    commit = git("rev-parse", "HEAD")
    branch = git("rev-parse", "--abbrev-ref", "HEAD")
    dirty = bool(git("status", "--porcelain", "--", "docs", "manifest.yml", "schemas"))
    gaps, pending = open_points()

    head = [
        "# ST-S3M-2026-V3 — Spécification consolidée du protocole S3m",
        "",
        "> **Document généré, ne pas modifier.** Produit par",
        "> `scripts/consolidate_spec.py` depuis `docs/` (ordre de `manifest.yml`).",
        "> Toute correction se fait dans `docs/`, puis le document est régénéré.",
        "",
        f"- **Commit source** : `{commit}` (branche `{branch}`)"
        + (" — **docs/ modifié localement, non committé**" if dirty else ""),
        f"- **Date de génération** : {dt.date.today().isoformat()}",
        "- **Source de vérité** : les pages de `docs/` et les schémas `schemas/**/*.fbs` ;"
        " l'avancement de l'implémentation est dans `impl/status.yml`.",
        "",
        "## Points ouverts",
        "",
        "Questions de spécification encore ouvertes (`impl/SPEC_GAPS.md`) :",
        "",
        *[f"{i}. {g}" for i, g in enumerate(gaps, 1)],
        "",
        "Ids dont l'implémentation n'est pas terminée (`impl/status.yml`) :",
        "",
        *[f"- {p}" for p in pending],
        "",
        "## Sommaire",
        "",
    ]
    body: list[str] = []
    for folder, title in PARTS:
        sel = [p for p in pages if p["path"].startswith(folder + "/")]
        if not sel:
            continue
        anchor = "partie-" + folder
        head.append(f"- [{title}](#{anchor})")
        body += ["", "---", "", f'<a id="{anchor}"></a>', "", f"# {title}", ""]
        for p in sel:
            head.append(f"    - [{p.get('title', p['id'])}](#{p['id']})")
            body += [convert(p, by_path), ""]
    text = "\n".join(head + body).rstrip("\n") + "\n"
    (ROOT / args.out).write_text(text, encoding="utf-8", newline="\n")
    print(f"{args.out} : {len(pages)} pages, {len(text) // 1024} Kio, commit {commit[:7]}")


if __name__ == "__main__":
    main()
