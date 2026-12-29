#!/usr/bin/env python3
"""Lanceur des scénarios de bout en bout S3m.

    python run_scenario.py --list
    python run_scenario.py --build              # images s3m-node:e2e et s3m-e2e
    python run_scenario.py <nom> [<nom>…]       # un ou plusieurs scénarios
    python run_scenario.py --all                # toute la campagne
    python run_scenario.py <nom> --keep         # garde la pile pour l'inspecter

Chaque scénario démarre une pile neuve, déroule ses cas, puis la détruit. Un cas
en échec n'arrête pas les suivants, sauf s'ils dépendent de lui (`needs`) : ceux-là
sont notés « non exécuté », jamais « réussi ». Résultats : `resultats/<date>/`.
"""
from __future__ import annotations

import argparse
import importlib
import json
import sys
import time
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
for s in (sys.stdout, sys.stderr):
    s.reconfigure(encoding="utf-8", errors="replace")

import harness as h  # noqa: E402


class Cases:
    """Cas d'un scénario : identifiant, intitulé, verdict, durée, détail."""

    def __init__(self):
        self.rows = []

    def __call__(self, cid, title, needs=()):
        def deco(fn):
            failed = [n for n in needs if self.verdict(n) != "PASS"]
            h.log(f"\n   [{cid}] {title}")
            t0, verdict, detail = time.time(), "PASS", ""
            if failed:
                verdict, detail = "NON EXÉCUTÉ", f"dépend de {', '.join(failed)}"
            else:
                try:
                    fn()
                except (h.Failure, h.ApiError) as e:  # invariant rompu, ou refus inattendu du produit
                    verdict, detail = "FAIL", str(e)
                except Exception as e:  # défaut du harnais ou de l'environnement : distingué d'un FAIL
                    verdict, detail = "ERREUR", f"{type(e).__name__}: {e}"
                    traceback.print_exc()
            self.rows.append(dict(id=cid, titre=title, verdict=verdict, detail=detail,
                                  duree_s=round(time.time() - t0, 1)))
            h.log(f"   → {verdict} ({time.time() - t0:.0f} s) {detail[:700]}")
            return fn
        return deco

    def verdict(self, cid):
        return next((r["verdict"] for r in self.rows if r["id"] == cid), None)


def names():
    return sorted(p.stem for p in (ROOT / "scenarios").glob("*.py") if p.stem != "__init__")


def build():
    import subprocess
    impl = h.REPO / "impl"
    df = (impl / "node/Dockerfile").read_text(encoding="utf-8")
    # Image officielle inchangée ; seule la mémoire de compilation est bornée.
    df = df.replace("WORKDIR /src\n", "WORKDIR /src\nENV CARGO_BUILD_JOBS=4\n", 1)
    subprocess.run(["docker", "build", "-f", "-", "-t", "s3m-node:e2e", str(impl)], input=df.encode(), check=True)
    subprocess.run(["docker", "build", "-f", str(ROOT / "Dockerfile.e2e"), "-t", "s3m-e2e:latest", str(impl)], check=True)


def run(name, out, keep):
    mod = importlib.import_module(f"scenarios.{name}")
    h.log(f"\n=== {name} ===\n    Réf.    : {mod.SPEC_REF}\n    Attendu : {mod.EXPECTED}")
    w, case, t0, setup = h.World(getattr(mod, "OVERLAY", None), getattr(mod, "STACK", None)), Cases(), time.time(), ""
    try:
        w.up(getattr(mod, "NODES", None), getattr(mod, "CONFIG", None))
        mod.run(w, case)
    except BaseException as e:
        setup = f"{type(e).__name__}: {e}"
        traceback.print_exc()
        if isinstance(e, KeyboardInterrupt):
            raise
    finally:
        bad = setup or any(r["verdict"] != "PASS" for r in case.rows) or not case.rows
        if bad:
            w.dump(out / name)
        if not keep:
            w.down()
    res = dict(scenario=name, ref=mod.SPEC_REF, ok=not bad, preparation=setup,
               duree_s=round(time.time() - t0), cas=case.rows)
    (out / f"{name}.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    h.log(f"=== {'PASS' if res['ok'] else 'FAIL'} : {name} ({res['duree_s']} s) ===")
    return res


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("scenarios", nargs="*")
    for f in ("--list", "--all", "--build", "--keep"):
        p.add_argument(f, action="store_true")
    a = p.parse_args()
    if a.build:
        build()
    todo = names() if a.all else a.scenarios
    if not todo:
        if not a.build:
            for n in names():
                print(f"  {n:38} {importlib.import_module(f'scenarios.{n}').SPEC_REF}")
        return 0
    out = ROOT / "resultats" / time.strftime("%Y%m%d-%H%M%S")
    out.mkdir(parents=True)
    for n in todo:  # un scénario mal écrit se voit avant de lancer la campagne
        importlib.import_module(f"scenarios.{n}")
    res = [run(n, out, a.keep) for n in todo]
    h.log("\n=== Bilan ===")
    for r in res:
        n = {v: sum(c["verdict"] == v for c in r["cas"]) for v in ("PASS", "FAIL", "ERREUR", "NON EXÉCUTÉ")}
        h.log(f"{'PASS' if r['ok'] else 'FAIL'}  {r['scenario']:38} {n}  {r['duree_s']} s  {r['preparation'][:120]}")
    h.log(f"Détail : {out}")
    return 0 if all(r["ok"] for r in res) else 1


if __name__ == "__main__":
    sys.exit(main())
