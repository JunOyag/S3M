"""Blocs altérés sur le disque du Nœud (dégradation du support)."""
import json
import os

from harness import FAST_UPKEEP, NO_SCRUB, check, checks, corrupt, intact, poll, read_back, settle, slots

SPEC_REF = "protocols.lecture ; securite.integrite-autoreparation ; §6 (ligne 3)"
EXPECTED = ("Lecture exacte malgré l'altération (reconstruction depuis la parité), incident signalé, copie "
            "locale du Nœud réparée. Le scrubbing répare seul ce que personne ne lit.")
INC = "incidents d'intégrité"
CONFIG = {"node-host": NO_SCRUB}


def run(w, case):
    files = {"/a.bin": os.urandom(2 << 20), "/b.bin": os.urandom(700_000)}
    hit = {}

    @case("COR-00", "Fichiers écrits et dispersés")
    def _():
        settle(w, w.c1, "alice", files)

    @case("COR-01", "Tous les blocs de l'utilisateur altérés sur le disque : lecture exacte", needs=["COR-00"])
    def _():
        hit["s"] = slots(w.host, 0)
        corrupt(w.host, hit["s"])
        w.c1.drop_cache()
        read_back(w.c1, files, "disque du Nœud altéré")

    @case("COR-02", "Incident visible côté Connecteur", needs=["COR-01"])
    def _():
        s = w.c1.status()
        check(s.get(INC) or s["nœud rattaché"].get("lectures de secours (blocs reconstruits)"),
              f"incident signalé : {str(s.get(INC))[:200]}")

    @case("COR-03", "Copie locale du Nœud réparée par le scrubbing", needs=["COR-00"])
    def _():
        c = json.loads(w.host.read("/data/node.json"))
        c["upkeep"] = FAST_UPKEEP["upkeep"]
        w.host.write("/data/node.json", json.dumps(c))
        w.host.kill()
        w.host.start()
        poll("Nœud redémarré", w.host.identify, 120)
        poll("aucun bloc altéré restant sur le disque", lambda: len(intact(w.host, 0)) == len(w.host.blocks(0)), 400, 10)
        w.c1.ready(180)
        w.c1.drop_cache()
        read_back(w.c1, files, "après réparation")
        check(len(checks(w.host)["événements récents"]) > 0, f"événements : {checks(w.host)['événements récents'][:3]}")

