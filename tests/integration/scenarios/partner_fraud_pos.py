"""Fragments altérés ou perdus chez un partenaire : fraude contre perte."""
import os

from harness import FAST_UPKEEP, check, checks, corrupt, expected_fragments, holders, intact, poll, read_back, settle, slots

SPEC_REF = "securite.pos-challenges, blacklist-fraude ; §6 (ligne 5)"
EXPECTED = ("Réponse fausse : liste noire, destruction de ce qu'on gardait pour le fraudeur, replacement immédiat. "
            "Fragment introuvable : perte, replacement sans liste noire.")
CONFIG = {"node-host": FAST_UPKEEP}


def run(w, case):
    files = {"/a.bin": os.urandom(2 << 20)}

    def victim(skip=()):
        h = holders(w, w.host)
        for n in w.partners:
            if n.name not in skip and any(n.name in s for s in h.values()):
                return n
        raise AssertionError("aucun détenteur")

    @case("FRA-00", "Fichiers écrits et dispersés")
    def _():
        settle(w, w.c1, "alice", files)

    @case("FRA-01", "Fragments altérés chez un partenaire : challenge en échec, fragments replacés", needs=["FRA-00"])
    def _():
        v = w.state["v"] = victim()
        corrupt(v, slots(v, 1, w.host.node_id))
        poll(f"{v.name} mis en liste noire (réponse fausse)",
             lambda: [b for b in checks(w.host)["liste noire"] if b["nœud"] == v.node_id], 400, 5)

    @case("FRA-02", "Rupture : données gardées pour le fraudeur détruites, partenariat terminé", needs=["FRA-01"])
    def _():
        v = w.state["v"]
        poll("plus aucun bloc gardé pour le fraudeur", lambda: not w.host.blocks(1, v.node_id), 120)
        poll("tous les fragments attendus intacts chez d'autres partenaires", lambda: len([
            h for h, s in holders(w, w.host).items() if s - {v.name}]) >= expected_fragments(w.host), 400, 5)
        w.host.refused("add_partner", "partenaire en liste noire", node_id=v.node_id, addr=v.addr)

    @case("FRA-03", "La liste noire survit à un arrêt brutal du Nœud", needs=["FRA-01"])
    def _():
        w.host.kill()
        w.host.start()
        poll("Nœud redémarré", w.host.identify, 120)
        check([b for b in checks(w.host)["liste noire"] if b["nœud"] == w.state["v"].node_id], "fraudeur toujours en liste noire")

    @case("FRA-04", "Fragments effacés chez un autre partenaire : perte, pas fraude", needs=["FRA-00"])
    def _():
        v = victim(skip=[w.state["v"].name] if "v" in w.state else [])
        v.kill()
        v.start()
        v.sh(f"rm -rf {v.volume}/blocks/1/{w.host.node_id}")
        poll("partenaire redémarré", v.identify, 120)
        check(not intact(v, 1, w.host.node_id), "fragments bien effacés de son disque")
        poll("tous les fragments attendus de nouveau intacts sur des disques",
             lambda: len(holders(w, w.host)) >= expected_fragments(w.host), 600, 10)
        check(not [b for b in checks(w.host)["liste noire"] if b["nœud"] == v.node_id], "pas de liste noire pour une perte")
        w.c1.ready(120)
        w.c1.drop_cache()
        read_back(w.c1, files, "après fraude et perte")
