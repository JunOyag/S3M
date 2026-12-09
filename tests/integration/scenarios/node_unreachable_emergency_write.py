"""Nœud seul injoignable plus de 5 minutes : dépôt d'urgence chez des partenaires de secours."""
import os

from harness import check, poll, read_back, second_device, settle, synced

SPEC_REF = "protocols.espace-secours ; §6 (ligne 2)"
EXPECTED = ("Après 5 min, les modifications sont déposées chez des Nœuds de secours ; les fichiers "
            "dispersés restent lisibles d'un second appareil ; au retour du Nœud elles sont intégrées et l'espace de secours est rendu.")


def run(w, case):
    files = {"/a.bin": os.urandom(1 << 20)}
    late = {"/urgence-1.bin": os.urandom(400_000), "/urgence-2.txt": b"ecrit sans le noeud"}
    others = [w.host2] + w.partners

    def stored():
        return sum(len(n.blocks(2)) for n in others)

    @case("URG-00", "Fichiers écrits et dispersés")
    def _():
        settle(w, w.c1, "alice", files)
        second_device(w, w.c1, w.c2)

    @case("URG-01", "Nœud débranché : dépôt d'urgence après 5 minutes, pas avant", needs=["URG-00"])
    def _():
        w.host.cut()
        poll("Nœud vu injoignable", lambda: w.c1.reachable() is False, 180)
        for p, d in late.items():
            w.c1.put(p, d)
        check(stored() == 0, "rien n'est déposé pendant le délai de grâce")
        poll("modifications déposées chez les partenaires de secours",
             lambda: w.c1.status()["écriture d'urgence"].get("séquence publiée"), 540, 5)
        n = {x.name: len(x.blocks(2)) for x in others if x.blocks(2)}
        check(sum(n.values()) > 0, f"blocs de secours trouvés sur les disques : {n}")

    @case("URG-02", "Second appareil déjà rattaché : lit les fichiers dispersés, Nœud toujours absent", needs=["URG-01"])
    def _():
        w.c2.drop_cache()
        poll("lecture par les partenaires", lambda: w.c2.get("/a.bin", timeout=300) == files["/a.bin"], 240, 5)

    @case("URG-03", "Retour du Nœud : réintégration puis libération du secours", needs=["URG-01"])
    def _():
        w.host.plug()
        w.c1.ready(300)
        synced(w.c1, 300)
        w.c1.drop_cache()
        read_back(w.c1, {**files, **late}, "après réintégration")
        poll("espace de secours rendu par tous les partenaires", lambda: stored() == 0, 600, 10)
