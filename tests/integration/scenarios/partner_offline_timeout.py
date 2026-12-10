"""Partenaires absents (sans fraude) : réparation préventive sous k+2, sans liste noire."""
import os

from harness import FAST_UPKEEP, PARITY, check, checks, expected_fragments, holders, poll, read_back, settle

SPEC_REF = "protocols.volatilite-reparation ; §6 (ligne 4)"
EXPECTED = ("Un absent : aucune rupture. Moins de k+2 = 6 fragments disponibles : les fragments manquants sont "
            "régénérés chez d'autres partenaires distincts. Jamais de liste noire pour une absence.")
CONFIG = {"node-host": FAST_UPKEEP}


def run(w, case):
    files = {"/a.bin": os.urandom(1 << 20)}

    @case("ABS-00", "Fichiers écrits et dispersés")
    def _():
        settle(w, w.c1, "alice", files)
        h = holders(w, w.host)
        check(all(len(s) == 1 for s in h.values()), f"{len(h)} fragments, un partenaire chacun")
        poll("partenaires contrôlés au moins une fois", lambda: checks(w.host)["challenges réussis"] >= PARITY, 300, 5)

    @case("ABS-01", "Un partenaire absent : ni liste noire, ni perte", needs=["ABS-00"])
    def _():
        w.partners[2].stop()
        poll("absence constatée", lambda: checks(w.host)["challenges sans réponse"] > 0, 300, 5)
        check(not checks(w.host)["liste noire"], "liste noire vide")
        w.c1.drop_cache()
        read_back(w.c1, files, "un partenaire absent")

    @case("ABS-02", "Neuf partenaires absents sur quinze : réparation chez ceux qui restent", needs=["ABS-01"])
    def _():
        down = [w.partners[i] for i in range(2, 11)]
        for p in down[1:]:
            p.stop()
        before = holders(w, w.host)
        poll("de nouveaux fragments sont placés chez les partenaires restants",
             lambda: len(holders(w, w.host)) > len(before), 900, 10)
        # Six partenaires restent : un fragment chacun par stripe une fois réparé.
        need = expected_fragments(w.host) // PARITY * 6
        poll(f"réparation complète (au moins {need} fragments intacts en ligne)",
             lambda: len(holders(w, w.host)) >= need, 900, 10)
        check(not checks(w.host)["liste noire"], "liste noire toujours vide")

    @case("ABS-03", "Nœud hôte gelé en plus : lecture depuis les seuls partenaires restants", needs=["ABS-02"])
    def _():
        w.c1.drop_cache()
        w.host.pause()
        poll("Nœud vu injoignable", lambda: w.c1.reachable() is False, 180)
        poll("lecture possible par les partenaires restants", lambda: w.c1.get("/a.bin", timeout=300) == files["/a.bin"], 400, 5)
        read_back(w.c1, files, "9 partenaires et le Nœud absents")
        w.host.unpause()
