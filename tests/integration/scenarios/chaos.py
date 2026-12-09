"""Pannes d'ensemble : arrêts brutaux en pleine écriture, partition, extinction totale, pertes au-delà de la tolérance."""
import os
import threading

from harness import FAST_UPKEEP, check, checks, compose, dispersed, holders, poll, read_back, settle, synced

SPEC_REF = "architecture ; protocols.dispersion-transactionnelle, erasure-coding ; securite.integrite-autoreparation"
EXPECTED = ("Toute écriture acceptée survit aux arrêts brutaux et à l'extinction du réseau ; au-delà de la tolérance, "
            "erreur explicite, jamais de contenu faux.")
CONFIG = {"node-host": FAST_UPKEEP}


def run(w, case):
    c, h = w.c1, w.host
    files = {"/a.bin": os.urandom(2 << 20)}

    @case("CHA-00", "Fichiers écrits et dispersés")
    def _():
        settle(w, c, "alice", files)

    @case("CHA-01", "Nœud tué trois fois pendant une rafale d'écritures : rien de perdu", needs=["CHA-00"])
    def _():
        new, errs = {f"/r{i}.bin": os.urandom(300_000 + i) for i in range(24)}, []

        def burst():
            for p, d in new.items():
                try:
                    c.put(p, d)
                except Exception as e:
                    errs.append(f"{p} {e}")
        t = threading.Thread(target=burst)
        t.start()
        for _i in range(3):
            seen = len(h.blocks(0))
            poll("blocs en cours d'arrivée", lambda: len(h.blocks(0)) > seen or not t.is_alive(), 90, 1)
            h.kill()
            h.start()
            poll("Nœud redémarré", h.identify, 120)
        t.join(300)
        check(not errs, f"24 écritures acceptées pendant les coupures {errs[:2]}")
        c.ready(240)
        synced(c, 300)
        files.update(new)
        c.drop_cache()
        read_back(c, files, "après 3 arrêts brutaux du Nœud")
        poll("dispersion rattrapée", lambda: dispersed(h), 400, 5)

    @case("CHA-02", "Partition : six partenaires isolés puis revenus, sans liste noire", needs=["CHA-00"])
    def _():
        cut = w.partners[8:14]
        for p in cut:
            p.cut()
        files["/partition.bin"] = os.urandom(400_000)
        c.put("/partition.bin", files["/partition.bin"])
        synced(c, 200)
        for p in cut:
            p.plug()
        poll("dispersion complète après le retour", lambda: dispersed(h), 600, 5)
        check(not checks(h)["liste noire"], "liste noire vide")

    @case("CHA-03", "Extinction brutale de tout le réseau, redémarrage : tout est relu", needs=["CHA-00"])
    def _():
        compose("kill", "-s", "KILL")
        compose("start")
        for b in [*w.nodes.values(), *w.conns.values()]:
            b.token = None
        for n in w.active:
            poll(f"{n.name} redémarré", n.identify, 180)
        c.ready(300)
        c.drop_cache()
        read_back(c, files, "après extinction totale")
        check(all(len(s) == 1 for s in holders(w, h).values()), "répartition toujours distincte")

    @case("CHA-04", "Nœud perdu et moins de k = 4 fragments : échec explicite, jamais de contenu faux", needs=["CHA-00"])
    def _():
        c.drop_cache()
        h.kill()
        for p in w.partners[2:] + [w.host2]:
            p.kill()
        poll("Nœud vu injoignable", lambda: c.reachable() is False, 240)
        try:
            got = c.get("/a.bin", timeout=300)
        except Exception as e:
            check("explorer_read → 400" in str(e), f"refus explicite et non plantage : {str(e)[:200]}")
        else:
            check(got == files["/a.bin"], "contenu exact rendu malgré tout")
