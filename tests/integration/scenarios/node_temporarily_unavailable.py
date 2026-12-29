"""Nœud gelé quelques minutes : lectures de secours, écritures en attente, reprise."""
import os

from harness import ApiError, check, dispersed, log, poll, read_back, settle, synced

SPEC_REF = "protocols.lecture, file-ecriture ; §6 (ligne 1)"
EXPECTED = ("Les fichiers dispersés restent lisibles chez les partenaires ; les écritures attendent "
            "localement puis partent dans l'ordre au retour du Nœud, sans perte ni doublon.")


def run(w, case):
    files = {"/a.bin": os.urandom(3 << 20), "/b.txt": b"avant la panne"}
    late = {}

    @case("IND-00", "Fichiers écrits et dispersés")
    def _():
        settle(w, w.c1, "alice", files)

    @case("IND-01", "Nœud gelé, cache vidé : lecture reconstruite chez les partenaires", needs=["IND-00"])
    def _():
        # Le Connecteur garde une copie locale des blocs tant qu'il ne sait pas
        # qu'ils sont dispersés : sans cette attente, /a.bin serait lu sur place.
        poll("Connecteur informé de la dispersion (copies locales rendues)",
             lambda: w.c1.status()["blocs pas encore dispersés"]["blocs pas encore protégés par le réseau"] == 0, 400, 5)
        w.c1.drop_cache()
        w.host.pause()
        poll("Connecteur : Nœud vu injoignable", lambda: w.c1.reachable() is False, 180)
        # Témoin de rapidité : le premier refus éventuel est noté, puis on attend
        # que le Connecteur ait sondé les partenaires. Témoin : /a.bin, jamais
        # entièrement sur l'appareil (les derniers blocs de /b.txt peuvent y
        # être encore, en copie locale non dispersée).
        try:
            w.c1.get("/a.bin")
        except ApiError as e:
            log(f"      ! premier essai refusé alors que les partenaires répondent : {str(e)[:120]}")
        poll("lecture possible par les partenaires", lambda: w.c1.get("/a.bin") == files["/a.bin"], 180, 5)
        read_back(w.c1, files, "Nœud gelé")
        n = w.c1.status()["nœud rattaché"].get("lectures de secours (blocs reconstruits)")
        check(n, f"lectures de secours comptées : {n}")

    @case("IND-02", "Écritures pendant la panne acceptées et gardées localement", needs=["IND-01"])
    def _():
        for i in range(5):
            late[f"/pendant-{i}.bin"] = os.urandom(100_000 + i)
            w.c1.put(f"/pendant-{i}.bin", late[f"/pendant-{i}.bin"])
        w.c1.put("/b.txt", b"v1")
        w.c1.put("/b.txt", b"v2 - derniere")
        files["/b.txt"] = b"v2 - derniere"
        read_back(w.c1, late, "relu localement pendant la panne")
        check(w.c1.status()["lecteur"].get("modifications en attente"), "modifications annoncées en attente")

    @case("IND-03", "Connecteur tué pendant la panne : les écritures en attente survivent", needs=["IND-02"])
    def _():
        w.c1.kill()
        w.c1.start()
        poll("Connecteur redémarré sans son Nœud", lambda: w.c1.status(), 120)
        read_back(w.c1, late, "après redémarrage, Nœud toujours gelé")

    @case("IND-04", "Retour du Nœud : envoi automatique, lecture exacte depuis le réseau", needs=["IND-02"])
    def _():
        w.host.unpause()
        w.c1.ready(300)
        synced(w.c1, 300)
        poll("dispersion rattrapée", lambda: dispersed(w.host), 400, 5)
        w.c1.drop_cache()
        read_back(w.c1, {**files, **late}, "après le retour")
        check(not [n for n in w.c1.ls() if "conflit" in n.lower()], "aucune copie de conflit créée")
