"""Renouvellement de la clé d'attachement : sans changer d'identité, les autres appareils suivent seuls."""
import json
import os

from harness import poll, read_back, second_device, settle, synced

SPEC_REF = "securite.rotation-attachement ; deploiement.packaging (renouveler-attachement)"
EXPECTED = ("Le bouton « Renouveler la clé d'attachement » change le sel chez le Nœud puis sur l'appareil ; "
            "fichiers intacts, second appareil mis à jour seul (réponse SaltRotated du Nœud), message du Nœud "
            "à tous les appareils.")


def run(w, case):
    files = {"/a.bin": os.urandom(1 << 20), "/b.txt": b"avant renouvellement"}

    def salt(c):
        return json.loads(c.read("/data/connector.json"))["node"]["salt"]

    @case("RAT-00", "Fichiers dispersés, second appareil de la même identité")
    def _():
        settle(w, w.c1, "alice", files)
        second_device(w, w.c1, w.c2)

    @case("RAT-01", "Renouvellement depuis l'écran « Identité et sécurité » : nouveau sel, fichiers intacts", needs=["RAT-00"])
    def _():
        before = salt(w.c1)
        w.c1.act("renew_attachment_key")
        poll("nouveau sel adopté par l'appareil", lambda: salt(w.c1) != before, 180, 5)
        w.c1.ready()
        w.c1.drop_cache()
        read_back(w.c1, files, "après renouvellement")
        w.c1.put("/apres.txt", b"ecrit sous le nouveau sel")
        synced(w.c1)

    @case("RAT-02", "Second appareil : suit seul (SaltRotated), voit les nouveaux fichiers", needs=["RAT-01"])
    def _():
        poll("second appareil sur le nouveau sel", lambda: salt(w.c2) == salt(w.c1), 300, 5)
        w.c2.ready()
        poll("fichier du premier appareil visible", lambda: w.c2.get("/apres.txt") == b"ecrit sous le nouveau sel", 300, 5)

    @case("RAT-03", "Message du Nœud « Clé d'attachement renouvelée » sur les appareils", needs=["RAT-01"])
    def _():
        poll("message du Nœud reçu",
             lambda: any(t in json.dumps(w.c2.status().get("messages du nœud"), ensure_ascii=False)
                         for t in ("Clé d'attachement renouvelée", "saltrot.node_msg")),
             300, 10)
