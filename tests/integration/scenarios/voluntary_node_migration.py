"""Changement volontaire de Nœud hébergeur, l'ancien restant joignable."""
import json
import os

from harness import Failure, check, poll, read_back, settle, synced, users

SPEC_REF = "protocols.migration-noeud ; §6 (ligne 6)"
EXPECTED = ("Depuis la page « Changer de Nœud », annulable jusqu'à la bascule : le nouveau Nœud lit les blocs chez "
            "l'ancien sous l'autorisation de l'utilisateur, la bascule vérifie chaque bloc puis libère l'ancienne copie ; "
            "fichiers lisibles chez le nouveau, même après la disparition de l'ancien.")


def run(w, case):
    files = {"/a.bin": os.urandom(2 << 20), "/b.txt": b"a demenager"}

    @case("MIG-00", "Fichiers écrits et dispersés sur le premier Nœud")
    def _():
        settle(w, w.c1, "alice", files)

    def target():
        return {"identifiant du Nœud": w.host2.node_id, "adresse": w.host2.addr}

    def moving():
        return w.c1.status().get("migration", {}).get("message", "")

    def on_host2():
        return w.c1.user_id in [u["_id"] for u in users(w.host2)]

    @case("MIG-01", "Page « Changer de Nœud » : migration lancée puis annulée, identité restée sur l'ancien Nœud", needs=["MIG-00"])
    def _():
        w.c1.refused("start_node_move", "identifiant absent")
        w.c1.refused("start_node_move", "Nœud déjà rattaché", **{"identifiant du Nœud": w.host.node_id})
        w.partnered(w.host2)
        w.c1.act("start_node_move", **target())
        w.c1.refused("start_node_move", "migration déjà en cours", **target())
        poll("rattaché au nouveau Nœud pendant la migration", on_host2, 300, 5)
        w.c1.act("cancel_node_move")
        poll("annulation affichée", lambda: "annulée" in moving(), 120, 5)
        try:
            poll("compte libéré chez le Nœud abandonné", lambda: not on_host2(), 300, 10)
        except Failure as e:
            job = w.c1.sh(f"cat {w.c1.data}/migration.json 2>/dev/null || echo '(aucun)'")
            raise Failure(f"{e} — migration.json : {job[:800]} — journal host2 : "
                          f"{json.dumps(w.host2.status().get('journal'), ensure_ascii=False)[:800]}")
        w.c1.drop_cache()
        read_back(w.c1, files, "après annulation")
        w.c1.put("/apres-annulation.txt", b"toujours sur l'ancien Noeud")
        synced(w.c1)
        w.c1.act("dismiss_node_move")

    @case("MIG-02", "Migration par la page : transfert, bascule automatique, fichiers retrouvés chez le nouveau Nœud", needs=["MIG-00"])
    def _():
        w.partnered(w.host2)
        w.c1.act("start_node_move", **target())
        poll("bascule faite (identité rattachée au nouveau Nœud)",
             lambda: json.loads(w.c1.read("/data/connector.json"))["node"]["node_id"] == w.host2.node_id, 900, 10)
        try:
            poll("ancienne copie libérée", lambda: "maintenant sur" in moving() and "libérée" in moving(), 300, 10)
        except Failure as e:
            raise Failure(f"{e} — page : {moving()}")
        w.c1.drop_cache()
        try:
            poll("fichiers visibles", lambda: "a.bin" in w.c1.ls(), 300, 5)
        except Failure as e:
            raise Failure(f"{e} — message affiché à l'utilisateur : {w.c1.status()['santé']['état général']}")
        read_back(w.c1, files, "ancien Nœud encore joignable")

    @case("MIG-03", "Ancien Nœud détruit : le nouveau détient réellement tout l'espace", needs=["MIG-02"])
    def _():
        poll("nouveau Nœud : blocs de l'utilisateur présents sur son disque",
             lambda: len(w.host2.blocks(0)) * 65536 >= sum(map(len, files.values())), 600, 10)
        w.host.kill()
        w.c1.drop_cache()
        read_back(w.c1, files, "ancien Nœud détruit")
        w.c1.put("/neuf.txt", b"ecrit chez le nouveau")
        synced(w.c1)
