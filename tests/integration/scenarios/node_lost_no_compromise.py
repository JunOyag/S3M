"""Nœud détruit (disque compris) : restauration depuis les 24 mots sur une machine vide."""
import os
import time

from harness import active_partners, check, compose, poll, read_back, settle, synced, users

SPEC_REF = "deploiement.disaster-recovery ; securite.incidents-compromissions (perte sans compromission) ; §6 (ligne 8)"
EXPECTED = ("Même node_id, mêmes partenaires, Utilisateurs et quotas retrouvés, copie locale reconstruite, "
            "sans action du Connecteur.")


def run(w, case):
    files = {"/a.bin": os.urandom(3 << 20), "/b.txt": b"essentiel"}

    @case("PER-00", "Fichiers écrits et dispersés, snapshot du Nœud publié")
    def _():
        settle(w, w.c1, "alice", files)
        w.host.act("set_quota", user_id=w.c1.user_id, quota_bytes=200 << 20)
        w.state["id"] = w.host.node_id
        w.state["partners"] = {p["_ouvrir"]["contenu"].get("node_id", str(i)) for i, p in enumerate(active_partners(w.host))}
        w.state["seed"] = w.host.read("/data/node.seed")
        # Sauvegarde du Nœud émise au plus toutes les 10 min : on attend celle qui
        # suit le changement de quota, puis sa publication.
        t = int(time.time())
        poll("sauvegarde du Nœud postérieure au changement", lambda: (
            w.host.status()["snapshot du nœud"]["dernier snapshot"] or 0) >= t, 800, 10)
        poll("sauvegarde annoncée dans l'annuaire", lambda: (
            w.host.status()["annuaire (entrée Node)"]["publiée le"] or 0) >= w.host.status()["snapshot du nœud"]["dernier snapshot"], 180, 5)

    @case("PER-01", "Conteneur et disque détruits, machine neuve avec la seule phrase : restauration", needs=["PER-00"])
    def _():
        compose("rm", "-sfv", "node-host")
        compose("up", "-d", "node-host")
        h = w.host
        h.token = None
        h.provision_restore([w.partners[0].addr], w.state["seed"])
        poll("Nœud redémarré", h.identify, 400)
        check(h.node_id == w.state["id"], "même node_id")
        poll("Utilisateur retrouvé", lambda: [u for u in users(h) if u["_id"] == w.c1.user_id], 600, 5)
        u = next(x for x in users(h) if x["_id"] == w.c1.user_id)
        check(u["quota (octets)"] == 200 << 20, f"quota retrouvé : {u['quota (octets)']}")
        poll("copie locale reconstruite", lambda: len(h.blocks(0)) > 0 and (h.status()["restauration"] or {}) and
             "en cours" not in str(h.status()["restauration"]), 900, 10)

    @case("PER-02", "Le Connecteur reprend seul ; fichiers exacts ; écriture possible", needs=["PER-01"])
    def _():
        w.c1.ready(400)
        w.c1.drop_cache()
        read_back(w.c1, files, "après restauration")
        w.c1.put("/apres.txt", b"nouvelle ecriture")
        synced(w.c1)
        w.c1.drop_cache()
        check(w.c1.get("/apres.txt") == b"nouvelle ecriture", "écriture après restauration relue du réseau")
