"""Changement de Nœud alors que l'ancien Nœud et tous ses partenaires ont été détruits."""
import json
import os
import time

from harness import Failure, holders, log, poll, settle

SPEC_REF = "protocols.migration-noeud ; SPEC_GAPS « Migration sans aucune donnée récupérable »"
EXPECTED = ("À arbitrer : l'ancien Nœud et tous les partenaires qui gardaient la parité sont détruits ; le "
            "changement de Nœud doit se conclure (échec annoncé, données irrécupérables) dans un délai borné, "
            "au lieu de réessayer sans fin.")

# Délai d'observation par variante : largement au-dessus des 30 s par passe
# du nouveau Nœud et des 180 s de dernière passe (`FINAL_PASS_S`).
WATCH_S = 900
TERMINAL = ("Done", "Failed", "Cancelled")


def run(w, case):
    files = {"/a.bin": os.urandom(2 << 20), "/b.txt": b"perdu avec son Noeud"}

    def job():
        raw = w.c1.sh(f"cat {w.c1.data}/migration.json 2>/dev/null || true")
        return json.loads(raw) if raw.strip() else {}

    def host2_notes():
        r = w.host2.ex("cat", f"{w.host2.data}/journal.log", ok=None)
        return [line for line in r.stdout.decode("utf-8", "replace").splitlines() if "migration" in line][-5:]

    def watch(what):
        """Suit la tâche de migration jusqu'à une phase finale ; chaque
        changement d'étape ou d'erreur est noté."""
        t0, seen = time.time(), None
        while True:
            j = job()
            now = (j.get("phase"), j.get("state"), j.get("error"))
            if now != seen:
                log(f"      · {time.time() - t0:.0f} s : phase={now[0]} état du nouveau Nœud={now[1]} erreur={str(now[2])[:160]}")
                seen = now
            if now[0] in TERMINAL:
                log(f"      ✓ {what} : {now[0]} ({time.time() - t0:.0f} s) — {w.c1.status()['migration'].get('message', '')[:200]}")
                return j
            if time.time() - t0 > WATCH_S:
                raise Failure(f"aucune conclusion après {WATCH_S} s ({what}) — phase {now[0]}, nouveau Nœud {now[1]}, "
                              f"erreur : {str(now[2])[:300]} — page : {w.c1.status()['migration'].get('message', '')[:300]} "
                              f"— journal du nouveau Nœud : {host2_notes()}")
            time.sleep(10)

    def target():
        return {"identifiant du Nœud": w.host2.node_id, "adresse": w.host2.addr}

    @case("MPD-00", "Fichiers écrits et dispersés sur le premier Nœud")
    def _():
        settle(w, w.c1, "alice", files)

    @case("MPD-01", "Ancien Nœud et tous ses partenaires détruits", needs=["MPD-00"])
    def _():
        keepers = set().union(*holders(w, w.host).values())
        # Le nouveau Nœud est gardé : s'il détient des fragments, moins de k
        # par stripe (un partenaire par fragment) ne permettent rien.
        if w.host2.name in keepers:
            log(f"      ! {w.host2.name} garde aussi des fragments de l'ancien Nœud : il est conservé")
        doomed = [n for n in w.nodes.values() if n.name in keepers and n is not w.host2]
        for n in [w.host, *doomed]:
            n.kill()
        log(f"      ✓ détruits : {w.host.name} et {len(doomed)} partenaire(s) ({', '.join(sorted(n.name for n in doomed))})")

    @case("MPD-02", "Changement de Nœud vers un Nœud existant : conclusion annoncée", needs=["MPD-01"])
    def _():
        w.c1.act("start_node_move", **target())
        watch("changement de Nœud conclu")

    @case("MPD-03", "Changement annulé : la page se libère pour un autre essai", needs=["MPD-01"])
    def _():
        if job().get("phase") not in (None, *TERMINAL):
            w.c1.act("cancel_node_move")
            watch("changement annulé")
        # Annulation et renouvellement de la clé d'attachement attendent
        # l'accord de l'ancien Nœud, détruit ici.
        try:
            poll("page libérée (« Effacer » accepté)", lambda: w.c1.act("dismiss_node_move"), 600, 15)
        except Failure as e:
            j = job()
            raise Failure(f"{e} — annulation en attente : {j.get('cancel_requested')}, nouveau Nœud : "
                          f"{j.get('cancel_new_pending')}, renouvellement de clé : {j.get('rotation_due')}, "
                          f"erreur : {str(j.get('error'))[:300]}")
