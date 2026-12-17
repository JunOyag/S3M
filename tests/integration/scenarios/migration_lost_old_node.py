"""Changement de Nœud alors que l'ancien Nœud et tous ses partenaires ont été détruits."""
import json
import os
import time

from harness import ApiError, Failure, check, find_form, holders, log, poll, proof_words, settle

SPEC_REF = "protocols.migration-noeud#rien-de-recuperable ; #annulation"
EXPECTED = ("Ancien Nœud et partenaires détruits : l'annulation libère la page tout de suite ; le nouveau Nœud "
            "annonce l'échec (jamais « terminé » à 0 bloc) ; après 30 min d'échec continu, la page propose "
            "« Attendre » ou « Repartir avec un espace vide » (4 mots de la phrase) ; la bascule vide reprend "
            "les fichiers entiers sur l'appareil et rien d'autre.")

# Choix proposé après 30 min d'échec continu (`GIVE_UP_AFTER_S`), plus le
# temps pour le nouveau Nœud de constater l'échec (passes de 30 s,
# reconstruction, délais de réponse).
CHOICE_S = 1800 + 900


def run(w, case):
    files = {"/a.bin": os.urandom(2 << 20), "/b.txt": b"relu sur l'appareil avant la perte du Noeud"}
    seen = {}

    def job():
        raw = w.c1.sh(f"cat {w.c1.data}/migration.json 2>/dev/null || true")
        return json.loads(raw) if raw.strip() else {}

    def deferred():
        raw = w.c1.sh(f"cat {w.c1.data}/migration-suites.json 2>/dev/null || true")
        return json.loads(raw) if raw.strip() else []

    def host2_notes():
        r = w.host2.ex("cat", f"{w.host2.data}/journal.log", ok=None)
        return [line for line in r.stdout.decode("utf-8", "replace").splitlines() if "migration" in line][-5:]

    def page():
        return w.c1.status().get("migration", {})

    def target():
        return {"identifiant du Nœud": w.host2.node_id, "adresse": w.host2.addr}

    @case("MPD-00", "Fichiers écrits et dispersés ; l'un est relu sur l'appareil")
    def _():
        settle(w, w.c1, "alice", files)
        check(w.c1.get("/b.txt") == files["/b.txt"], "/b.txt relu (copie sur l'appareil)")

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

    @case("MPD-02", "Annulation : la page se libère tout de suite, les avis partent en tâche de fond", needs=["MPD-01"])
    def _():
        w.c1.act("start_node_move", **target())
        poll("rattaché au nouveau Nœud", lambda: job().get("attached") is True, 600, 10)
        w.c1.act("cancel_node_move")
        check(job().get("phase") == "Cancelled", f"annulée sur l'appareil : {job().get('phase')}")
        t0 = time.time()
        poll("page libérée (« Fermer » accepté)", lambda: w.c1.act("dismiss_node_move"), 30, 5)
        log(f"      ✓ « Fermer » accepté en {time.time() - t0:.0f} s ; avis encore dus en tâche de fond : "
            f"{[(d.get('cancel_requested'), d.get('cancel_new_pending'), d.get('rotation_due')) for d in deferred()]}")
        check(not job(), "plus de migration affichée")

    @case("MPD-03", "Nouvel essai : échec annoncé, choix proposé après 30 minutes", needs=["MPD-02"])
    def _():
        w.c1.act("start_node_move", **target())
        t0, last = time.time(), None
        while True:
            j = job()
            now = (j.get("phase"), j.get("state"), j.get("failure"), bool(j.get("no_catalog_since")))
            if now != last:
                log(f"      · {time.time() - t0:.0f} s : phase={now[0]} état du nouveau Nœud={now[1]} raison={now[2]} "
                    f"sans catalogue={now[3]} erreur={str(j.get('error'))[:160]}")
                last = now
            check(now[0] == "Transferring", f"jamais conclu sans donnée : phase {now[0]} — {page().get('message', '')[:200]}")
            if j.get("choice_offered"):
                break
            if time.time() - t0 > CHOICE_S:
                raise Failure(f"aucun choix après {CHOICE_S} s — état {now}, page : {page().get('message', '')[:300]} "
                              f"— journal du nouveau Nœud : {host2_notes()}")
            time.sleep(30)
        elapsed = time.time() - t0
        check(elapsed >= 1800, f"choix proposé après 30 min au moins ({elapsed:.0f} s)")
        check(j.get("failure") in ("NothingRecoverable", "BlocksMissing") or j.get("no_catalog_since"),
              f"échec annoncé par le nouveau Nœud ou compté par l'appareil : {j.get('failure')} ({j.get('state')})")
        p = page()
        seen.update(kept=p.get("fichiers entiers sur cet appareil"), lost=p.get("fichiers perdus"),
                    lost_list=p.get("liste des fichiers perdus") or j.get("salvage_lost") or [])
        log(f"      ✓ choix proposé après {elapsed:.0f} s : {seen['kept']} entier(s), {seen['lost']} perdu(s) "
            f"{seen['lost_list']} — {p.get('message', '')[:200]}")
        check(seen["kept"] >= 1, "le fichier relu est entier sur l'appareil")
        check("/a.bin" in seen["lost_list"] or "/" in seen["lost_list"] or seen["kept"] == 2,
              f"/a.bin entier ou annoncé perdu : {seen['lost_list']}")
        st = w.c1.status()
        for name in ("wait_node_move", "fresh_node_move"):
            check(find_form(st, name), f"action {name} proposée")
        check(find_form(st, "fresh_node_move").get("preuve_phrase"), "confirmation par les mots de la phrase")
        w.c1.act("wait_node_move")
        check(job().get("phase") == "Transferring", "« Attendre » : les tentatives continuent")

    @case("MPD-04", "Repartir avec un espace vide : fichiers entiers repris, ancien Nœud déclaré perdu", needs=["MPD-03"])
    def _():
        phrase = w.c1.read("/data/user.seed").decode().strip()
        w.c1.refused("fresh_node_move", "mots faux",
                     _={k: "abandon" for k in proof_words(w.c1, "fresh_node_move", phrase)})
        w.c1.act("fresh_node_move", _=proof_words(w.c1, "fresh_node_move", phrase))
        poll("bascule vide faite", lambda: job().get("phase") == "Done" and job().get("lost") is True, 300, 10)
        j = job()
        check(not any(j.get(k) for k in ("conclude_pending", "rotation_due", "cancel_requested", "cancel_new_pending")),
              "rien n'est plus demandé à l'ancien Nœud")
        w.c1.ready(600)
        names = poll("espace repris sur le nouveau Nœud", lambda: w.c1.ls() or None, 300, 10)
        log(f"      ✓ espace sur le nouveau Nœud : {sorted(names)} — {page().get('message', '')[:200]}")
        check(w.c1.get("/b.txt", timeout=300) == files["/b.txt"], "/b.txt repris, identique")
        if "/a.bin" in seen.get("lost_list", []):
            check("a.bin" not in names, "/a.bin perdu : absent")
        try:
            w.c1.act("dismiss_node_move")
        except ApiError as e:
            raise Failure(f"« Fermer » refusé après la bascule vide : {e}")
