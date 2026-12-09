"""Administration du Nœud : 2FA, volumes, quotas, coffre, arrêt et redémarrage du conteneur."""
import os
import time

from harness import FAST_UPKEEP, check, enable_node_2fa, grep_disk, poll, read_back, settle, sh

SPEC_REF = "protocols.gestion-volumes ; deploiement.packaging (2FA du Nœud, coffre, Docker)"
EXPECTED = ("Actions critiques différées sans code ; ajout et retrait de volume sans perte ; perte de disque réparée ; "
            "arrêt et redémarrage propres en conteneur.")
CONFIG = {"node-host": FAST_UPKEEP}
PENDING = "opérations critiques en attente"
PASS = "correct horse battery staple"


def run(w, case):
    h, c, st = w.host, w.c1, w.state
    files = {"/a.bin": os.urandom(2 << 20)}

    @case("ADM-00", "Fichiers écrits et dispersés")
    def _():
        settle(w, c, "alice", files)
        st["seed"] = h.read("/data/node.seed").decode().strip()

    @case("ADM-01", "Entrées invalides refusées", needs=["ADM-00"])
    def _():
        h.refused("set_quota", "utilisateur inconnu", user_id="00" * 32, quota_bytes=1 << 30)
        h.refused("set_quota", "quota supérieur au disque", user_id=c.user_id, quota_bytes=1 << 50)
        h.refused("attach_user", "sel trop court", user_id="11" * 32, salt="00", quota_bytes=1 << 20)
        h.refused("add_partner", "adresse invalide", node_id="22" * 32, addr="pas une adresse")
        h.refused("volume_draft_add", "capacité absente", chemin="/data/vol2")
        h.refused("volume_apply", "liste vide")
        h.refused("unblacklist", "Nœud absent de la liste", _={"nœud": "33" * 32})
        h.refused("cancel_node_op", "opération inconnue", id="999")

    @case("ADM-02", "Action critique sans 2FA : différée de 72 h, annulable, pas exécutée aussitôt", needs=["ADM-00"])
    def _():
        h.sh("mkdir -p /data/vol2 && chown 10001 /data/vol2")
        h.act("volume_draft_add", _={"chemin": "/data/vol2", "capacité (Go)": "20", "effacer et réutiliser": False})
        h.act("volume_apply")
        ops = h.status()[PENDING]
        check(len(ops) == 1, f"une opération en attente : {ops[0]['opération']}")
        check(abs(ops[0]["exécutée le"] - ops[0]["demandée le"] - 72 * 3600) < 5, "délai de 72 h")
        check("vol2" not in h.read("/data/node.json").decode(), "volume pas encore ajouté")
        h.act("cancel_node_op", id=ops[0]["_actions"][0]["valeurs"]["id"])
        check(not h.status().get(PENDING), "opération annulée")

    @case("ADM-03", "2FA activé : code faux refusé, volume ajouté avec le bon code", needs=["ADM-02"])
    def _():
        st["code"] = enable_node_2fa(h, st["seed"])
        h.refused("volume_apply", "code faux", _={"code 2FA": "000000"})
        h.act("volume_apply", _={"code 2FA": st["code"]()})
        check("vol2" in h.read("/data/node.json").decode(), "second volume enregistré dans node.json")

    @case("ADM-04", "Retrait du premier volume : blocs déplacés, fichiers intacts", needs=["ADM-03"])
    def _():
        n0 = len(h.blocks(0))
        first = h.sql("SELECT MIN(volume_id) FROM containers")[0][0]
        h.act("volume_draft", volume=first, modification="remove")
        h.act("volume_apply", _={"code 2FA": st["code"]()})
        poll("plus aucun bloc sur le volume retiré", lambda: first not in {
            r[0] for r in h.sql("SELECT DISTINCT volume_id FROM containers")}, 400, 5)
        check(len(h.blocks(0)) >= n0, f"{n0} blocs d'utilisateurs conservés")
        c.drop_cache()
        read_back(c, files, "après déménagement du volume")

    @case("ADM-05", "Disque vidé sous le Nœud : les lectures continuent pendant la maintenance", needs=["ADM-00"])
    def _():
        h.sh("for d in $(find /data -type d -name blocks); do rm -rf $d/0/*; done")
        st["wiped"] = True
        c.drop_cache()
        read_back(c, files, "blocs du Nœud effacés")

    @case("ADM-07", "Disque vidé sous le Nœud : blocs reconstruits depuis le réseau", needs=["ADM-00"])
    def _():
        check(st.get("wiped"), "blocs effacés au cas précédent")
        poll("blocs de l'utilisateur de nouveau sur le disque",
             lambda: int(h.sh("find /data -path '*blocks/0/*' -name '*.bin' | wc -l")) > 0, 600, 10)
        poll("fichier relu à l'identique", lambda: c.get("/a.bin", timeout=120) == files["/a.bin"], 600, 10)

    @case("ADM-06", "Coffre par phrase de passe : verrouillé au redémarrage, ouvert par la bonne phrase", needs=["ADM-00"])
    def _():
        h.refused("vault_passphrase", "saisies différentes", _={"phrase de passe": PASS, "confirmation": "autre"})
        h.act("vault_passphrase", _={"phrase de passe": PASS, "confirmation": PASS})
        r = grep_disk(h, " ".join(st["seed"].split()[:4]))
        check(not r, f"la phrase n'est plus en clair sur le disque {r}")
        h.kill()
        h.start()
        poll("page de déverrouillage", lambda: "identité" not in h.status(), 60)
        h.refused("unlock", "mauvaise phrase de passe", _={"phrase de passe": "faux"})
        h.act("unlock", _={"phrase de passe": PASS}, timeout=90)

        def up():
            h.token = None
            return h.identify()
        poll("Nœud déverrouillé", up, 120)
        c.ready(240)

    @case("DOC-01", "`docker stop` : arrêt propre et rapide", needs=["ADM-00"])
    def _():
        p = w.partners[0]
        t0 = time.time()
        p.stop()
        dt = time.time() - t0
        code = sh("docker", "inspect", "-f", "{{.State.ExitCode}}", p.c).stdout.decode().strip()
        check(dt < 9 and code != "137", f"arrêt en {dt:.1f} s, code de sortie {code} (137 = tué de force)")

    @case("DOC-02", "« Redémarrer le Nœud » depuis le tableau de bord, dans un conteneur", needs=["ADM-00"])
    def _():
        p = w.partners[1]
        p.act("restart_node")

        def back():
            p.token = None
            return p.running() and p.out().count("Dashboard: ") >= 2 and p.status()["identité"]["node_id"] == p.node_id
        poll("Nœud de nouveau en service dans son conteneur", back, 90)
