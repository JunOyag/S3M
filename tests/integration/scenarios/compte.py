"""Compte utilisateur : versions, deux appareils, 2FA, purge, modification massive, changement d'identité."""
import os

from harness import check, fresh_code, poll, proof_words, read_back, second_device, synced, users

SPEC_REF = "protocols.historique, concurrence-appareils ; securite.incidents-compromissions (rotation) ; deploiement.packaging (2FA)"
EXPECTED = ("Versions restaurables, conflits conservés en copies, opérations sensibles protégées par 2FA ou "
            "différées de 72 h, garde-fou dès 100 fichiers modifiés, rotation d'identité sans perte.")
NODES = ["partner-01", "node-host", "node-host-2", "partner-02", "partner-03"]
PENDING = "opérations de sécurité en attente"


def run(w, case):
    c, d, st = w.c1, w.c2, w.state

    def versions(path):
        return [v["version"] for v in c.act("explorer_versions", chemin=path)["versions"] if v["version"]]

    def old(path, want):
        return next((v for v in versions(path) if c.get(path, v) == want), None)

    @case("CPT-00", "Utilisateur rattaché")
    def _():
        c.provision(w.host, identity="alice")
        c.ready(600)

    @case("VER-01", "Versions : ancien contenu relu, fichier restauré, fichier supprimé restauré", needs=["CPT-00"])
    def _():
        c.put("/doc.txt", b"version 1")
        c.put("/efface.txt", b"a retrouver")
        synced(c)
        c.put("/doc.txt", b"version 2 plus longue")
        synced(c)
        c.act("explorer_delete", chemin="/efface.txt")
        synced(c)
        v1 = poll("ancienne version lisible", lambda: old("/doc.txt", b"version 1"), 120)
        c.act("explorer_restore", chemin="/doc.txt", version=v1)
        check(c.get("/doc.txt") == b"version 1", "doc.txt restauré")
        v2 = poll("fichier supprimé présent dans l'historique", lambda: old("/efface.txt", b"a retrouver"), 120)
        c.act("explorer_restore", chemin="/efface.txt", version=v2)
        synced(c)
        c.drop_cache()
        check(c.get("/efface.txt") == b"a retrouver", "efface.txt restauré et relu du réseau")

    @case("DEV-00", "Second appareil ajouté avec la seule phrase : espace repris", needs=["CPT-00"])
    def _():
        c.put("/commun.txt", b"depart")
        synced(c)
        second_device(w, c, d)
        poll("espace lisible sur le second appareil", lambda: d.get("/commun.txt") == b"depart", 120, 3)

    @case("DEV-01", "Second appareil au repos : voit les nouveaux fichiers du premier", needs=["DEV-00"])
    def _():
        c.put("/nouveau.txt", b"depuis 1")
        synced(c)
        poll("visible sur le second appareil", lambda: "nouveau.txt" in d.ls(), 300, 5)

    @case("DEV-02", "Même fichier modifié sur les deux appareils : aucun contenu perdu", needs=["DEV-00"])
    def _():
        d.cut()
        poll("second appareil hors ligne", lambda: d.reachable() is False, 180)
        c.put("/commun.txt", b"modifie sur 1")
        d.put("/commun.txt", b"modifie sur 2, hors ligne")
        synced(c)
        d.plug()
        d.ready(240)
        synced(d, 240)
        got = {d.get("/" + n) for n, e in d.ls().items() if n.startswith("commun") and not e["dossier"]}
        check({b"modifie sur 1", b"modifie sur 2, hors ligne"} <= got, f"les deux contenus existent : {sorted(got)}")

    @case("PUR-01", "Purge sans 2FA : différée, versions gardées, annulable", needs=["VER-01"])
    def _():
        c.act("purge_versions", avant="0")
        ids = poll("purge annoncée et annulable", lambda: find_ids(c.status().get(PENDING)), 60)
        check(versions("/doc.txt"), "versions toujours présentes")
        c.refused("purge_versions", "déjà programmée", avant="0")
        c.act("cancel_pending", id=str(ids[0]))
        poll("plus d'opération en attente", lambda: not find_ids(c.status().get(PENDING)), 60)

    @case("2FA-01", "Activation : mots faux refusés, code faux refusé, vrai code accepté", needs=["CPT-00"])
    def _():
        phrase = c.read("/data/user.seed").decode().strip()
        c.refused("prepare_2fa", "mots faux", _={k: "abandon" for k in proof_words(c, "prepare_2fa", phrase)})
        c.act("prepare_2fa", _=proof_words(c, "prepare_2fa", phrase))
        st["secret"] = find_key(c.status()["sécurité renforcée (2FA)"], "clé à saisir à la main").replace(" ", "")
        c.refused("confirm_2fa", "code faux", code="000000")
        c.act("confirm_2fa", code=fresh_code(st["secret"]))

    @case("2FA-02", "Purge immédiate avec code ; sans code, code faux ou code rejoué : refus", needs=["2FA-01", "VER-01"])
    def _():
        c.refused("purge_versions", "2FA actif, pas de code", avant="0")
        c.refused("purge_versions", "code faux", _={"avant": "0", "code 2FA": "000000"})
        code = fresh_code(st["secret"])
        c.act("purge_versions", _={"avant": "0", "code 2FA": code})
        c.refused("purge_versions", "code déjà utilisé", _={"avant": "0", "code 2FA": code})
        check(not versions("/doc.txt"), "historique purgé")
        check(c.get("/doc.txt") == b"version 1", "version actuelle intacte")

    @case("MAS-01", "Plus de 100 fichiers modifiés d'un coup : synchronisation suspendue puis reprise", needs=["CPT-00"])
    def _():
        c.act("explorer_mkdir", chemin="/masse")
        for i in range(105):
            c.put(f"/masse/{i}.txt", b"original %d" % i, imported=True)
        c.act("sync_now")
        synced(c, 300)
        for i in range(105):
            c.put(f"/masse/{i}.txt", b"chiffre par un pirate %d" % i, imported=True)
        c.act("sync_now")

        def paused():
            return c.status()["santé"]["synchronisation"]["suspendue"]
        poll("synchronisation suspendue", paused, 120)
        c.act("resume_after_mass_change")
        synced(c, 300)
        check(not paused(), "synchronisation reprise")
        check(c.get("/masse/7.txt") == b"chiffre par un pirate 7", "modifications envoyées après l'accord de l'utilisateur")

    @case("ROT-01", "Changement d'identité avec 2FA : nouvel identifiant, fichiers intacts", needs=["2FA-01"])
    def _():
        files = {"/rot.bin": os.urandom(500_000)}
        c.put("/rot.bin", files["/rot.bin"])
        synced(c)
        before, seed = c.user_id, c.read("/data/user.seed")
        c.refused("rotate_identity", "sans confirmation", _={"code 2FA": fresh_code(st["secret"])})
        c.act("rotate_identity", _={"je confirme": True, "code 2FA": fresh_code(st["secret"])})
        poll("phrase remplacée", lambda: c.read("/data/user.seed") != seed, 120)
        st["seul"] = c.running()
        if st["seul"]:
            c.kill()
        c.start()
        c.identity = None
        c.ready(600)
        check(c.user_id != before, "nouvel identifiant")
        c.drop_cache()
        read_back(c, files, "nouvelle identité")
        us = [u["_id"] for u in users(w.host)]
        check(before not in us and c.user_id in us, "Nœud : compte transféré, ancienne identité inconnue")


def find_key(v, k):
    if isinstance(v, dict):
        if k in v:
            return v[k]
        v = list(v.values())
    for x in v if isinstance(v, list) else []:
        r = find_key(x, k)
        if r:
            return r


def find_ids(v):
    """Identifiants des opérations annulables présentées à l'utilisateur."""
    if isinstance(v, dict):
        here = [(v.get("valeurs") or v.get("fixes") or {}).get("id")] if v.get("nom") == "cancel_pending" else []
        return [i for i in here if i is not None] + [i for x in v.values() for i in find_ids(x)]
    return [i for x in v for i in find_ids(x)] if isinstance(v, list) else []
