"""Cycle de vie des fichiers, limites, confidentialité et dispersion réelle."""
import os

from harness import BLOCK, K, PARITY, check, dispersed, grep_disk, poll, users

SPEC_REF = "protocols.decoupage, ecriture-mutation, dispersion-transactionnelle, redondance-dispersion ; deploiement.packaging (Explorateur)"
EXPECTED = ("Écritures relues à l'octet près depuis le réseau, refus propres, rien en clair sur les disques, "
            "12 fragments de parité chez 12 partenaires distincts, quota tenu.")
MARK = b"MARQUEUR-EN-CLAIR-S3M-E2E-" * 40


def run(w, case):
    c = w.c1
    files = {}

    @case("FIC-00", "Rattachement automatique d'un nouvel utilisateur (identité VDF incluse)")
    def _():
        w.partnered(w.host)
        c.provision(w.host, identity="alice")
        c.ready()
        s = c.space()
        # Depuis 53d5fe9 (2026-12-11) : paire (octets, blocs de 64 Kio).
        total = s["total (octets, blocs)"][0]
        check(total == 256 << 20, f"quota annoncé par le Nœud : {total} octets (256 Mio)")

    def synced():
        poll("modifications envoyées au Nœud", lambda: c.status()["lecteur"].get("modifications en attente") in (0, False, None), 120)

    @case("FIC-01", "Écriture puis relecture depuis le réseau, aux tailles limites", needs=["FIC-00"])
    def _():
        for n in (0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 4 * BLOCK, 5 * BLOCK + 17, 3 << 20):
            files[f"/t{n}.bin"] = os.urandom(n)
        files["/accentué é 日本 ' \".txt"] = MARK
        for p, d in files.items():
            c.put(p, d)
        synced()
        c.drop_cache()
        for p, d in files.items():
            check(c.get(p) == d, f"{p} ({len(d)} octets) relu à l'identique, cache vidé")

    @case("FIC-02", "Remplacement, dossier, déplacement, suppression", needs=["FIC-01"])
    def _():
        c.put("/t1.bin", b"nouveau contenu plus long")
        files["/t1.bin"] = b"nouveau contenu plus long"
        c.act("explorer_mkdir", chemin="/dossier")
        c.act("explorer_move", de="/t65536.bin", vers="/dossier/deplace.bin")
        files["/dossier/deplace.bin"] = files.pop("/t65536.bin")
        c.act("explorer_delete", chemin="/t65537.bin")
        files.pop("/t65537.bin")
        synced()
        c.drop_cache()
        check("t65537.bin" not in c.ls(), "fichier supprimé absent de la liste")
        check("t65536.bin" not in c.ls() and "deplace.bin" in c.ls("/dossier"), "fichier déplacé, une seule fois")
        for p in ("/t1.bin", "/dossier/deplace.bin"):
            check(c.get(p) == files[p], f"{p} intact")

    @case("FIC-03", "Entrées invalides refusées proprement", needs=["FIC-00"])
    def _():
        c.act("explorer_mkdir", chemin="/existe")
        c.refused("explorer_mkdir", "dossier déjà présent", chemin="/existe")
        c.refused("explorer_mkdir", "parent absent", chemin="/absent/sous")
        c.refused("explorer_read", "fichier absent", chemin="/absent.bin", offset=0)
        c.refused("explorer_delete", "élément absent", chemin="/absent.bin")
        c.refused("explorer_write", "contenu non hexadécimal", _={"chemin": "/x", "offset": 0, "données": "zz", "fin": True})
        c.refused("explorer_write", "écriture sur un dossier", _={"chemin": "/existe", "offset": 0, "données": "00", "fin": True})
        c.refused("explorer_move", "dossier dans lui-même", de="/existe", vers="/existe/a")
        c.refused("explorer_write", "dossier des partages en lecture seule", _={"chemin": "/.shared/x", "offset": 0, "données": "00", "fin": True})
        c.refused("explorer_list", "version inconnue", chemin="/", version="00" * 32)
        c.refused("explorer_color", "couleur invalide", chemin="/existe", couleur="rouge;}")
        c.refused("action_inexistante", "action inconnue")
        check("x" not in c.ls(), "aucun fichier fantôme laissé par un refus")

    @case("FIC-04", "Dispersion : 12 parités chez 12 partenaires distincts, vérifiées sur leurs disques", needs=["FIC-01"])
    def _():
        poll("plus aucun bloc en attente de dispersion", lambda: dispersed(w.host), 400, 5)
        holders, total = {}, 0
        for p in w.partners + [w.host2]:
            for h in p.blocks(1, w.host.node_id) or {}:
                holders.setdefault(h, set()).add(p.name)
                total += 1
        boxes = {n for s in holders.values() for n in s}
        check(total > 0, f"{total} fragments trouvés sur les disques des partenaires")
        check(len(boxes) >= PARITY, f"{len(boxes)} partenaires distincts en détiennent (≥ {PARITY})")
        check(all(len(s) == 1 for s in holders.values()), "aucun fragment en double chez deux partenaires")
        check(total % PARITY == 0, f"{total} = {total // PARITY} groupes complets de {PARITY} parités (k = {K})")

    @case("FIC-05", "Aucun contenu en clair sur les disques du Nœud et des partenaires", needs=["FIC-01"])
    def _():
        w.host.write("/data/temoin", MARK)
        check(grep_disk(w.host, "MARQUEUR-EN-CLAIR-S3M-E2E") == ["/data/temoin"], "témoin : la recherche trouve le marqueur posé exprès, et rien d'autre")
        w.host.sh("rm /data/temoin")
        for n in [w.host2] + w.partners:
            check(not grep_disk(n, "MARQUEUR-EN-CLAIR-S3M-E2E"), f"{n.name} : marqueur introuvable en clair")

    @case("FIC-09", "Occupation facturée conforme à la taille des fichiers (aucun bloc orphelin)", needs=["FIC-01"])
    def _():
        before = c.space()["utilisé (octets, blocs)"][0] // BLOCK
        for i in range(3):
            files[f"/plein-{i}.bin"] = os.urandom(3 << 20)
            c.put(f"/plein-{i}.bin", files[f"/plein-{i}.bin"])
        synced()
        c.act("sync_now")
        poll("occupation relue", lambda: c.space()["utilisé (octets, blocs)"][0] // BLOCK > before, 60)
        grown = c.space()["utilisé (octets, blocs)"][0] // BLOCK - before
        # 9 Mio = 144 blocs, plus un bloc entamé par fichier et les réécritures du dossier.
        check(grown <= 144 + 3 + 12, f"9 Mio écrits : {grown} blocs décomptés du quota (au plus 159 attendus)")

    @case("FIC-06", "Quota : dépassement refusé, espace rendu utilisable après suppression", needs=["FIC-02"])
    def _():
        used = c.space()["utilisé (octets, blocs)"][0]
        check(used > 0, f"occupation annoncée : {used} octets")
        w.host.act("set_quota", user_id=c.user_id, quota_bytes=used + (2 << 20))
        c.act("sync_now")
        poll("nouveau quota vu par le Connecteur", lambda: c.space()["total (octets, blocs)"][0] == used + (2 << 20), 120)
        try:
            c.put("/trop-gros.bin", os.urandom(8 << 20))
        except Exception as e:
            check("quota" in str(e).lower() or "espace" in str(e).lower(), f"refus explicite : {str(e)[:160]}")
        else:
            poll("dépassement signalé à l'utilisateur", lambda: c.status()["lecteur"].get("erreur de synchronisation"), 120)
        u = next(x for x in users(w.host) if x["_id"] == c.user_id)
        check(u["utilisé (octets)"] <= u["quota (octets)"], f"le Nœud n'a jamais dépassé : {u['utilisé (octets)']} ≤ {u['quota (octets)']}")
        check(c.get("/t1.bin") == files["/t1.bin"], "fichiers existants toujours lisibles")
        if "trop-gros.bin" in c.ls():
            c.act("explorer_delete", chemin="/trop-gros.bin")
        w.host.act("set_quota", user_id=c.user_id, quota_bytes=256 << 20)
        c.put("/apres.bin", b"ok" * 1000)
        files["/apres.bin"] = b"ok" * 1000
        synced()
        poll("plus d'erreur de synchronisation", lambda: not c.status()["lecteur"].get("erreur de synchronisation"), 120)

    @case("FIC-07", "Redémarrage du Connecteur : rien de perdu", needs=["FIC-01"])
    def _():
        c.kill()
        c.start()
        c.ready(180)
        c.drop_cache()
        for p, d in files.items():
            check(c.get(p) == d, f"{p} intact")

    @case("FIC-08", "Second appareil (même phrase) : tout l'espace est relu à l'identique", needs=["FIC-01"])
    def _():
        w.c2.provision(w.host, seed=c.read("/data/user.seed"), config={
            "node": {"salt": __import__("json").loads(c.read("/data/connector.json"))["node"].get("salt", "")}})
        w.c2.ready()
        for p, d in files.items():
            check(w.c2.get(p) == d, f"{p} intact sur le second appareil")

