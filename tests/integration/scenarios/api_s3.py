"""API compatible S3 : vraies sauvegardes de rclone et de restic."""
import re

from harness import PROJECT, check, dispersed, poll, settle, synced
from harness import sh as docker

SPEC_REF = "protocols.api-s3"
EXPECTED = ("rclone et restic sauvegardent dans /S3 par l'API locale, relisent à l'identique, y compris Nœud gelé "
            "et cache vidé ; sans clé valable, rien n'est accessible ; depuis une autre machine, seulement une fois "
            "l'API ouverte, en HTTPS et avec une clé ; ouverte au réseau local, elle refuse les adresses publiques.")
# Volumes modestes : un partenaire récent n'accepte que peu de données.
PORT = 8780


def run(w, case):
    st = {}

    def sh(script, ok=0):
        """Commande dans le conteneur du Connecteur, avec la clé d'accès."""
        env = (f"export HOME=/tmp RCLONE_CONFIG_S_TYPE=s3 RCLONE_CONFIG_S_PROVIDER=Other RCLONE_CONFIG_S_REGION=us-east-1 "
               f"RCLONE_CONFIG_S_ENDPOINT=http://localhost:{PORT} RCLONE_CONFIG_S_ACCESS_KEY_ID={st['id']} "
               f"RCLONE_CONFIG_S_SECRET_ACCESS_KEY={st['secret']} AWS_ACCESS_KEY_ID={st['id']} AWS_SECRET_ACCESS_KEY={st['secret']} "
               f"RESTIC_PASSWORD=essai RESTIC_REPOSITORY=s3:http://localhost:{PORT}/restic; ")
        r = w.c1.ex("sh", "-c", env + script + " 2>&1", ok=None, timeout=600)
        out = r.stdout.decode(errors="replace")
        check((r.returncode == 0) == (ok == 0), f"{script[:90]} → code {r.returncode}" + ("" if (r.returncode == 0) == (ok == 0) else f" : {out[-600:]}"))
        return out

    @case("S3-00", "API désactivée par défaut, activée, clé créée, inaccessible d'une autre machine")
    def _():
        settle(w, w.c1, "alice", {"/prive.txt": b"hors de /S3"})
        curl = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5"]
        code = lambda box, host: box.ex(*curl, f"http://{host}:{PORT}/", ok=None).stdout.decode()
        check(code(w.c1, "localhost") == "000", "désactivée : personne n'écoute")
        w.c1.act("s3_enable", port=PORT)
        check(code(w.c1, "localhost") == "403", "requête anonyme refusée")
        check(code(w.host, w.c1.ip) == "000", "injoignable depuis une autre machine")
        t = w.c1.act("s3_add_key", _={"nom de la clé": "essai"})["révéler"]["à copier"]
        st["id"], st["secret"] = re.search(r"access_key_id = (\S+)", t)[1], re.search(r"secret_access_key = (\S+)", t)[1]
        check(st["secret"] not in str(w.c1.status()), "secret absent de l'état affiché")

    @case("S3-01", "rclone : copie de 300 fichiers et d'un gros fichier en plusieurs parties, vérifiée", needs=["S3-00"])
    def _():
        sh("mkdir -p /tmp/src/sous && cd /tmp/src && for i in $(seq 1 300); do head -c $((i*37)) /dev/urandom > \"sous/fichier é $i.bin\"; done; "
           "head -c 12000000 /dev/urandom > gros.bin")
        sh("rclone mkdir s:photos && rclone copy /tmp/src s:photos --s3-upload-cutoff 8M --s3-chunk-size 5M --transfers 8")
        out = sh("rclone check /tmp/src s:photos --download")
        check("0 differences" in out, "contenus identiques")
        out = sh("rclone copy /tmp/src s:photos -v --stats-one-line")
        check("Copied" not in out, "seconde copie : rien à renvoyer (dates gardées)")
        check(len(w.c1.ls("/S3/photos/sous")) == 300, "fichiers visibles dans l'espace")
        out = sh("rclone lsf s:")
        check("prive" not in out and "photos/" in out, "le reste de l'espace n'est pas présenté")

    @case("S3-02", "restic : dépôt, deux sauvegardes, contrôle, restauration", needs=["S3-00"])
    def _():
        sh("mkdir -p /tmp/r && head -c 6000000 /dev/urandom > /tmp/r/a.bin && echo un > /tmp/r/b.txt")
        sh("restic init && restic backup /tmp/r")
        sh("echo deux >> /tmp/r/b.txt && restic backup /tmp/r")
        sh("restic check --read-data")
        sh("rm -rf /tmp/out && restic restore latest --target /tmp/out && diff -r /tmp/r /tmp/out/tmp/r")

    @case("S3-03", "Nœud gelé, cache vidé : restauration depuis les partenaires, sauvegarde gardée en attente", needs=["S3-02"])
    def _():
        synced(w.c1, 600)
        poll("dispersion terminée", lambda: dispersed(w.host), 420, 5)
        poll("Connecteur informé de la dispersion",
             lambda: w.c1.status()["blocs pas encore dispersés"]["blocs pas encore protégés par le réseau"] == 0, 400, 5)
        w.c1.drop_cache()
        w.host.pause()
        poll("Connecteur : Nœud vu injoignable", lambda: w.c1.reachable() is False, 180)
        sh("rm -rf /tmp/out /tmp/.cache/restic && restic restore latest --no-lock --target /tmp/out && diff -r /tmp/r /tmp/out/tmp/r")
        sh("echo trois >> /tmp/r/b.txt && restic backup /tmp/r")
        w.host.unpause()
        w.c1.ready(300)
        synced(w.c1, 600)
        w.c1.drop_cache()
        sh("restic check --read-data")

    def reach(wan, far):
        scope = lambda v, a="": w.c1.act("s3_scope", _={"portée": v, "adresse publique": a})
        env = (f"export HOME=/tmp RCLONE_CONFIG_S_TYPE=s3 RCLONE_CONFIG_S_PROVIDER=Other RCLONE_CONFIG_S_REGION=us-east-1 "
               f"RCLONE_CONFIG_S_ENDPOINT=https://{far} RCLONE_CONFIG_S_ACCESS_KEY_ID={st['id']} RCLONE_CA_CERT=/tmp/s3m.pem "
               f"RCLONE_CONFIG_S_SECRET_ACCESS_KEY={st['secret']} AWS_ACCESS_KEY_ID={st['id']} AWS_SECRET_ACCESS_KEY={st['secret']} "
               f"RESTIC_PASSWORD=essai RESTIC_REPOSITORY=s3:https://{far}/loin; ")

        def there(script, ok=True):
            r = w.host.ex("sh", "-c", env + "{ " + script + "\n} 2>&1", ok=None, timeout=300)
            out = r.stdout.decode(errors="replace")
            good = (r.returncode == 0) == ok
            check(good, f"autre machine : {script[:80]} → code {r.returncode}" + ("" if good else f" : {out[-600:]}"))
            return out

        code = lambda url, *o: w.host.ex("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "5", *o, url, ok=None).stdout.decode()
        check(code(f"https://{far}/", "-k") == "000", "éteint : injoignable")
        scope("reseau")
        check(code(f"https://{far}/", "-k") == "403", "réseau local : joignable, clé exigée")
        check(code(f"https://{wan}/", "-k") == "000" and code(f"http://{wan}/") == "000", "réseau local : adresse publique refusée, sans réponse")
        pem = w.c1.act("s3_certificate")["révéler"]["à copier"]
        check("PRIVATE" not in pem, "certificat public seulement")
        there(f"cat > /tmp/s3m.pem <<'FIN'\n{pem}\nFIN\n")
        check(code(f"http://{far}/") == "400", "HTTP simple refusé")
        check(code(f"https://{far}/") == "000", "sans le certificat : le client refuse")
        check(code(f"https://{far}/", "--cacert", "/tmp/s3m.pem") == "403", "HTTPS sans clé : refusé")
        there("rm -rf /tmp/d /tmp/o && mkdir -p /tmp/d && head -c 3000000 /dev/urandom > /tmp/d/a.bin")
        there("R='restic --cacert /tmp/s3m.pem'; $R init && $R backup /tmp/d && $R check --read-data && $R restore latest --target /tmp/o && diff -r /tmp/d /tmp/o/tmp/d")
        there("rclone mkdir s:distant && rclone copy /tmp/d s:distant && rclone check /tmp/d s:distant --download")
        sh("rclone lsf s:distant")
        # Internet : adresse publique portée par le certificat (jointe ici par détour).
        public = "198.51.100.7"
        via = ["--cacert", "/tmp/s3m.pem", "--connect-to", f"{public}:{PORT}:{far}"]
        check(code(f"https://{public}:{PORT}/", *via) == "000", "réseau local : certificat sans adresse publique")
        scope("internet", public)
        check(code(f"https://{public}:{PORT}/", *via) == "403", "Internet : certificat valable pour l'adresse publique, clé exigée")
        check(f"https://{public}:{PORT}" in str(w.c1.status()), "adresse publique affichée")
        check("a.bin" in there(f"rclone lsf s:distant --s3-endpoint https://{wan}"), "Internet : lecture depuis une adresse publique")
        scope("ordinateur")
        check(code(f"https://{far}/", "-k") == "000" and code(f"https://{wan}/", "-k") == "000", "refermé : injoignable")
        there("rclone lsf s: --retries 1 --low-level-retries 1 --contimeout 5s", ok=False)
        sh("rclone purge s:distant && rclone purge s:loin")

    @case("S3-05", "Portée : réseau local sans Internet, puis Internet, puis refermée ; restic et rclone en HTTPS", needs=["S3-02"])
    def _():
        # Le banc donne des adresses publiques à ses machines (`wan`) ; un
        # second réseau, privé, tient lieu de réseau local (`far`).
        wan, net, lan = f"{w.c1.ip}:{PORT}", f"{PROJECT}-s3-lan", "10.77.5.10"
        clean = lambda: docker("docker", "network", "rm", "-f", net, ok=None)
        clean()
        docker("docker", "network", "create", "--internal", "--subnet", "10.77.5.0/24", net)
        try:
            docker("docker", "network", "connect", "--ip", lan, net, w.c1.c)
            docker("docker", "network", "connect", "--ip", "10.77.5.11", net, w.host.c)
            reach(wan, f"{lan}:{PORT}")
        finally:
            for box in (w.c1, w.host):
                docker("docker", "network", "disconnect", "-f", net, box.c, ok=None)
            clean()

    @case("S3-06", "Bucket posé sur un dossier : lecture seule, puis écriture, dossier renommé, bucket retiré", needs=["S3-01"])
    def _():
        rights = lambda r: w.c1.act("s3_key_rights", _={"clé": st["id"], "bucket « docs »": r})
        once = "--retries 1 --low-level-retries 1"
        w.c1.act("explorer_mkdir", chemin="/Projets")
        w.c1.act("explorer_mkdir", chemin="/Projets/Docs")
        w.c1.act("s3_link", _={"chemin": "/Projets/Docs", "nom du bucket": "docs", "clé": "", "droit": "lecture"})
        check("docs/" not in sh("rclone lsf s:"), "sans droit : bucket absent de la liste")
        sh(f"rclone lsf s:docs {once}", ok=1)
        rights("lecture")
        check("docs/" in sh("rclone lsf s:"), "lecture : bucket listé")
        sh(f"rclone copy /tmp/r s:docs {once}", ok=1)
        check(not w.c1.ls("/Projets/Docs"), "lecture seule : rien d'écrit")
        rights("ecriture")
        sh("rclone copy /tmp/r s:docs && rclone check /tmp/r s:docs --download")
        check(len(w.c1.ls("/Projets/Docs")) == 2, "fichiers écrits dans le dossier choisi")
        w.c1.act("explorer_move", de="/Projets", vers="/Archives")
        sh("rclone check /tmp/r s:docs --download")
        w.c1.act("s3_unlink", bucket="docs")
        sh(f"rclone lsf s:docs {once}", ok=1)
        check(len(w.c1.ls("/Archives/Docs")) == 2, "bucket retiré : fichiers en place")

    @case("S3-04", "Nettoyage restic, puis clé révoquée : plus aucun accès", needs=["S3-03"])
    def _():
        sh("restic forget --keep-last 1 --prune && restic check")
        sh("rclone purge s:photos")
        check("photos" not in w.c1.ls("/S3"), "bucket supprimé de l'espace")
        w.c1.act("s3_remove_key", _={"clé": st["id"]})
        sh("rclone lsf s: --retries 1 --low-level-retries 1", ok=1)
        w.c1.act("s3_disable")
