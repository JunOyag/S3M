"""Sécurité de l'API locale, ligne de commande, premier démarrage, séparation des réseaux."""
import json
import time

from harness import Failure, check, poll

SPEC_REF = "deploiement.packaging (API locale, ligne de commande) ; deploiement.appairage-admin ; network.reseaux"
EXPECTED = ("API réservée à la machine et au jeton ; erreurs d'usage explicites avec un code de sortie non nul ; "
            "assistant de premier démarrage ; réseaux mainnet et testnet étanches.")
NODES = ["partner-01", "node-host"]


def run(w, case):
    n, c = w.host, w.c1

    @case("API-00", "Connecteur rattaché")
    def _():
        c.provision(n, identity="alice")
        c.ready(600)

    for box, label in ((n, "Nœud"), (c, "Connecteur")):
        k = label[0]

        @case(f"API-{k}1", f"{label} : sans jeton, jeton faux, hôte ou origine étrangers refusés", needs=["API-00"])
        def _(box=box):
            for what, kw in {
                "sans jeton": dict(token=False),
                "jeton faux": dict(token=False, headers={"Authorization": "Bearer " + "0" * 64}),
                "hôte étranger (DNS rebinding)": dict(headers={"Host": "pirate.example"}),
                "origine étrangère": dict(headers={"Origin": "http://pirate.example"}),
            }.items():
                for m, p, b in (("GET", "/api/status", None), ("POST", "/api/action/fs_browse", {})):
                    code, _t = box.http(m, p, b, **kw)
                    check(code in (400, 401, 403), f"{m} {p} {what} → {code}")

        @case(f"API-{k}2", f"{label} : entrées malformées, sans plantage", needs=["API-00"])
        def _(box=box):
            for body in (b"{", b"[]", b"null", b"\xff\xfe", b'{"a":' * 3000):
                code, _t = box.http("POST", "/api/action/fs_browse", body)
                check(code < 500, f"corps {body[:12]!r} → {code}")
            for p in ("/../../etc/passwd", "/..%2f..%2fetc%2fpasswd", "/inexistant"):
                a = box.ex("curl", "-s", "--path-as-is", "-w", "\n%{http_code}",
                           f"http://localhost:{box.port}{p}").stdout.decode(errors="replace")
                check("root:" not in a, f"{p} → {a.splitlines()[-1]}, rien lu hors du tableau de bord")
            check(box.status(), "service toujours vivant")

        @case(f"API-{k}3", f"{label} : API injoignable depuis le réseau", needs=["API-00"])
        def _(box=box):
            other = c if box is n else n
            r = other.ex("curl", "-s", "-m", "5", f"http://{box.ip}:{box.port}/api/status", ok=None)
            check(r.returncode != 0, f"connexion depuis {other.name} refusée (curl {r.returncode})")

    @case("CLI-01", "Erreurs d'usage : message et code de sortie non nul")
    def _():
        for cmd in ("s3m-node", "s3m-node --net lune /data", "s3m-node /absent.json", "s3m-node /data",
                    "s3m-connector /absent.json", "s3m-connector /data"):
            r = w.c3.ex("sh", "-c", f"timeout 20 {cmd}", ok=None)
            t = (r.stdout + r.stderr).decode(errors="replace").strip()
            check(r.returncode not in (0, 124) and t, f"`{cmd}` → {r.returncode} : {t.splitlines()[-1][:110]}")

        # Sans argument : ce n'est plus une erreur, l'assistant est servi
        # (`deploiement.packaging#ligne-de-commande`).
        r = w.c3.ex("sh", "-c", "timeout 20 s3m-connector", ok=None)
        t = (r.stdout + r.stderr).decode(errors="replace")
        check(r.returncode == 124 and "http://" in t and "ssh -L" in t,
              f"`s3m-connector` seul : assistant servi, adresse et commande ssh affichées (sortie {r.returncode})")

    @case("CLI-02", "`init` n'écrase jamais une identité existante")
    def _():
        for cmd, f, opt in (("s3m-connector", "user.seed", ""), ("s3m-node", "node.seed", "--identite")):
            w.c3.ex("sh", "-c", f"mkdir -p /data/i-{cmd} && {cmd} init /data/i-{cmd} {opt}")
            before = w.c3.read(f"/data/i-{cmd}/{f}")
            r = w.c3.ex("sh", "-c", f"{cmd} init /data/i-{cmd} {opt}", ok=None)
            check(w.c3.read(f"/data/i-{cmd}/{f}") == before, f"{cmd} : phrase intacte après un second init (sortie {r.returncode})")

    @case("CLI-03", "Phrase de récupération écrite par `init` lisible du seul propriétaire", needs=["CLI-02"])
    def _():
        modes = {f: w.c3.sh(f"stat -c %a {f}").strip() for f in ("/data/i-s3m-node/node.seed", "/data/i-s3m-connector/user.seed")}
        check(all(m.endswith("00") for m in modes.values()), f"droits des phrases de récupération : {modes}")

    @case("PRE-01", "Premier démarrage : assistant, phrase invalide refusée, identité créée puis confirmée")
    def _():
        x = w.nodes["partner-02"]
        x.ex("s3m-node", "--net", "testnet", "init", "/data")
        cfg = json.loads(x.read("/data/node.json"))
        cfg.update(public_ip=x.ip, trusted_bootstrap=False, upnp=False, mdns=False, bootstrap=[w.nodes["partner-01"].addr])
        x.write("/data/node.json", json.dumps(cfg))
        x.go("s3m-node --net testnet /data/node.json")
        poll("assistant affiché", lambda: x.status(), 60)
        x.refused("existing_identity", "phrase invalide", _={"phrase de récupération": "un deux trois"})
        x.act("new_identity")
        x.act("confirm")

        def up():
            x.token = None
            return x.status().get("identité", {}).get("node_id")
        poll("Nœud démarré avec sa nouvelle identité", up, 400, 5)

    @case("RES-01", "Réseaux étanches : un Nœud mainnet ne devient pas partenaire du testnet")
    def _():
        x = w.nodes["partner-03"]
        x.provision([w.nodes["partner-01"].addr], cmd="s3m-node --net mainnet /data/node.json")
        nid = poll("Nœud mainnet démarré", lambda: x.status()["identité"]["node_id"], 400, 5)
        poll("témoin : les deux Nœuds testnet sont bien partenaires", lambda: n.status()["partenaires"], 180, 5)
        # Absence à constater : observée pendant trois périodes de découverte (30 s).
        t0 = time.time()
        while time.time() - t0 < 100:
            if nid in str(n.status()["partenaires"]) or x.status()["partenaires"]:
                raise Failure("partenariat entre mainnet et testnet")
            time.sleep(10)
        check(True, "aucun partenariat entre les deux réseaux en 100 s")
