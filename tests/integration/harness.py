"""Harnais des tests de bout en bout S3m (boîte noire, exécutables réels).

Tout passe par les surfaces publiques : ligne de commande (`s3m-node init`…),
API locale des tableaux de bord (appelée depuis le conteneur, car elle n'écoute
que l'adresse de bouclage) et, pour les pannes, Docker (pause, kill, coupure du réseau) ou
le disque du conteneur (octets altérés, dossiers supprimés). Aucun module du
projet n'est importé, aucun composant n'est simulé.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parent.parent
COMPOSE = ROOT / "docker-compose.test.yml"
CACHE = ROOT / ".cache"          # identités de test et leur preuve VDF (non versionné)
PROJECT = "s3m-e2e"
NET = f"{PROJECT}_p2p-test"
HOSTS = ["node-host", "node-host-2"]
PARTNERS = [f"partner-{i:02d}" for i in range(1, 15)]
NODES = HOSTS + PARTNERS
CONNECTORS = ["connector", "connector-2", "connector-3"]
K, PARITY = 4, 12
BLOCK = 65536
ENV = {**os.environ, "MSYS_NO_PATHCONV": "1"}


class Failure(AssertionError):
    pass


def check(cond, msg):
    """Invariant : message affiché dans le rapport, qu'il tienne ou non."""
    if not cond:
        raise Failure(msg)
    log(f"      ✓ {msg}")


def log(msg):
    print(msg, flush=True)


def sh(*args, input=None, timeout=120, ok=(0,)):
    p = subprocess.run(args, input=input, capture_output=True, timeout=timeout, env=ENV)
    if ok is not None and p.returncode not in ok:
        raise RuntimeError(f"{' '.join(args)[:200]} → {p.returncode}\n"
                           f"{p.stdout.decode(errors='replace')[-800:]}{p.stderr.decode(errors='replace')[-800:]}")
    return p


def compose(*args, overlay=None, **kw):
    files = ["-f", str(COMPOSE)] + (["-f", str(ROOT / overlay)] if overlay else [])
    return sh("docker", "compose", "-p", PROJECT, *files, *args, timeout=kw.pop("timeout", 300), **kw)


def poll(what, fn, timeout, every=2.0):
    """Attend une condition observable (jamais un `sleep` aveugle). Un délai
    dépassé est un échec qui rapporte la dernière valeur observée."""
    t0, last = time.time(), None
    while True:
        try:
            last = fn()
            if last:
                log(f"      ✓ {what} ({time.time() - t0:.0f} s)")
                return last
        except (RuntimeError, ApiError, KeyError, subprocess.TimeoutExpired) as e:
            last = e
        if time.time() - t0 > timeout:
            raise Failure(f"délai dépassé ({timeout} s) : {what} — dernier état : {str(last)[:600]}")
        time.sleep(every)


class ApiError(Exception):
    """Refus explicite de l'API locale."""


def totp(secret_b32, at=None, step=30):
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    d = hmac.new(key, struct.pack(">Q", int((at or time.time()) // step)), hashlib.sha1).digest()
    o = d[-1] & 15
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7fffffff) % 10 ** 6:06d}"


def _catalog():
    """Clé → texte français. L'API transmet des clés (`⟦label.x⟧`) que le
    tableau de bord traduit : le harnais fait de même, avec le même catalogue."""
    out = {}
    src = (REPO / "impl/protocol/src/i18n_catalog.rs").read_text(encoding="utf-8")
    for line in src.split("pub static ENGLISH")[0].splitlines():
        m = re.match(r'\s*\((".*"), "([^"]+)"\),$', line)
        if m:
            # Chaîne Rust : mêmes échappements que JSON, sauf \u{…} et \'.
            t = re.sub(r"[\\]u\{([0-9a-fA-F]+)\}", lambda u: json.dumps(chr(int(u[1], 16)))[1:-1], m[1])
            t = t.replace(chr(92) + "'", "'")
            out.setdefault(m[2], json.loads(t, strict=False))
    return out


CATALOG = _catalog()


def fr(v):
    if isinstance(v, dict):
        return {k: fr(x) for k, x in v.items()}
    if isinstance(v, list):
        return [fr(x) for x in v]
    if not isinstance(v, str) or "⟦" not in v:
        return v

    # Textes imbriqués : les paramètres (JSON) peuvent contenir d'autres clés,
    # donc on apparie les crochets et on décode de l'extérieur vers l'intérieur.
    out, i = "", 0
    while i < len(v):
        if v[i] != "⟦":
            out, i = out + v[i], i + 1
            continue
        depth, j = 1, i + 1
        while j < len(v) and depth:
            depth += {"⟦": 1, "⟧": -1}.get(v[j], 0)
            j += 1
        key, _, params = v[i + 1:j - 1].partition("|")
        t, i = CATALOG.get(key, key), j
        for n, x in (json.loads(params) if params else {}).items():
            t = t.replace("{%s}" % n, str(fr(x)))
        out += t
    return out


class Box:
    """Un conteneur : processus, disque, réseau."""

    def __init__(self, name, api_port):
        self.name, self.c, self.port = name, f"{PROJECT}-{name}", api_port
        self.token = None
        self.stack = "v4"        # "v4", "v6" ou "dual" (docker-compose.ipv6.yml)

    # — processus et pannes —
    def ex(self, *cmd, root=False, **kw):
        a = ["docker", "exec", "-i"] + (["-u", "0"] if root else []) + [self.c, *cmd]
        return sh(*a, **kw)

    def sh(self, script, root=True, **kw):
        return self.ex("sh", "-c", script, root=root, **kw).stdout.decode(errors="replace")

    def write(self, path, data):
        if isinstance(data, str):
            data = data.encode()
        self.ex("sh", "-c", f"cat > '{path}'", input=data)

    def read(self, path):
        return self.ex("cat", path).stdout

    def go(self, cmd):
        # Écrit d'un coup (renommage) : le conteneur guette ce fichier.
        self.write("/data/go.tmp", cmd)
        self.ex("mv", "/data/go.tmp", "/data/go", ok=(0, 137))

    def kill(self):
        sh("docker", "kill", "-s", "KILL", self.c)

    def stop(self):
        sh("docker", "stop", self.c)

    def start(self):
        sh("docker", "start", self.c)
        self.token = None

    def pause(self):
        sh("docker", "pause", self.c)

    def unpause(self):
        sh("docker", "unpause", self.c)

    def cut(self):
        sh("docker", "network", "disconnect", NET, self.c)

    def plug(self):
        sh("docker", "network", "connect", "--ip", self.ip, NET, self.c)

    def running(self):
        return sh("docker", "inspect", "-f", "{{.State.Running}}", self.c).stdout.strip() == b"true"

    @property
    def ip(self):
        if self.name in NODES:
            return f"203.0.113.{10 + NODES.index(self.name)}"
        return f"203.0.113.{100 + CONNECTORS.index(self.name)}"

    @property
    def ip6(self):
        return "2001:db8:53::" + self.ip.rsplit(".", 1)[1]

    def out(self):
        return self.read("/data/out.log").decode(errors="replace")

    # — API locale —
    def _token(self):
        if not self.token:
            m = re.findall(r"Dashboard: http://localhost:(\d+)/#token=([0-9a-zA-Z_-]+)", self.out())
            if not m:
                raise RuntimeError(f"{self.name} : tableau de bord pas encore ouvert")
            self.port, self.token = int(m[-1][0]), m[-1][1]
        return self.token

    def http(self, method, path, body=None, headers=None, token=True, timeout=60):
        """(code HTTP, corps) — sans interprétation : sert aussi aux tests de sécurité."""
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = f"Bearer {self._token()}"
        h.update(headers or {})
        a = ["curl", "-s", "-m", str(timeout), "-X", method, "-w", "\n%{http_code}"]
        for k, v in h.items():
            a += ["-H", f"{k}: {v}"]
        data = None
        if body is not None:
            a += ["--data-binary", "@-"]
            data = json.dumps(body).encode() if not isinstance(body, bytes) else body
        p = self.ex(*a, f"http://localhost:{self.port}{path}", input=data, timeout=timeout + 20, ok=None)
        if p.returncode:
            self.token = None
            raise RuntimeError(f"{self.name} : API injoignable (curl {p.returncode})")
        text, code = p.stdout.decode(errors="replace").rsplit("\n", 1)
        return int(code), text

    def status(self):
        code, t = self.http("GET", "/api/status")
        if code != 200:
            self.token = None
            raise RuntimeError(f"{self.name} : /api/status → {code} {t[:200]}")
        return fr(json.loads(t))

    def act(self, name, timeout=60, **body):
        body = body.pop("_", None) or body
        code, t = self.http("POST", f"/api/action/{name}", body, timeout=timeout)
        try:
            v = fr(json.loads(t))
        except ValueError:
            v = {"erreur": fr(t)}
        if code != 200 or (isinstance(v, dict) and (v.get("erreur") or v.get("error") or v.get("ok") is False)):
            raise ApiError(f"{name} → {code} {fr(t)[:400]}")
        return v

    def refused(self, name, why, **body):
        """L'action DOIT être refusée proprement (pas 200, pas de plantage)."""
        try:
            r = self.act(name, **body)
        except ApiError as e:
            log(f"      ✓ refusé comme attendu — {why} : {str(e)[:160]}")
            return str(e)
        raise Failure(f"{name} accepté alors qu'il devait être refusé ({why}) : {str(r)[:300]}")


class Node(Box):
    def __init__(self, name):
        super().__init__(name, 8765)

    data = "/data/data/testnet"
    volume = "/data/data/volume1/testnet"
    node_id = peer = None

    def provision(self, bootstrap=(), identity=None, config=None, cmd=None):
        """`identity` : nom d'une identité du cache (le sien par défaut)."""
        self.ex("s3m-node", "--net", "testnet", "init", "/data", "--identite")
        idn = CACHE / (identity or self.name)
        if (idn / "seed").exists():
            self.write("/data/node.seed", (idn / "seed").read_bytes())
            self.sh(f"mkdir -p {self.data}", root=False)
            self.write(f"{self.data}/vdf_proof.bin", (idn / "vdf_proof.bin").read_bytes())
        c = json.loads(self.read("/data/node.json"))
        # L'IPv6 n'est jamais déclarée : le Nœud doit la faire vérifier.
        c.update(public_ip=None if self.stack == "v6" else self.ip, trusted_bootstrap=False, upnp=False,
                 mdns=False, bootstrap=list(bootstrap))
        # Délais raccourcis par les réglages documentés du Nœud ; seuils,
        # k, coef et confirmations gardent leurs valeurs normales.
        c["dispersal"].update(idle_timeout_s=10, publish_interval_s=60, grace_s=60)
        c["partnering"].update(discovery_period_s=30, probe_period_s=30, partner_probe_s=15)
        c["partner_policy"].update(subnet_limit=0, filler=False)
        c["attach"].update(enabled=True, quota_bytes=256 << 20, max_users=4, budget_bytes=1 << 30)
        c["volumes"][0]["max_capacity_bytes"] = 100 << 30
        for k, v in (config or {}).items():
            if isinstance(v, dict) and isinstance(c.get(k), dict):
                c[k].update(v)
            else:
                c[k] = v
        self.write("/data/node.json", json.dumps(c, ensure_ascii=False, indent=1))
        self.go(cmd or "s3m-node --net testnet /data/node.json")

    def provision_restore(self, bootstrap, seed):
        """Machine neuve, seule la phrase de récupération est reprise : ni
        preuve VDF, ni état, ni marqueur « identité neuve »."""
        self.write("/data/node.seed", seed)
        self.ex("s3m-node", "--net", "testnet", "init", "/data", ok=None)
        c = json.loads(self.read("/data/node.json"))
        c.update(public_ip=self.ip, trusted_bootstrap=False, upnp=False, mdns=False, bootstrap=list(bootstrap))
        # `grace_s` garde sa valeur normale (1 h) : il commande ici l'effacement
        # chez les partenaires des fragments jugés orphelins.
        c["dispersal"].update(idle_timeout_s=10, publish_interval_s=60)
        c["partnering"].update(discovery_period_s=30, probe_period_s=30, partner_probe_s=15)
        c["partner_policy"].update(subnet_limit=0, filler=False)
        c["volumes"][0]["max_capacity_bytes"] = 100 << 30
        self.write("/data/node.json", json.dumps(c, ensure_ascii=False, indent=1))
        self.go("s3m-node --net testnet /data/node.json")

    def identify(self):
        i = self.status()["identité"]
        self.node_id, self.peer = i["node_id"], i["peer_id"]
        return self.addr

    @property
    def addr(self):
        return self.addr6 if self.stack == "v6" else f"/ip4/{self.ip}/tcp/4001/p2p/{self.peer}"

    @property
    def addr6(self):
        return f"/ip6/{self.ip6}/tcp/4001/p2p/{self.peer}"

    def save_identity(self):
        d = CACHE / self.name
        if not (d / "seed").exists():
            d.mkdir(parents=True, exist_ok=True)
            (d / "vdf_proof.bin").write_bytes(self.read(f"{self.data}/vdf_proof.bin"))
            (d / "seed").write_bytes(self.read("/data/node.seed"))

    def sql(self, q):
        """Lecture seule de la base du stockage (observation, jamais d'écriture)."""
        code = ("import sqlite3,json,sys;c=sqlite3.connect('file:%s/store.sqlite?mode=ro',uri=True);"
                "print(json.dumps([[x.hex() if isinstance(x,bytes) else x for x in r] for r in c.execute(sys.argv[1])]))" % self.data)
        return json.loads(self.ex("python3", "-c", code, q).stdout)

    def blocks(self, owner_type, owner=None):
        """{hash: (conteneur, slot, fichier)} des blocs physiquement rangés."""
        w = f" AND lower(hex(c.owner_id))='{owner}'" if owner else ""
        rows = self.sql("SELECT l.block_hash,l.slot_index,lower(hex(c.owner_id)),c.sequence_number "
                        "FROM block_locations l JOIN containers c ON c.container_id=l.container_id "
                        f"WHERE c.owner_type={owner_type}{w}")
        return {r[0]: (r[2], r[1], r[3]) for r in rows}


class Connector(Box):
    def __init__(self, name):
        super().__init__(name, 8766)

    data = "/data/data/testnet"
    user_id = None

    def provision(self, node, identity=None, seed=None, bootstrap=None, config=None, proof=True):
        self.ex("s3m-connector", "--net", "testnet", "init", "/data")
        idn = CACHE / f"user-{identity}" if identity else None
        self.identity = identity
        if seed:
            self.write("/data/user.seed", seed)
        elif idn and (idn / "seed").exists():
            self.write("/data/user.seed", (idn / "seed").read_bytes())
            if proof:
                self.sh(f"mkdir -p {self.data}", root=False)
                for f in ("vdf_proof.bin", "vdf_proof.id"):
                    if (idn / f).exists():
                        self.write(f"{self.data}/{f}", (idn / f).read_bytes())
        c = json.loads(self.read("/data/connector.json"))
        c["node"].update(addr=node.addr, node_id=node.node_id)
        c["dht_bootstrap"] = bootstrap or [node.addr]
        c["watch_interval_s"] = 5
        for k, v in (config or {}).items():
            c[k] = {**c[k], **v} if isinstance(v, dict) and isinstance(c.get(k), dict) else v
        self.write("/data/connector.json", json.dumps(c, ensure_ascii=False, indent=1))
        self.go("s3m-connector --net testnet /data/connector.json")

    def ready(self, timeout=420):
        """Rattaché : le Nœud annonce quota et occupation (RootState)."""
        poll(f"{self.name} rattaché à son Nœud",
             lambda: isinstance(self.status().get("espace"), dict) and self.reachable() is True, timeout)
        self.user_id = self.status()["utilisateur"]["user_id"]
        if self.identity and not (CACHE / f"user-{self.identity}" / "seed").exists():
            d = CACHE / f"user-{self.identity}"
            if b"ok" in self.ex("sh", "-c", f"test -f {self.data}/vdf_proof.bin && echo ok", ok=None).stdout:
                d.mkdir(parents=True, exist_ok=True)
                (d / "vdf_proof.bin").write_bytes(self.read(f"{self.data}/vdf_proof.bin"))
                if b"ok" in self.ex("sh", "-c", f"test -f {self.data}/vdf_proof.id && echo ok", ok=None).stdout:
                    (d / "vdf_proof.id").write_bytes(self.read(f"{self.data}/vdf_proof.id"))
                (d / "seed").write_bytes(self.read("/data/user.seed"))
        return self

    def reachable(self):
        return self.status()["nœud rattaché"]["joignable"]

    # — fichiers (mêmes appels que la page Explorateur) —
    def put(self, path, data, chunk=512 * 1024, imported=False):
        """`imported` : comme l'import d'un dossier, sans synchroniser à chaque fichier."""
        off = 0
        while True:
            part = data[off:off + chunk]
            last = off + len(part) >= len(data)
            self.act("explorer_write", _={"chemin": path, "offset": off, "données": part.hex(), "fin": last,
                                          "import": imported})
            off += len(part)
            if last:
                return hashlib.sha256(data).hexdigest()

    def get(self, path, version="", timeout=90):
        out = b""
        while True:
            r = self.act("explorer_read", timeout=timeout, _={"chemin": path, "offset": len(out), "version": version})
            out += bytes.fromhex(r["données"])
            if r["fin"]:
                return out

    def ls(self, path="/", version=""):
        return {e["nom"]: e for e in self.act("explorer_list", chemin=path, version=version)["entrées"]}

    def pending(self):
        return self.status()["lecteur"]

    def space(self):
        return self.status()["espace"]

    def drop_cache(self):
        """Oblige la prochaine lecture à passer par le réseau."""
        return self.act("clear_cache")


class World:
    """Une pile neuve par scénario : aucun état ne passe de l'un à l'autre."""

    def __init__(self, overlay=None, stack=None):
        self.overlay = overlay
        self.nodes = {n: Node(n) for n in NODES}
        self.conns = {c: Connector(c) for c in CONNECTORS}
        self.host, self.host2 = self.nodes["node-host"], self.nodes["node-host-2"]
        self.partners = [self.nodes[p] for p in PARTNERS]
        self.c1, self.c2, self.c3 = self.conns.values()
        self.state = {}
        for b in [*self.nodes.values(), *self.conns.values()]:
            b.stack = (stack or {}).get(b.name, "dual" if overlay else "v4")

    def up(self, nodes=None, config=None):
        self.down()
        compose("up", "-d", overlay=self.overlay)
        self.check_isolation()
        if self.overlay:
            self.routes()
        names = NODES if nodes is None else nodes
        if not names:
            return self
        boot = self.nodes["partner-01"]
        cfg = config or {}
        boot.provision(config=cfg.get("partner-01"))
        poll("Nœud d'amorçage démarré", boot.identify, 400)
        others = [self.nodes[n] for n in names if n != "partner-01"]
        boots = [boot.addr] if boot.stack == "v4" else [boot.addr, boot.addr6]
        with ThreadPoolExecutor(8) as ex:
            list(ex.map(lambda n: n.provision(boots, config=cfg.get(n.name)), others))
            list(ex.map(lambda n: poll(f"{n.name} démarré", n.identify, 400), others))
        self.active = [boot] + others
        poll("preuves d'identité (VDF) prêtes", lambda: all(
            b"ok" in n.ex("sh", "-c", f"test -s {n.data}/vdf_proof.bin && echo ok", ok=None).stdout for n in self.active), 900, 5)
        for n in self.active:
            n.save_identity()
        return self

    def routes(self):
        """Un réseau `internal` n'a pas de route par défaut : S3m croirait la
        machine hors ligne. Route posée sur l'interface même, sans passerelle :
        le réseau reste isolé, seules les familles présentes se voient."""
        for b in [*self.nodes.values(), *self.conns.values()]:
            for fam, there in (("-4", b.stack != "v6"), ("-6", b.stack != "v4")):
                if there:
                    b.sh(f"ip {fam} route replace default dev "
                         f"$(ip -o {fam} addr show scope global | awk '{{print $2; exit}}')")

    def check_isolation(self):
        for net in [NET] + ([f"{PROJECT}_p2p-v6"] if self.overlay else []):
            r = sh("docker", "network", "inspect", "-f", "{{.Internal}}", net).stdout.strip()
            if r != b"true":
                raise RuntimeError(f"réseau de test {net} non isolé : arrêt")

    def partnered(self, node, n=PARITY, timeout=300):
        poll(f"{node.name} a au moins {n} partenaires",
             lambda: len(active_partners(node)) >= n, timeout, 5)

    def down(self):
        compose("down", "-v", "--remove-orphans", "-t", "1", overlay=self.overlay)

    def dump(self, dest):
        """Journaux et derniers états, gardés en cas d'échec."""
        dest.mkdir(parents=True, exist_ok=True)
        for b in [*self.nodes.values(), *self.conns.values()]:
            try:
                if not b.running():
                    sh("docker", "cp", f"{b.c}:/data/out.log", str(dest / f"{b.name}.log"), ok=None)
                    continue
                for f, p in (("log", "/data/out.log"), ("journal", f"{b.data}/journal.log")):
                    r = b.ex("cat", p, ok=None)
                    if r.returncode == 0:
                        (dest / f"{b.name}.{f}").write_bytes(r.stdout)
                if b.name in ("node-host", "node-host-2", *CONNECTORS) and b"Dashboard" in b.read("/data/out.log"):
                    (dest / f"{b.name}.status.json").write_text(
                        json.dumps(b.status(), ensure_ascii=False, indent=1), encoding="utf-8")
            except Exception as e:  # la collecte ne masque jamais l'échec d'origine
                (dest / f"{b.name}.err").write_text(str(e), encoding="utf-8")


def active_partners(node):
    return [p for p in node.status()["partenaires"] if p.get("état") == "partenaire"]


# Contrôles rapprochés par les réglages documentés (`upkeep`) : seuils et
# règles de décision restent ceux de la production.
FAST_UPKEEP = {"upkeep": {"challenges_per_cycle": 64, "analysis_period_s": 60,
                          "available_window_s": 120, "scrub_period_s": 60}}
NO_SCRUB = {"upkeep": {"challenges_per_cycle": 64, "analysis_period_s": 60,
                       "available_window_s": 120, "scrub_period_s": 86400}}


def dispersed(node):
    d = node.status()["dispersion"]["utilisateurs"]
    return d.get("blocs en attente") == 0 and d.get("stripes", 0) > 0 and d.get("à republier") == 0


def users(node):
    v = node.status()["utilisateurs rattachés"]
    return v["_contenu"] if isinstance(v, dict) else v


def grep_disk(box, marker):
    """Fichiers de /data contenant `marker` ; les conteneurs (4 Gio creux) sont
    lus dans leurs seules zones allouées."""
    code = '''
import os, sys
m = sys.argv[1].encode()
for d, _, fs in os.walk("/data"):
    for f in fs:
        p = os.path.join(d, f)
        try:
            fd = os.open(p, os.O_RDONLY)
        except OSError:
            continue
        n, o, hit = os.fstat(fd).st_size, 0, False
        while o < n and not hit:
            try:
                o = os.lseek(fd, o, os.SEEK_DATA)
            except OSError:
                break
            end, tail = os.lseek(fd, o, os.SEEK_HOLE), b""
            while o < end and not hit:
                x = os.pread(fd, min(1 << 20, end - o), o)
                o, hit, tail = o + len(x), m in tail + x, x[-len(m):]
        os.close(fd)
        if hit:
            print(p)
'''
    return box.ex("python3", "-c", code, marker, root=True).stdout.decode().split()


def checks(node):
    return node.status()["contrôles et réparation"]


def synced(c, timeout=120):
    poll(f"{c.name} : modifications envoyées au Nœud",
         lambda: c.status()["lecteur"].get("modifications en attente") in (0, None, False)
         and not c.status()["lecteur"].get("erreur de synchronisation"), timeout)


def settle(w, c, identity, files, node=None, timeout=420):
    """Point de départ des scénarios de panne : réseau partenaire, Utilisateur
    rattaché, fichiers écrits, dispersés et annoncés dans l'annuaire."""
    node = node or w.host
    w.partnered(node)
    c.provision(node, identity=identity)
    c.ready()
    for p, d in files.items():
        c.put(p, d)
    synced(c)
    poll("fichiers dispersés et annuaire publié", lambda: dispersed(node), timeout, 5)


def read_back(c, files, msg):
    for p, d in files.items():
        check(c.get(p, timeout=300) == d, f"{msg} : {p} ({len(d)} octets) identique")


def slots(node, owner_type, owner=None):
    """Emplacements physiques : [(fichier, décalage, hash)]."""
    return [(f"{node.volume}/blocks/{owner_type}/{o}/container-{seq}.bin", 8192 + slot * BLOCK, h)
            for h, (o, slot, seq) in node.blocks(owner_type, owner).items()]


def corrupt(node, where):
    """Inverse 16 octets au milieu de chaque bloc : dégradation du disque."""
    code = ("import sys,json\n"
            "for f,o,_ in json.load(sys.stdin):\n"
            "  with open(f,'r+b') as h:\n"
            "    h.seek(o+3000); b=h.read(16); h.seek(o+3000); h.write(bytes(x^255 for x in b))\n")
    node.ex("python3", "-c", code, input=json.dumps(where).encode(), root=True)


def intact(node, owner_type, owner=None):
    """Blocs réellement présents : contenu relu sur le disque, hash recalculé."""
    code = '''
import hashlib, json, sys
ok = []
for f, o, h in json.load(sys.stdin):
    try:
        with open(f, "rb") as x:
            x.seek(o)
            if hashlib.sha256(x.read(65536)).hexdigest() == h:
                ok.append(h)
    except OSError:
        pass
print(json.dumps(ok))
'''
    return set(json.loads(node.ex("python3", "-c", code, input=json.dumps(slots(node, owner_type, owner)).encode()).stdout))


def holders(w, owner):
    """{hash de fragment intact: {noms des partenaires qui le gardent sur disque}}."""
    out = {}
    for n in w.nodes.values():
        if n.node_id and n.node_id != owner.node_id and n.running():
            for h in intact(n, 1, owner.node_id):
                out.setdefault(h, set()).add(n.name)
    return out


def expected_fragments(node):
    d = node.status()["dispersion"]["utilisateurs"]
    return PARITY * (d["stripes"] + d["stripes d'index"])


def find_form(v, name):
    """Formulaire `name` présenté par le tableau de bord, où qu'il soit."""
    if isinstance(v, dict):
        if v.get("nom") == name and "champs" in v:
            return v
        v = list(v.values())
    for x in v if isinstance(v, list) else []:
        r = find_form(x, name)
        if r:
            return r


def proof_words(box, action, phrase):
    """Réponses aux 4 mots de la phrase demandés avant une action sensible :
    comme la page, ouvre la grille (`phrase_challenge`), qui tire les positions."""
    check(find_form(box.status(), action).get("preuve_phrase"), f"{action} : mots de la phrase demandés")
    words = phrase.split()
    return {f"mot {p}": words[p - 1] for p in box.act("phrase_challenge")["données"]["positions"]}


_USED = set()


def fresh_code(secret):
    """Code TOTP jamais employé (un code ne sert qu'une fois)."""
    while (secret, totp(secret)) in _USED:
        time.sleep(1)
    _USED.add((secret, totp(secret)))
    return totp(secret)


def enable_node_2fa(node, seed):
    """Active le 2FA du Nœud ; rend un générateur de codes neufs."""
    node.act("show_totp", _=proof_words(node, "show_totp", seed))
    secret = node.status()["2FA du nœud"]["_contenu"]["clé 2FA"]
    node.refused("enable_node_2fa", "code faux", code="000000" if totp(secret) != "000000" else "111111")
    node.act("enable_node_2fa", code=fresh_code(secret))
    return lambda: fresh_code(secret)


def second_device(w, c, box, node=None):
    """Même identité sur un autre poste : seule la phrase est reprise."""
    salt = json.loads(c.read("/data/connector.json"))["node"]["salt"]
    box.provision(node or w.host, seed=c.read("/data/user.seed"), config={"node": {"salt": salt}})
    return box.ready()
