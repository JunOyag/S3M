"""IPv6 seule, double pile, et IPv4 seule face à IPv6 seule (par un relais)."""
import os

from harness import active_partners, check, dispersed, poll, read_back, settle, synced

SPEC_REF = "network.traversee-nat#ipv6"
EXPECTED = ("Un Nœud publie son IPv6 une fois qu'un autre s'y est connecté ; un Nœud et un Connecteur sans "
            "IPv4 fonctionnent ; une machine sans IPv6 les joint par un relais qui a les deux familles.")
OVERLAY = "docker-compose.ipv6.yml"
STACK = {"node-host": "v6", "partner-13": "v6", "connector": "v6",
         "node-host-2": "v4", "partner-14": "v4", "connector-2": "v4"}


def nat(node):
    return node.status()["traversée de NAT"]


def run(w, case):
    files = {"/a.bin": os.urandom(3 << 20), "/b.txt": b"en IPv6"}

    @case("V6-00", "Adresse IPv6 publiée après vérification par un autre Nœud")
    def _():
        for n in (w.partners[1], w.host):
            poll(f"{n.name} ({n.stack}) joignable en IPv6", lambda: nat(n).get("IPv6") == "joignable en IPv6", 300, 5)

    @case("V6-01", "Machine sans IPv6 : le Nœud démarre et reste en IPv4")
    def _():
        check(nat(w.host2).get("IPv6") != "joignable en IPv6", f"IPv6 : {nat(w.host2).get('IPv6')}")
        poll("partenaires trouvés en IPv4", lambda: active_partners(w.host2), 300, 5)

    @case("V6-02", "Nœud et Connecteur sans IPv4 : fichiers écrits, dispersés, relus")
    def _():
        check(b"203.0.113." not in w.host.ex("cat", "/proc/net/fib_trie").stdout, "node-host n'a aucune adresse IPv4 du réseau")
        settle(w, w.c1, "alice", files)
        w.c1.drop_cache()
        read_back(w.c1, files, "IPv6 seule")

    @case("V6-03", "Connecteur sans IPv6 vers un Nœud sans IPv4 : par un relais", needs=["V6-02"])
    def _():
        circuits = poll("adresse de relais en IPv4 annoncée", lambda: [
            a for a in str(nat(w.host).get("adresses via relais")).replace("'", " ").replace(",", " ").split()
            if a.startswith("/ip4/") and "/p2p-circuit" in a], 300, 5)
        w.c2.provision(w.host, identity="bob", bootstrap=[w.partners[0].addr],
                       config={"node": {"addr": circuits[0]}})
        w.c2.ready()
        w.c2.put("/r.txt", b"par le relais")
        synced(w.c2)
        w.c2.drop_cache()
        check(w.c2.get("/r.txt") == b"par le relais", "relu à travers le relais")

    @case("V6-04", "Nœud IPv6 gelé : lecture chez les partenaires, en IPv6", needs=["V6-02"])
    def _():
        poll("dispersion à jour", lambda: dispersed(w.host), 300, 5)
        w.c1.drop_cache()
        w.host.pause()
        poll("Connecteur : Nœud vu injoignable", lambda: w.c1.reachable() is False, 180)
        poll("lecture possible par les partenaires", lambda: w.c1.get("/a.bin") == files["/a.bin"], 240, 5)
        w.host.unpause()
