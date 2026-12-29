"""Plusieurs utilisateurs sur deux Nœuds : contacts, partages, messages, alerte de compromission."""
import os
import time

from harness import ApiError, check, enable_node_2fa, poll, synced

SPEC_REF = "protocols.partage, canal-noeud ; deploiement.contacts, pseudos ; securite.incidents-compromissions"
EXPECTED = ("Partages lus par leurs seuls destinataires, y compris d'un autre Nœud, et coupés au retrait ; messages "
            "dans les deux sens ; alerte de compromission signée reçue par les utilisateurs.")
NODES = ["partner-01", "node-host", "node-host-2", "partner-02", "partner-03"]


def run(w, case):
    a, b, e = w.c1, w.c2, w.c3
    data, secret = os.urandom(900_000), os.urandom(900_000)
    LINK = "lien ou invitation"

    @case("ECH-00", "Alice et Eve sur un Nœud, Bob sur un autre")
    def _():
        a.provision(w.host, identity="alice")
        b.provision(w.host2, identity="bob")
        e.provision(w.host, identity="eve")
        for c in (a, b, e):
            c.ready(600)
        a.act("explorer_mkdir", chemin="/projet")
        a.put("/projet/plan.bin", data)
        a.put("/projet/jamais-lu.bin", secret)
        a.put("/prive.txt", b"jamais partage")
        synced(a)

    @case("CNT-01", "Contacts : ajout, doublon, identifiant invalide, export, import, suppression", needs=["ECH-00"])
    def _():
        code = b.act("copy_my_id")["révéler"]["à copier"]
        check(code.startswith("S3MC1:"), "code de contact de Bob")
        a.refused("add_contact", "code de contact tronqué", pseudo="Bob", identifiant=code[:-20])
        a.act("add_contact", pseudo="Bob", identifiant=b.user_id)
        a.refused("create_share", "code de Bob pas encore reçu", _={"élément": "/projet", "destinataire": "Bob", "expiration (jours)": ""})
        a.act("add_contact", pseudo="", identifiant=code)
        a.refused("add_contact", "identifiant invalide", pseudo="X", identifiant="pas-un-identifiant")
        a.refused("add_contact", "pseudo déjà pris", pseudo="Bob", identifiant=e.user_id)
        exp = a.act("export_contacts")["télécharger"]["contenu"]
        check(b.user_id in exp and code in exp, "export : identifiant et code de Bob présents")
        e.act("import_contacts", contacts=exp)
        check(b.user_id in str(e.status()["contacts"]), "import : Bob retrouvé chez Eve")
        e.refused("import_contacts", "fichier invalide", contacts="{pas du json")
        e.act("delete_contact", identifiant=b.user_id)
        check(b.user_id not in str(e.status()["contacts"]), "suppression effective")

    def share(element, dest=""):
        r = a.act("create_share", _={"élément": element, "destinataire": dest, "expiration (jours)": ""})
        return r["révéler"]["à copier"]

    @case("PAR-01", "Dossier partagé avec Bob (autre Nœud) : lu à l'identique, en lecture seule", needs=["CNT-01"])
    def _():
        w.state["inv"] = share("/projet", "Bob")
        b.act("add_received", _={LINK: w.state["inv"]})
        d = w.state["d"] = poll("partage visible chez Bob", lambda: next(iter(b.ls("/.shared")), None), 240, 5)
        poll("contenu partagé lu à l'identique", lambda: b.get(f"/.shared/{d}/plan.bin") == data, 180, 5)
        b.refused("explorer_delete", "partage reçu en lecture seule", chemin=f"/.shared/{d}/plan.bin")
        check(set(b.ls(f"/.shared/{d}")) == {"plan.bin", "jamais-lu.bin"}, "rien d'autre que le dossier partagé n'est visible")

    @case("PAR-02", "Invitation nominative inutilisable par Eve ; texte altéré refusé", needs=["PAR-01"])
    def _():
        t = w.state["inv"]
        e.refused("add_received", "invitation destinée à Bob", _={LINK: t})
        i = len(t) // 2
        b.refused("add_received", "invitation altérée", _={LINK: t[:i] + ("A" if t[i] != "A" else "B") + t[i + 1:]})
        b.refused("add_received", "déjà ajoutée", _={LINK: t})
        a.refused("create_share", "élément absent", _={"élément": "/absent", "destinataire": ""})

    @case("PAR-03", "Lien public lu par Eve", needs=["ECH-00"])
    def _():
        e.act("add_received", _={LINK: share("/projet/plan.bin")})
        poll("fichier visible chez Eve", lambda: "plan.bin" in e.ls("/.shared"), 240, 5)
        poll("contenu identique", lambda: e.get("/.shared/plan.bin") == data, 120, 5)

    @case("PAR-04", "Retrait du partage : Bob ne peut plus rien lire", needs=["PAR-01"])
    def _():
        g = a.act("explorer_shares", chemin="/projet")["partages"][0]
        a.act("revoke_share", id=g["id"])
        poll("retrait confirmé chez Alice", lambda: [x for x in a.status()["partages donnés"]
                                                     if x["élément"] == "/projet" and x["état"] == "retiré"], 240, 5)
        # Ce que Bob a déjà téléchargé lui reste (partage.md#retrait) : on lit un
        # fichier du dossier qu'il n'a jamais ouvert.
        served = 0

        def cut():
            nonlocal served
            try:
                served += b.get(f"/.shared/{w.state['d']}/jamais-lu.bin", timeout=200) == secret
            except ApiError as x:
                return str(x)  # refus explicite ; une API muette serait une autre erreur
        t0 = time.time()
        why = poll("lecture refusée à Bob", cut, 400, 5)
        check(served == 0, f"aucune lecture servie après le retrait (servies : {served}) ; réponse en {time.time() - t0:.0f} s : {why[:140]}")
        a.act("delete_share", id=g["id"])

    @case("MSG-01", "Messages dans les deux sens, par utilisateur et à tous ; vide et surnombre refusés", needs=["ECH-00"])
    def _():
        a.act("send_node_message", message="bonjour <b>noeud</b> é")
        poll("message reçu par le Nœud, balises inertes comprises",
             lambda: "bonjour <b>noeud</b> é" in str(w.host.status()["messages des utilisateurs"]), 60)
        w.host.act("send_user_message", utilisateur=a.user_id, message="reponse pour alice")
        w.host.act("send_message", message="annonce a tous")
        poll("Alice reçoit les deux", lambda: all(
            t in str(a.status()["messages du nœud"]) for t in ("reponse pour alice", "annonce a tous")), 180)
        poll("Eve reçoit l'annonce", lambda: "annonce a tous" in str(e.status()["messages du nœud"]), 180)
        check("reponse pour alice" not in str(e.status()["messages du nœud"]), "Eve ne voit pas la réponse adressée à Alice")
        a.refused("send_node_message", "message vide", message="  ")
        for i in range(9):
            a.act("send_node_message", message=f"n{i}")
        a.refused("send_node_message", "11e message du jour", message="de trop")

    @case("ALR-01", "Alerte de compromission : phrase fausse refusée, vraie alerte reçue et acquittée", needs=["ECH-00"])
    def _():
        phrase = w.host.act("create_announce_key")["révéler"]["24 mots"]
        check(len(phrase.split()) == 24, "phrase d'annonce de 24 mots")
        # Entrée Node relue par le Connecteur toutes les 10 minutes.
        poll("clé d'annonce retenue par Alice", lambda: a.status()["clé d'annonce du nœud"], 800, 5)
        seed = w.host.read("/data/node.seed").decode().strip()
        code = enable_node_2fa(w.host, seed)
        w.host.refused("send_alert", "phrase du Nœud au lieu de la phrase d'annonce", _={
            "phrase d'annonce": seed, "message": "faux", "code 2FA": code()})
        w.host.act("send_alert", _={"phrase d'annonce": phrase, "message": "noeud compromis",
                                    "nœud de remplacement": w.host2.node_id, "code 2FA": code()})
        poll("alerte affichée chez Alice", lambda: "noeud compromis" in str(a.status()["alerte du nœud"]), 240, 5)
        check(w.host2.node_id in str(a.status()["alerte du nœud"]), "Nœud de remplacement indiqué")
        a.act("acknowledge_alert")
