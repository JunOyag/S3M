---
id: network.decouverte-noeuds
kind: narrative
title: "Découverte de Nœuds par le Connecteur"
section: "§2"
status: draft
verified_by: []
---

# Découverte de Nœuds par le Connecteur

Fonctionnalité ajoutée le 2026-11-30. Pour choisir ou changer de Nœud de
rattachement, le Connecteur propose trois groupes de Nœuds de **son réseau**
([`network.reseaux`](reseaux.md)), tous vérifiés par un `Probe`
([`protocols.echange-blocs`](../04-protocols/echange-blocs.md)) qui indique
s'ils acceptent de nouveaux utilisateurs :

1. **Nœuds du réseau local** : annoncés par mDNS
   ([`network.bootstrap`](bootstrap.md#reseau-local)), configurés ou à
   configurer ;
2. **Nœuds de votre box** : Nœuds qui publient la même adresse IP publique
   que le Connecteur ;
3. **Nœuds proches** : les 20 Nœuds dont l'identifiant est le plus proche de
   `pub_user` (distance XOR de l'annuaire).

Ces recherches s'ajoutent à l'amorçage par la liste de confiance du réseau
([`network.reseaux`](reseaux.md#amorcage)) et à la recherche permanente des
Nœuds à configurer ([`network.bootstrap`](bootstrap.md#reseau-local)).

## Nœuds de votre box {: #meme-ip }

### Index par adresse IP publique

L'annuaire ([`network.dht-directory`](dht-directory.md)) est indexé par
identifiant, pas par adresse. Un Nœud configuré qui publie une adresse
directe publique ([`network.traversee-nat`](traversee-nat.md#annonce) :
adresse paramétrée, sinon box ouverte par UPnP) se déclare **fournisseur**
Kademlia (enregistrement « provider » de libp2p) de la clé :

```
ip_key = SHA-256("s3m/<réseau>/ip-publique/v1" ‖ IP)
```

`IP` est, en texte : l'adresse IPv4 publiée (`203.0.113.9`), ou le
**réseau /64** de l'adresse IPv6 publiée, sous forme canonique
(`2001:db8:1:2::/64`) — derrière une même box, chaque machine a sa propre
adresse IPv6, seul ce préfixe est commun (révision du 2026-12-28). Un Nœud qui
publie les deux se déclare sous les deux clés. Durée de vie de la déclaration : **3 h** ; republication toutes
les heures et dès que l'adresse publiée change. Un Nœud qui ne publie aucune
adresse directe ne se déclare pas, et n'est donc pas trouvé ainsi.

### Adresse IP publique du Connecteur

Demandée à la box par UPnP (lecture de l'adresse externe seule, aucune
ouverture de port) ; à défaut, adresse observée par le Nœud d'amorçage
(Identify). En IPv6 : l'adresse de la machine pour sortir sur Internet, sans
rien demander à la box. La recherche porte sur chaque famille disponible. Une
adresse privée, partagée (CGNAT, 100.64.0.0/10) ou inconnue :
pas de recherche par adresse.

### Vérification

Les déclarations de fournisseur ne sont pas signées. Le Connecteur relit
l'entrée Node ([`network.NodeEntry`](../02-schemas/network/NodeEntry.md),
signée, identité prouvée par la VDF) de chaque Nœud déclaré et ne le garde
que si l'adresse publiée (`ip`, ou l'une des `addrs` directes) est bien
`IP` (en IPv6 : du même /64), puis s'il répond au `Probe`.

### Joindre un Nœud derrière la même box

Toutes les box ne redirigent pas vers le réseau local une connexion
interne adressée à leur propre adresse publique (« NAT loopback »). Ordre
d'essai : adresse locale annoncée par mDNS si le Nœud l'annonce
([`network.bootstrap`](bootstrap.md#reseau-local)), puis adresse publique,
puis adresse via relais public. Aucune adresse locale n'est publiée dans
l'annuaire.

## Nœuds proches {: #proches }

Requête Kademlia des pairs les plus proches de la clé `pub_user` : les
**20** premiers (valeur par défaut de Kademlia). Les Connecteurs sont clients
de l'annuaire et n'y figurent pas : seuls des Nœuds sont renvoyés. Pour une
identité donnée, ce sont toujours les mêmes Nœuds, ce qui répartit les
utilisateurs uniformément sur le réseau.

## Affichage {: #affichage }

Chaque Nœud n'apparaît qu'une fois, sous sa première provenance (réseau
local, puis votre box, puis proche), indiquée dans la colonne « trouvé
par » ; badge « Fermé au rattachement automatique » si le Nœud n'accepte
pas de nouveaux utilisateurs.

- **Assistant de premier lancement**
  ([`deploiement.packaging`](../07-deploiement/packaging.md#barre-des-taches)) :
  dans la liste des Nœuds, à côté des Nœuds à configurer, pour choisir le
  Nœud de rattachement ; réseau local toutes les 30 s, annuaire toutes les
  2 min.
- **Tableau de bord du Connecteur en marche** (page « Mon Nœud », section
  « Nœuds proposés ») : pour « Changer de Nœud », recherche toutes les
  2 min ; son propre Nœud y est marqué « votre Nœud ».
- **Nœud injoignable** : si son Nœud ne répond plus, le Connecteur essaie
  l'adresse locale annoncée par mDNS sous la même identité et la retient
  ([`network.bootstrap`](bootstrap.md#reseau-local)).

## Limites {: #limites }

- L'index révèle quels Nœuds sont derrière quelle adresse IP : ces adresses
  figurent déjà dans les entrées Node publiques. La clé `ip_key` se retrouve
  par essais (espace IPv4 réduit) : elle ne cache rien.
- La recherche par adresse révèle l'adresse IP publique du Connecteur aux
  Nœuds qui traitent la requête.
- Un Nœud de la même box joignable seulement via relais sert lentement les
  fichiers ([`network.traversee-nat`](traversee-nat.md#limites)).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
