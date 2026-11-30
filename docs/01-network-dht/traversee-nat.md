---
id: network.traversee-nat
kind: narrative
title: "Traversée de NAT"
section: "§2"
status: draft
verified_by: []
---

# Traversée de NAT

Fonctionnalité ajoutée le 2026-11-20 (reportée par
[`network.bootstrap`](bootstrap.md)). Un Nœud installé derrière une box
domestique ou un pare-feu reste joignable par ses partenaires et ses
Connecteurs. Tous les mécanismes sont ceux de `libp2p` ; aucun serveur
STUN/TURN dédié n'est requis.

## Un seul point d'accès réseau par Nœud

La DHT ([`network.dht-directory`](dht-directory.md)) et l'échange de blocs
([`protocols.echange-blocs`](../04-protocols/echange-blocs.md)) partagent
une seule pile libp2p (même identité `pub_node`, mêmes ports ; prologue
Noise et protocoles propres au réseau, [`network.reseaux`](reseaux.md#couches)) : TCP et
**QUIC** (UDP, même numéro de port), Noise, Yamux.

## Quatre mécanismes, du moins au plus coûteux

1. **UPnP / IGD** : le Nœud demande à la box la redirection de son port
   (TCP et UDP). Désactivé dans la configuration initiale d'un Nœud à
   configurer, activé automatiquement dès que son identité est fixée
   (arbitrage du 2026-11-30, voir [`deploiement.appairage-admin`](../07-deploiement/appairage-admin.md#temporaire)),
   désactivable ensuite (`upnp: false`). La
   recherche de la box part de l'adresse locale de la route par défaut
   (sinon, sur une machine à plusieurs cartes réseau — WSL, Hyper-V, VPN —
   elle peut sortir par une carte virtuelle et rester sans réponse) ; bail
   d'une heure renouvelé, nouvel essai toutes les 5 minutes en cas d'échec.
2. **Détection de joignabilité** (AutoNAT, Identify) : les pairs renvoient
   l'adresse publique observée et testent un rappel ; le Nœud se sait
   *public* ou *derrière un NAT*. Les adresses confirmées deviennent ses
   adresses externes ; elles servent au diagnostic et à la carte, mais ne
   sont **pas publiées** (voir [Annonce des adresses](#annonce)).
3. **Relais** (circuit relay v2) : un Nœud derrière un NAT réserve une place
   chez au plus **2** Nœuds publics, de préférence ses partenaires, et
   annonce l'adresse `…/p2p/<relais>/p2p-circuit/p2p/<lui>`. Tout Nœud
   public assure ce service avec des limites prudentes : 16 réservations,
   10 min et 16 MiB par circuit (réglables). Le relais sert surtout à
   amorcer le point 4 ; un partenaire joint uniquement par relais est lent et
   son score de vitesse le reflète
   ([`protocols.partenariat-automatique`](../04-protocols/partenariat-automatique.md)).
4. **Perçage de NAT** (DCUtR) : deux pairs reliés par un relais tentent une
   connexion directe simultanée, en QUIC de préférence ; en cas de succès,
   le relais n'est plus utilisé.

## Annonce des adresses {: #annonce }

Règles révisées le 2026-11-30. L'entrée DHT Node
([`network.NodeEntry`](../02-schemas/network/NodeEntry.md)) porte
`ip`/`port` (adresse TCP directe) et, champ additif `addrs`, la liste des
multiaddrs joignables. Un Nœud **configuré** (identité fixée) y publie :

1. **adresse directe** : l'adresse et le port publics paramétrés
   (`public_ip`, `public_port`, à défaut le port d'écoute) ; à défaut,
   l'adresse publique de la box avec le port ouvert par UPnP, si
   l'ouverture UPnP est active et a réussi. Chacune en TCP puis en QUIC
   (même port) ;
2. **adresses via relais**, uniquement chez des relais d'adresse publique.

Si l'ouverture UPnP n'est pas active et qu'aucune adresse publique n'est
paramétrée, aucune adresse directe n'est publiée. Les adresses observées par
les pairs (AutoNAT, Identify), les adresses d'écoute et celles des Nœuds
d'amorçage ([`network.bootstrap`](bootstrap.md#amorcage-noeud)) ne le sont
jamais.

**Jamais d'adresse de réseau local dans la DHT** : une adresse privée,
de boucle locale, de lien local ou partagée (CGNAT, 100.64.0.0/10) est
écartée partout, y compris un `public_ip` mal renseigné (ignoré : l'adresse
ouverte par UPnP le remplace s'il y en a une). L'entrée Node est publiée même sans aucune adresse (pointeur de
snapshot, clé d'annonce) : le Nœud n'est alors joignable que par les pairs
qui le connaissent déjà. Un Nœud à configurer (identité temporaire) ne publie
rien ([`deploiement.appairage-admin`](../07-deploiement/appairage-admin.md#temporaire)).
L'annonce mDNS d'un Nœud ([`network.bootstrap`](bootstrap.md#reseau-local))
reste confinée au réseau local : elle ne publie rien dans l'annuaire. Un
Nœud qui publie une adresse directe s'y déclare aussi par son adresse IP
publique ([`network.decouverte-noeuds`](decouverte-noeuds.md#meme-ip)).

Les pairs, la recherche de partenaires, la restauration et le Connecteur
essaient les adresses dans l'ordre publié.

## Connecteur

Le Connecteur n'accepte toujours aucune connexion entrante ; il sait joindre
un Nœud par QUIC, par relais et par perçage. Si son Nœud ne répond plus à
l'adresse configurée et qu'une DHT est configurée, il relit l'entrée Node et
essaie les adresses publiées.

## Limites

Deux Nœuds derrière des NAT symétriques, sans aucun Nœud public dans le
réseau, ne peuvent pas se joindre : il faut au moins un Nœud public (le
Nœud d'amorçage, par exemple).

Un relais ouvre au plus 16 circuits à la fois (4 par pair), et au plus 30
circuits d'affilée par pair source, puis un toutes les 4 s (limites par
défaut de libp2p). Un circuit coupé (volume ou durée atteints) fait
échouer la requête en cours, reprise au prochain essai, sans manquement
pour le partenaire. Sans perçage réussi, le débit soutenu via un relais
plafonne donc vers 4 MiB/s par pair (16 MiB toutes les 4 s).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
