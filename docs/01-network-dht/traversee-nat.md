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
**QUIC** (UDP, même numéro de port), Noise, Yamux. L'écoute est double :
IPv4 et IPv6 ([ci-dessous](#ipv6)).

## IPv6 {: #ipv6 }

Ajout du 2026-12-28. Une machine qui dispose des deux familles d'adresses
utilise les deux, sans réglage.

**Écoute.** Une adresse d'écoute « toutes interfaces » en IPv4
(`/ip4/0.0.0.0/tcp/<port>`) est doublée de son équivalent IPv6
(`/ip6/::/tcp/<port>`, même port, TCP et QUIC). Une adresse choisie par
l'opérateur est respectée telle quelle. Une machine sans IPv6 démarre
normalement ; `ipv6: false` désactive l'écoute IPv6
([`deploiement.configuration-noeud`](../07-deploiement/configuration-noeud.md)).

**Adresse retenue.** Une adresse IPv6 est propre à la machine : aucune box ne
la traduit. Le Nœud retient ses adresses publiques stables ; une adresse
temporaire (extensions de confidentialité) ne sert qu'à défaut d'adresse
stable. Une adresse périmée par le système n'est jamais retenue.

**Vérification avant publication**{: #verification-ipv6 }. Une box filtre
souvent les connexions IPv6 entrantes : avoir une adresse ne suffit pas à être
joignable. Chaque adresse retenue (TCP, puis QUIC) n'est publiée qu'après
qu'un autre Nœud s'y est réellement connecté :

- le Nœud demande à un pair connecté qui a lui-même une adresse IPv6 publique
  de se connecter à une de ses adresses : protocole
  `/s3m/<réseau>/joignable/1`, requête `{ "addr": "<multiaddr>" }`, réponse
  `{ "result": "ok" | "failed" | "refused" }` ;
- le demandeur ne retient un `ok` que s'il a vu arriver la connexion IPv6 de
  ce pair ;
- le pair refuse toute adresse qui n'est pas IPv6 publique, directe, avec un
  port d'au moins 1024 ; il ne juge l'adresse joignable que si la connexion prouve l'identité
  du demandeur. Au plus un essai par minute et par demandeur, et 30 par minute
  en tout ; un essai dure au plus 10 s ;
- premier essai dès qu'un pair convient ; après un échec, nouvel essai au bout
  de 10 minutes ; une adresse confirmée est revérifiée toutes les heures, et
  retirée après **deux** échecs de suite. Un refus ou un pair muet ne prouve
  rien et ne compte pas.

L'opérateur peut aussi déclarer son adresse (`public_ip6`) : elle est publiée
sans vérification, avec le port d'écoute (aucune traduction de port en IPv6),
et remplace alors les adresses détectées.

**Changement de préfixe.** L'adresse disparue de la machine est retirée
aussitôt ; la nouvelle est vérifiée, puis l'entrée Node republiée.

**Pare-feu de la box.** S3m n'ouvre pas le pare-feu IPv6 : la bibliothèque
UPnP employée ne connaît que l'IPv4. L'opérateur autorise le port sur sa box ;
sinon le Nœud reste joint par IPv4, perçage ou relais.

**IPv4 seule et IPv6 seule.** Deux machines sans famille commune ne se
joignent que par un relais qui a les deux. Un Nœud publie donc, pour chacun de
ses relais, une adresse IPv4 et une adresse IPv6 quand le relais a les deux.
Un Nœud joignable directement en IPv6 seulement garde des relais, pour ses
pairs en IPv4. L'inverse n'est pas couvert : un Nœud public en IPv4 ne réserve
pas de relais, donc une machine **sans aucun accès IPv4** ne peut pas ouvrir
elle-même une connexion vers lui ; elle ne lui parle que s'il se connecte
d'abord à elle.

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
2. **adresse IPv6 directe**, déclarée (`public_ip6`) ou
   [vérifiée](#verification-ipv6), en TCP puis en QUIC ;
3. **adresses via relais**, uniquement chez des relais d'adresse publique.

`ip`/`port` portent l'IPv4 s'il y en a une, sinon l'IPv6.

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

**Adresse IPv6 publique** : unicast globale (`2000::/3`), hors tunnels 6to4
(`2002::/16`) et Teredo (`2001::/32`). Une IPv4 privée écrite en IPv6
(`::ffff:192.168.1.1`) n'est donc jamais tenue pour publique.

Les pairs, la recherche de partenaires, la restauration et le Connecteur
essaient les adresses dans l'ordre publié ; celles d'une famille dont la
machine ne dispose pas passent en dernier.

## Connecteur

Le Connecteur n'accepte toujours aucune connexion entrante ; il sait joindre
un Nœud par QUIC, par relais et par perçage. Si son Nœud ne répond plus à
l'adresse configurée et qu'une DHT est configurée, il relit l'entrée Node et
essaie les adresses publiées.

## Catalogue de dispersion

Le catalogue porte une seule adresse par partenaire (`ip`/`port`) : IPv4
directe s'il en publie une, sinon IPv6, sinon vide. L'entrée Node du partenaire,
relue dans l'annuaire, reste la source de ses adresses ; le catalogue ne sert
qu'à défaut.

## Connexions entrantes {: #connexions-entrantes }

Ajout du 2027-01-01. Un Nœud garde au plus 1 024 connexions entrantes, dont
128 par adresse publique (en IPv6, par réseau /64) ; son canal
d'administration, 128 et 16. Une adresse privée n'est bornée que par le total :
derrière une traduction d'adresses, elle peut en cacher beaucoup d'autres. Une
connexion de trop est fermée ; celles que le Nœud ouvre ne comptent pas.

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
