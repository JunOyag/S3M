---
id: network.bootstrap
kind: narrative
title: "Amorçage (Bootstrapping) & Résolution"
section: "§2.2"
status: draft
verified_by: []
---

# Amorçage (Bootstrapping) & Résolution

Entrée dans le réseau : le Connecteur (client, voir
[`network.dht-directory`](dht-directory.md)) se connecte à une **liste de
Nœuds d'amorçage fournie par sa configuration**, complétée par la liste
de confiance du réseau inscrite dans le code
([`network.reseaux`](reseaux.md#amorcage), ajout du 2026-11-30). La traversée de NAT
(Rendezvous / STUN / TURN) est une fonctionnalité séparée
([`network.traversee-nat`](traversee-nat.md), ajoutée le 2026-11-20). L'arbitrage du
2026-11-19 (`impl/SPEC_GAPS.md`) la renvoyait à plus tard ; elle est
spécifiée depuis dans sa propre page (mise à jour du 2026-12-16).

## Découverte sur le réseau local {: #reseau-local }

Ajout du 2026-11-20, révisé le 2026-11-30. Un Nœud s'annonce sur le réseau
local par **mDNS** (libp2p), selon le réglage `mdns` de `node.json`,
**activé par défaut** :

- **Nœud à configurer** (sous [identité temporaire](../07-deploiement/appairage-admin.md#temporaire)) :
  annonce de cette identité sur son port d'administration. Il ne répond pas
  au `Probe` mais au `hello` du canal d'administration (`mode: setup`), et
  le Connecteur le liste comme « à configurer ».
- **Nœud configuré** : annonce de son identité définitive et de ses adresses
  d'écoute, **sur le réseau local seulement**. Ces adresses locales ne sont
  jamais publiées dans l'annuaire ni ajoutées à sa table de routage
  ([`network.traversee-nat`](traversee-nat.md#annonce)) ; les Nœuds
  découverts ainsi n'entrent pas non plus dans la table de routage. Le
  Connecteur le confirme par un `Probe` et le liste dans « Nœuds du réseau
  local » ([`network.decouverte-noeuds`](decouverte-noeuds.md)).
  `mdns: false` coupe l'annonce.

L'annonce ne révèle que la présence d'un Nœud S3m et son adresse locale. Un
Nœud de l'autre réseau S3m qui s'annonce est écarté : `Probe` et `hello` sont
liés au réseau ([`network.reseaux`](reseaux.md#couches)).

**Recherche permanente** (arbitrage du 2026-11-30) : un Connecteur cherche
**toujours** les Nœuds du réseau local appartenant au **même réseau S3m**
(mainnet ou testnet), à configurer ou configurés, en plus de l'annuaire
([`network.decouverte-noeuds`](decouverte-noeuds.md)).

- Assistant de premier lancement : recherche à l'ouverture puis toutes les
  30 s ; les Nœuds à configurer sont listés avec « Ouvrir son assistant »
  (code d'appairage). Une nouvelle recherche ne vide pas la liste : les
  lignes sont mises à jour sur place, les nouveaux Nœuds ajoutés à la fin. Un
  Nœud du réseau local en sort après deux recherches consécutives sans
  réponse.
- Connecteur configuré, en marche : recherche toutes les 2 min ; le tableau
  de bord (page « Mon Nœud », section « Nœuds à configurer sur le réseau
  local ») propose de même « Ouvrir son assistant ».
- Annuaire : il est joint par la liste de confiance du réseau sélectionné
  ([`network.reseaux`](reseaux.md#amorcage)), les Nœuds connus des autres
  identités du poste (`dht_peers.json`) et une adresse saisie. Un Nœud à
  configurer n'en fait pas partie et ne sert jamais de point d'entrée.

**Nœud qui change d'adresse** (box, DHCP, autre réseau) : il republie son
entrée Node ([`network.traversee-nat`](traversee-nat.md#annonce)). Un
Connecteur dont le Nœud reste injoignable relit cette entrée et essaie les
adresses publiées ; il le recherche aussi sur le réseau local par son
identité (même `node_id`), au plus toutes les 2 minutes. L'adresse qui
répond est retenue, pour le réseau S3m courant (fichier `node.addr` du
dossier du réseau, ignoré s'il désigne un autre `PeerId`), et préférée au
démarrage suivant ; la configuration n'est pas réécrite.

## Amorçage d'un Nœud {: #amorcage-noeud }

Précisé le 2026-11-30. Les adresses `bootstrap` de `node.json`
(`/ip4/…/tcp/…/p2p/<PeerId>`, ou un [nom de domaine](#noms)) servent
**uniquement à rejoindre un réseau existant** :

1. connexion aux Nœuds d'amorçage, puis requête d'amorçage Kademlia
   (recherche de son propre identifiant), renouvelée périodiquement :
   découverte des autres Nœuds **de proche en proche** (les adresses reçues
   des pairs n'entrent dans la table de routage que si elles sont
   publiques) ;
2. à la première requête d'amorçage réussie, **rafraîchissement de
   l'annuaire local** : chaque entrée rechargée du disque
   (`dht_records.json`) est relue sur le réseau et remplacée par la version
   la plus récente trouvée (vérifiée par les règles habituelles : `seq`
   strictement croissant, horodatage jamais antérieur).

Elles ne deviennent jamais des adresses du Nœud lui-même (ni directes, ni
via relais) : seules les règles de
[`network.traversee-nat`](traversee-nat.md#annonce) décident de ce qui est
publié. Un Nœud d'amorçage peut servir de relais s'il a une adresse
publique.

**Annuaire sans le Nœud** (ajout du 2026-11-24) : le Nœud est souvent le
seul Nœud d'amorçage DHT d'un Connecteur. Tant que l'annuaire répond, le
Connecteur garde (fichier `dht_peers.json`, 32 adresses au plus) les
adresses des partenaires de son catalogue de dispersion et celles de sa
table de routage ; il s'en sert comme Nœuds d'amorçage supplémentaires au
démarrage, et les ajoute quand son Nœud est hors ligne. L'écriture d'urgence
([`protocols.espace-secours`](../04-protocols/espace-secours.md)) et la
lecture de secours ([`protocols.integrite-lecture`](../04-protocols/integrite-lecture.md#noeud-hors-ligne))
restent ainsi possibles.

## Noms de domaine {: #noms }

Ajout du 2026-12-23. Une adresse d'amorçage peut désigner son Nœud par un nom
plutôt que par une IP, pour qu'il change d'hébergeur sans nouvelle version des
exécutables : **`/dns4/<nom>/tcp/<port>/p2p/<PeerId>`** (IPv4),
**`/dns6/…`** (IPv6) ou **`/dns/…`** (les deux ; IPv6 : ajout du 2026-12-28).

**Portée** : les adresses d'amorçage seulement — listes de confiance du code
([`network.reseaux`](reseaux.md#amorcage)), `bootstrap` du Nœud,
`dht_bootstrap` du Connecteur. L'adresse du Nœud d'un Connecteur n'en fait pas
partie : un Nœud déplacé se retrouve par l'annuaire.

**Résolution** :

- S3m résout le nom lui-même, par le résolveur du système, puis ne transmet à
  libp2p que des adresses `/ip4/…` ou `/ip6/…` de même port et de même
  `PeerId`, une par adresse obtenue de la famille demandée. Le transport DNS de libp2p n'est **jamais activé** :
  un nom reçu d'un pair (Identify, annuaire) n'est donc jamais résolu.
- Au démarrage, les adresses IP sont essayées sans attendre la
  résolution. Tant qu'aucun pair de l'annuaire n'est connecté, les noms sont
  résolus de nouveau toutes les 5 minutes.
- Seules les adresses **publiques** sont gardées (mêmes règles que
  [`network.traversee-nat`](traversee-nat.md#annonce)) : un nom ne peut pas
  diriger S3m vers le réseau local. Pour un Nœud d'amorçage local, utiliser
  son adresse IP.
- Un échec n'empêche jamais le démarrage : une ligne au journal, puis l'essai
  suivant.
- Les noms web3 ne sont pas pris en charge (décision du 2026-12-23) : un nom
  en `.eth` est ignoré, avec une ligne au journal, sans interroger le DNS.

**Sécurité** : `PeerId` obligatoire ; une adresse nommée sans `PeerId` est
refusée. Il est vérifié à la connexion : un DNS détourné peut empêcher de
joindre le Nœud d'amorçage, pas lui en substituer un autre. En contrepartie,
le résolveur DNS voit que le poste cherche un Nœud S3m. Un nom n'est jamais
publié dans l'annuaire.

**Invariants à tester** :

1. Un nom donne une adresse par IP publique de la famille demandée
   (`/dns4` : IPv4, `/dns6` : IPv6, `/dns` : les deux), port et `PeerId`
   inchangés.
2. Les adresses privées, de boucle locale, de lien local ou CGNAT sont
   écartées.
3. Résolution en échec ou sans réponse : le démarrage aboutit, les adresses
   IP sont essayées sans retard.
4. Sans pair connecté, le nom est résolu de nouveau, et une IP changée entre
   deux essais est prise en compte.
5. Une adresse nommée sans `PeerId` est refusée.
6. Une adresse nommée annoncée par un pair n'est jamais résolue.

## Chemin rapide (cache local présent)

Le Connecteur interroge en priorité son **cache local** pour obtenir
directement l'ID de son nœud hébergeur et le dernier `fs_root_hash` connu.
Ce cache est minimal : `node_id`, `fs_root_hash` et l'horodatage de l'entrée
DHT User dont il provient (fichier binaire local
`u16be(1) ‖ node_id ‖ u64be(timestamp) ‖ u32be(len) ‖ fs_root_hash`).

**Avant d'utiliser ce cache**, il compare systématiquement son timestamp
local à celui de l'entrée DHT User courante
([`network.dht-directory`](dht-directory.md)) : si cette dernière est plus
récente, cela signale qu'un **autre Connecteur du même Utilisateur** a écrit
depuis — le Connecteur adopte alors le `fs_root_hash` de l'entrée DHT comme
référence à jour, cohérent avec la détection de conflit par
`base_fs_root_hash` de la [`fs.WriteQueue`](../02-schemas/fs/WriteQueue.md)
(voir [`protocols.write-queue`](../04-protocols/write-queue.md)).

En cas d'indisponibilité du nœud local malgré un cache présent, le
Connecteur résout directement l'adresse du nœud et le bloc racine actif via
la DHT.

## Chemin d'amorçage à froid (nouvelle machine, même seed)

Aucun état local préexistant n'est requis — seule la seed BIP-39 suffit
(chemins de dérivation :
[`crypto.identity-derivation`](../03-crypto/identity-derivation.md)) :

1. Calcul de `user_dht_key = KDF(priv_user, "dht-lookup", —, pub_user)`
   ([convention KDF](../03-crypto/symmetric-suite.md#kdf-hkdf-sha256)) depuis
   la seed seule.
2. Résolution de l'entrée DHT User.
3. Déchiffrement avec `K_self` ([`crypto.k-self`](../03-crypto/k-self.md))
   pour obtenir `fs_root_hash` et l'historique `attachments` ; le Node
   courant est l'attachement au `timestamp` le plus récent. Son entrée DHT
   donne son adresse ; un `migration_pointer` valide y est proposé à
   l'utilisateur, jamais suivi sans son accord ([`securite.incidents-compromissions`](../05-securite/incidents-compromissions.md)).
4. Contact de ce Node pour récupérer le bloc racine et reconstruire le cache
   local. Cette étape dépend du protocole d'échange de blocs
   Connecteur ↔ Nœud, défini par
   [`protocols.acces-applicatif`](../04-protocols/acces-applicatif.md) : elle
   est implémentée avec lui (Phase 4), pas par cet id.

Dans l'assistant de premier lancement (ajout du 2026-11-25), une identité
reprise déclenche aussitôt cette résolution : points d'entrée = Nœuds vus
par les autres identités du poste (`dht_peers.json`) et adresse de Nœud
saisie (les Nœuds configurés ne s'annoncent plus sur le réseau local depuis
le 2026-11-30, voir [Découverte sur le réseau local](#reseau-local)) ; le Nœud du rattachement le plus récent est choisi et le
sel de cet attachement repris ([`crypto.k-attach`](../03-crypto/k-attach.md)).
Sans entrée User, l'Utilisateur saisit l'identité de son Nœud
(identifiant de 64 caractères hexadécimaux ou PeerId), dont l'entrée Node
est cherchée de proche en proche dans l'annuaire ; une empreinte
([`deploiement.pseudos`](../07-deploiement/pseudos.md)) n'étant pas une
clé de l'annuaire, elle n'est reconnue que parmi les Nœuds déjà connus
(table de routage).

Entrée User expirée (plus de 6 mois sans appareil connecté) : le Nœud,
choisi par l'Utilisateur, rend la racine courante et son descripteur
scellé, qui suffit à l'ouvrir
([`crypto.k-self#k-root`](../03-crypto/k-self.md#k-root)).

Cohérent avec la procédure de disaster recovery complète — voir
[`deploiement.disaster-recovery`](../07-deploiement/disaster-recovery.md).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
