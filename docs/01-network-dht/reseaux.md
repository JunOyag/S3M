---
id: network.reseaux
kind: narrative
title: "Réseaux mainnet et testnet"
section: "§2"
status: draft
verified_by: []
---

# Réseaux mainnet et testnet

Fonctionnalité ajoutée le 2026-11-30. S3m fonctionne sur deux réseaux
**indépendants et hermétiques** : `mainnet` (réseau de production, par
défaut) et `testnet` (essais). Un Nœud ou un Connecteur appartient à un seul
réseau à la fois. L'isolement ne repose ni sur des ports ni sur des noms de
domaine : l'identité du réseau est **liée cryptographiquement à chaque
couche**, si bien qu'un pair de l'autre réseau est rejeté dès la
négociation, et que ses entrées, blocs et signatures sont invalides.

## Identifiant de réseau {: #identifiant }

| Réseau | Nom (`<réseau>`) | Indice de dérivation (`<n>`) |
|---|---|---|
| mainnet | `mainnet` | `1'` |
| testnet | `testnet` | `2'` |

Les deux réseaux sont **marqués explicitement** : aucun format antérieur au
2026-11-30 (identités, entrées DHT, blocs) n'est valide sur l'un ou
l'autre.

## Liaison à chaque couche {: #couches }

### Identités

Le chemin de dérivation ([`crypto.identity-derivation`](../03-crypto/identity-derivation.md))
porte l'indice de réseau juste après le `purpose` :

```
m/0x703270'/<n>'/<role>'/<index>'
```

Une même phrase de récupération donne donc des clés User, Node, de secours
et maîtresse **différentes** sur chaque réseau : `PeerId`, `node_id`,
`pub_user` et signatures sont disjoints.

### Chaînes de séparation de domaines

**Toute chaîne de séparation de domaines du protocole commençant par
`s3m/` est préfixée par le réseau** : `s3m/<chemin>` devient
`s3m/<réseau>/<chemin>`. Cela couvre notamment :

- le préfixe de la KDF ([`crypto.symmetric-suite`](../03-crypto/symmetric-suite.md#kdf-hkdf-sha256)) :
  `"s3m/<réseau>/kdf/v1"`. Toutes les clés dérivées (`K_block`, `K_self`,
  `K_attach`, clés de recherche de l'annuaire…) diffèrent d'un réseau à
  l'autre ;
- les étiquettes de signature des entrées de l'annuaire
  ([`network.dht-directory`](dht-directory.md), [`network.DhtEnvelope`](../02-schemas/network/DhtEnvelope.md)),
  par exemple `"s3m/<réseau>/sig/node-entry/v1"`, et toutes les autres
  étiquettes `s3m/sig/…` ;
- les données associées et étiquettes de hachage (`"s3m/<réseau>/block/v1"`,
  `"s3m/<réseau>/share-id"`…).

Une entrée, un bloc ou un message de l'autre réseau échoue donc à la
vérification de signature ou au contrôle AEAD.

### Transport

- **Prologue Noise** `"s3m/<réseau>/noise/v1"` sur toute poignée de main
  Noise (TCP, circuits via relais, canal d'administration) : deux réseaux
  différents font échouer la poignée de main, avant tout protocole.
- **Protocoles propres à S3m préfixés** : `/s3m/<réseau>/kad/1.0.0`,
  `/s3m/<réseau>/blocks/1`, `/s3m/<réseau>/id/1.0.0` (Identify),
  `/s3m/<réseau>/admin/1`, et tout protocole `/s3m/…` ajouté plus tard.
- **QUIC** (TLS, sans Noise) : la connexion s'établit, mais aucun protocole
  S3m n'est commun. Les protocoles libp2p standard (relais, AutoNAT, DCUtR)
  ont des noms fixes. Règle : une connexion dont le pair n'a pas présenté,
  par Identify, le protocole d'identification **du même réseau** dans les
  10 s est fermée ; un pair qui présente celui de l'autre réseau est fermé
  aussitôt et refusé pour la durée de la session. Tous les swarms S3m
  (Nœud, Connecteur, clients DHT) présentent donc Identify. Limite connue :
  pendant ces 10 s (12 s au plus, contrôle toutes les 2 s), les protocoles
  libp2p standard servent un pair non identifié. Mesuré le 2026-12-28 : une
  réservation de relais est accordée en 20 ms et AutoNAT répond. La
  réservation tombe avec la connexion ; aucune donnée S3m n'est accessible
  (`impl/SPEC_GAPS.md`).

### Annuaire

Le protocole Kademlia, les étiquettes de signature et les clés de recherche
sont propres au réseau : les deux annuaires ne peuvent pas se mélanger. Les
entrées gardées sur disque (`dht_records.json`) sont rangées dans le
dossier du réseau (ci-dessous).

### Stockage local {: #stockage }

- Nœud : données dans `<data_dir>/<réseau>/` (état, annuaire, preuve VDF)
  et blocs dans `<volume>/<réseau>/`. La phrase de récupération (`node.seed`)
  reste commune : elle donne une identité différente sur chaque réseau.
- Connecteur : application de barre des tâches dans `%APPDATA%\S3m\<réseau>\`
  (identités, configuration, journaux, instance unique par réseau) ;
  `s3m-connector` dans `<data_dir>/<réseau>/`.
- Le nom du réseau est inscrit dans les fichiers d'état ; un programme lancé
  sur un réseau **refuse de démarrer** sur des données de l'autre.

### Amorçage {: #amorcage }

Les listes de Nœuds d'amorçage de confiance sont **inscrites dans le code**,
une par réseau, communes au Nœud et au Connecteur (`impl/protocol`,
fichiers `boot_mainnet.rs` et `boot_testnet.rs`) :

| Réseau | Nœud d'amorçage |
|---|---|
| mainnet | `/ip4/82.236.27.159/tcp/24500/p2p/12D3KooWEZBK2i3RmuB4RnbVxz6mHYVNcXNjMVDdavUqSpbxVY8D` |
| mainnet | `/dns4/tse.freeboxos.fr/tcp/24500/p2p/12D3KooWEZBK2i3RmuB4RnbVxz6mHYVNcXNjMVDdavUqSpbxVY8D` |
| testnet | `/ip4/82.236.27.159/tcp/20885/p2p/12D3KooWT2HJdHinj8k6yQb4k62tTmCGErYCv79WYfmCF9srEpWN` |
| testnet | `/dns4/tse.freeboxos.fr/tcp/20885/p2p/12D3KooWT2HJdHinj8k6yQb4k62tTmCGErYCv79WYfmCF9srEpWN` |

Une entrée de ces listes peut porter un nom
([`/dns4/…`](bootstrap.md#noms), ajout du 2026-12-23). Un Nœud d'amorçage
nommé garde aussi une entrée `/ip4` de même `PeerId`, en secours d'une panne
DNS ou de la perte du nom.

Les adresses `bootstrap` de la configuration s'ajoutent à la liste du
réseau ; leur usage suit [`network.bootstrap`](bootstrap.md#amorcage-noeud).
Côté Nœud, `trusted_bootstrap: false` dans `node.json` retire la liste de
confiance (essais isolés) ; côté Connecteur, les exécutables l'ajoutent à
`dht_bootstrap`.
Un pair de la liste qui appartient à l'autre réseau est rejeté comme tout
autre (prologue, protocoles).

Le Connecteur retient en plus, **pour chaque réseau**, l'adresse de réseau
local à laquelle il a joint directement son Nœud (fichier `node.addr` du
dossier du réseau) : il l'essaie d'abord, sans passer par un Nœud
d'amorçage. Cette adresse n'est jamais publiée
([`network.traversee-nat`](traversee-nat.md#annonce)).

### Exécutables {: #executables }

Option **`--net <mainnet|testnet>`** (à toute place, ou `--net=<réseau>`)
pour `s3m-node`, `s3m-connector` et l'application de barre des tâches
`S3m.exe` ; elle est transmise aux relances et au démarrage automatique
avec Windows (une entrée par réseau). Sans option : `mainnet`. L'image
Docker la reçoit en argument (`--net testnet /data/node.json`). Les scripts
d'essai (`impl/essais/`) prennent `-Net`, **testnet par défaut**, pour
qu'un Nœud d'essai ne rejoigne jamais mainnet par mégarde. Le réseau est
affiché dans les tableaux de bord (« Réseau »).

## Invariants à tester {: #invariants }

1. Même phrase, deux réseaux : `node_id`, `pub_user` et `PeerId` différents.
2. Poignée de main TCP entre un Nœud mainnet et un Nœud testnet : échec.
3. Connexion QUIC entre réseaux : fermée après Identify, aucune requête
   S3m servie ; pair sans Identify : coupé à l'échéance, réservation de
   relais comprise.
4. Entrée DHT signée sur l'autre réseau : rejetée.
5. Bloc chiffré sur l'autre réseau : indéchiffrable.
6. Données d'un réseau, programme lancé sur l'autre : refus de démarrer.
7. Sans `--net` : mainnet.
8. Listes du code : tout Nœud d'amorçage nommé a aussi une entrée `/ip4` de
   même `PeerId`.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
