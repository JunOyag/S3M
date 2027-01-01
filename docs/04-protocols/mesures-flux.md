---
id: protocols.mesures-flux
kind: narrative
title: "Mesures de Flux et d'Espace"
section: "§7.3"
status: draft
verified_by: []
---

# Mesures de Flux et d'Espace

Ajout du 2026-12-10. Le Connecteur et le Nœud mesurent les flux de données
et l'occupation de chaque acteur du réseau qui touche aux données d'un
Utilisateur. Ils gardent un historique de ces mesures sur 24 h. Les écrans qui
les affichent sont décrits dans
[`deploiement.packaging`](../07-deploiement/packaging.md#flux).

## Acteurs et portée {: #portee }

| Acteur | Vu par le Connecteur | Vu par le Nœud |
|---|---|---|
| Connecteur (cet appareil) | lui-même | chaque appareil de chaque Utilisateur |
| Lien Connecteur ↔ Nœud hôte | cet appareil seulement | par appareil |
| Nœud hôte (deux pendant une [migration](migration-noeud.md)) | part de l'Utilisateur | part de chaque Utilisateur et total |
| Lien Nœud hôte ↔ partenaire | part de l'Utilisateur | part de chaque Utilisateur et total |
| Partenaire | fragments de l'Utilisateur | fragments de chaque Utilisateur ; capacité négociée et remplissage (total seulement) |
| Nœud de secours ([`protocols.espace-secours`](espace-secours.md)) | dépôts de l'Utilisateur | dépôts de chaque Utilisateur, lus à la récupération |

- **Côté Connecteur, uniquement les données de l'Utilisateur.** La capacité
  négociée et le remplissage d'un partenaire ne lui sont jamais transmis.
  Ce sont des comptes du Nœud tout entier
  ([`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md) : la
  portée est Nœud ↔ Partenaire). Les transmettre révélerait ce qu'occupent
  les autres Utilisateurs.
- **Côté Nœud**, le total porte sur tous les Utilisateurs. La vue d'un
  Utilisateur reprend les mêmes mesures que son Connecteur, plus ses autres
  appareils. Elle ne contient pas la latence Connecteur ↔ partenaire, que
  le Nœud ne peut pas observer.
- **Les Nœuds de secours ne sont pas des partenaires** : ils sont choisis
  selon l'identité de l'Utilisateur, pas parmi les partenaires du Nœud
  ([sélection](espace-secours.md#selection-des-partenaires-de-secours)).

## Unités {: #unites }

- **Capacités** : en blocs de 65 536 o. La taille en octets s'en déduit
  (blocs × 65 536). Toute capacité affichée donne les deux, par exemple
  « 320 Mio (5 120 blocs) ».
- **Volumes** : en octets.
- **Débits** : en o/s, moyenne glissante sur 10 s.
- **Affichage** : en unités binaires
  ([langues](../07-deploiement/packaging.md#langues)).

## Tranches et historique {: #historique }

- **Fenêtre** : 24 h glissantes, découpées en **288 tranches de 5 min**.
  Chaque tranche est alignée sur un instant Unix multiple de 300 s. La
  dernière est la tranche en cours.
- **Ce que garde une tranche** :
  - pour une **capacité**, sa valeur en fin de tranche ;
  - pour un **volume**, la somme des octets échangés pendant la tranche.

  Le volume « sur 24 h » est la somme des 288 tranches.
- **Arrêt du moteur** : les tranches où il ne tournait pas valent 0 pour
  les volumes. Pour les capacités, elles reprennent la dernière valeur
  connue.
- **Persistance** : les séries sont enregistrées sur disque toutes les
  5 min, dans le répertoire de données (celui de l'identité, côté
  Connecteur). Un arrêt brutal perd donc au plus 5 min de mesures.
- **Effacement** :
  - les séries d'un Utilisateur sont effacées quand il est détaché ou
    supprimé ;
  - celles d'un appareil, après 24 h sans requête de sa part ;
  - celles d'un partenaire, à la fin du partenariat ;
  - celles d'un Nœud de secours, quand il ne détient plus aucun bloc non
    repris et que ses 288 tranches sont nulles.

## Mesures du Connecteur {: #connecteur }

Le Connecteur mesure seul ce qui ne concerne que cet appareil :

- **Lien vers chaque Nœud hôte** :
  - **latence** : moyenne glissante, de poids 1/8, des allers-retours de
    ses requêtes ;
  - **débit et volumes** : les octets des requêtes et réponses de
    l'échange de blocs, montant (vers le Nœud) et descendant (depuis le
    Nœud).
- **Zone d'urgence** : le budget `Q_max` des écritures en attente
  ([`protocols.write-queue`](write-queue.md), partagé avec l'écriture
  d'urgence) :
  - **utilisée** : ce que cet appareil a en attente ;
  - **disponible** : `Q_max` moins la part utilisée ;
  - les autres appareils de l'Utilisateur n'entrent pas dans le compte.
- **Nœuds de secours** :
  - **volume montant** : les octets des `EmergencyPut` de cet appareil ;
  - **capacité utilisée** : les blocs non repris, d'après le
    [suivi](espace-secours.md#suivi-connecteur) ;
  - **état** : celui que donne le Nœud hôte ; tant que celui-ci est
    injoignable, l'état est « en attente de récupération ».
- **Latence Connecteur ↔ partenaire** :
  - mesurée par l'aller-retour des `Challenge` de l'[audit de la
    dispersion](../05-securite/audit-dispersion.md) et des `FetchFragment`,
    avec la date de la mesure ;
  - aucune requête n'est ajoutée pour l'obtenir. Sans mesure : « jamais
    mesurée ».
- **Volumes Connecteur ↔ partenaire** : les octets de ces mêmes requêtes,
  montant et descendant, par partenaire (ajout du 2026-12-11). Ce sont les
  échanges directs de cet appareil, quand le Nœud hôte ne répond plus.
- **Dernier rapport de chaque Nœud hôte** (ajout du 2026-12-11) : le
  Connecteur garde sur disque, avec sa date, le dernier `UsageReport` reçu,
  sans ses historiques. Il sert à l'affichage tant que le Nœud est
  injoignable, même après un redémarrage du Connecteur. Il est effacé quand
  le Nœud n'est plus hôte de l'Utilisateur.
- **Nœuds de secours prévus** (ajout du 2026-12-11) : si l'écriture
  d'urgence est active, dès que le Nœud hôte principal est injoignable, le
  Connecteur cherche les `n_secours`
  candidats, selon la même
  [sélection](espace-secours.md#selection-des-partenaires-de-secours)
  qu'au dépôt. Il refait la recherche au plus toutes les 5 min. Ces
  candidats sont affichés « prévus » tant qu'ils n'ont reçu aucun dépôt,
  et ne le sont plus quand le Nœud hôte répond de nouveau.
- **Le reste** (Nœud hôte, partenaires, récupération chez les Nœuds de
  secours) vient du Nœud, par `GetUsage` ci-dessous.

## Mesures du Nœud {: #noeud }

Le Nœud tient, pour chaque Utilisateur et en total :

- **Liens Connecteurs** :
  - **par appareil** (`PeerId`), dès sa première requête acceptée : octets montants et descendants de
    l'échange de blocs sous l'`UserCredential` de l'Utilisateur, débit,
    adresse et pays de la dernière connexion
    ([dernière connexion](../05-securite/incidents-compromissions.md#nouvel-appareil)) ;
  - **latence** : celle que le Connecteur mesure et transmet dans
    `GetUsage.latency_ms`.
- **Capacités du Nœud hôte**, toutes comptées en blocs :
  - **utilisée** : les blocs de l'Utilisateur ;
  - **disponible** : quota moins utilisée. En total : part des volumes
    consacrée aux Utilisateurs
    ([dimensionnement](../02-schemas/node/PartnerAccount.md#dimensionnement))
    moins l'espace utilisé ;
  - **dispersée** : les fragments de parité de ses stripes dont le
    partenaire a confirmé la réception (`FragmentReceipt`). La cible est
    coef × utilisée, soit 3 × utilisée
    ([`protocols.erasure-coding`](erasure-coding.md)) ;
  - **non dispersée** : les blocs de données dont la parité n'est pas
    encore entièrement dispersée.
- **État et migration** :
  - état du Nœud : « en ligne » ou « en maintenance »
    ([maintenance](../05-securite/integrite-autoreparation.md#maintenance)) ;
  - rôle du Nœud dans une [migration](migration-noeud.md) de
    l'Utilisateur : aucune, ancien Nœud (déménagement) ou nouveau Nœud
    (emménagement).
- **Liens partenaires** :
  - **latence** : celle qui sert déjà au score des partenaires
    ([`protocols.partenariat-automatique`](partenariat-automatique.md)) ;
  - **débit et volumes** : les octets de `StoreFragment`, `FetchFragment`,
    `Challenge` et `Tombstone` échangés avec ce partenaire, dans les deux
    sens ;
  - **part d'un Utilisateur** : seuls les fragments de ses stripes (dépôt,
    relecture pour réparation ou migration, contrôle) lui sont attribués.
    Le remplissage, les fragments gardés pour le partenaire et les
    contrôles reçus ne comptent que dans le total.
- **Partenaires** :
  - **fragments confiés**, par Utilisateur ;
  - en total seulement : **capacité négociée** (quota du
    [partenariat](../02-schemas/node/PartnerAccount.md#quota)), **utilisée**
    (fragments confiés) et **disponible** (fragments de
    [remplissage](../02-schemas/node/PartnerAccount.md#remplissage)).
- **Nœuds de secours** :
  - connus à la [récupération](espace-secours.md#integration-physique-au-retour-du-noeud)
    (l'`EmergencyManifest` de l'Utilisateur) ;
  - **état** : « en attente de récupération » tant qu'aucun `EmergencyGet`
    n'a commencé, puis « en cours de récupération » ;
  - **suivi** : blocs pas encore repris, octets récupérés ;
  - **volume montant** : le Nœud ne voit pas les dépôts. Il affiche la
    somme des tailles déclarées dans l'`EmergencyManifest`
    ([`emergency.EmergencyBlockEntry`](../02-schemas/emergency/EmergencyBlockEntry.md)).

## Requête `GetUsage` {: #getusage }

Extension de [`protocols.echange-blocs`](echange-blocs.md), Connecteur →
son Nœud, avec `UserCredential`. Pendant une migration, le Connecteur
l'envoie à ses deux Nœuds.

```
--8<-- "network/GetUsage.table.md"
```

Réponse : `UsageReport`, la part de l'Utilisateur seulement.

```
--8<-- "network/UsageReport.table.md"
```
```
--8<-- "network/PartnerUsage.table.md"
```
```
--8<-- "network/RescueUsage.table.md"
```
```
--8<-- "network/UsageSeries.table.md"
```

- **Valeurs actuelles** (`history = Current`) : toutes les 30 s tant que
  le Nœud est joignable, au même rythme que `ReadMessages`
  ([`protocols.canal-noeud`](canal-noeud.md#requetes)). Le Nœud reçoit
  ainsi la latence mesurée par le Connecteur.
- **Historiques** : un seul acteur par requête (`Host`, `Partner` ou
  `Rescue` avec `subject_id`), à l'ouverture de son détail. La réponse
  tient ainsi largement sous la taille maximale d'un message (1 048 576 o).
  Un `subject_id` inconnu donne `NotFound`.
- **Rythme** : au plus une requête avec historique toutes les 5 s par
  Utilisateur ; au-delà, `RateLimited`.
- **Nœud en maintenance** : `UsageReport` est servi quand même, avec
  `state = Maintenance`.
- **Nœud qui ignore la requête** (version antérieure) : il répond
  `Malformed`. Le Connecteur n'affiche alors que ses propres mesures.

## Joignabilité {: #joignabilite }

- **Acteur injoignable** : il est grisé et garde ses dernières valeurs
  connues, avec leur date. Une valeur inconnue n'est pas affichée (jamais
  « 0 » à sa place).
- **Nœud hôte injoignable** (révisé le 2026-12-11) :
  - aucun lien n'est tracé entre le Connecteur et lui ;
  - ses liens vers ses partenaires restent tracés **en pointillés**, avec
    les dernières valeurs connues et sans débit actuel ;
  - les partenaires de son dernier rapport restent affichés, et un lien
    direct Connecteur → partenaire porte les volumes que mesure le
    Connecteur ([mesures](#connecteur)) ;
  - les Nœuds de secours prévus ou servis sont affichés, avec le lien des
    dépôts depuis le Connecteur.
- **Partenaire injoignable** (révisé le 2026-12-13) : sa carte porte la
  mention « hors ligne » et ses liens sont tracés **en pointillés**, sans
  débit actuel. Son état vient :
  - du Nœud hôte (`reachable`, d'après son dernier échange avec lui ; il
    sonde chaque partenaire toutes les minutes) ;
  - du Connecteur lui-même quand le Nœud hôte principal est injoignable :
    dès qu'il constate cette absence, puis toutes les 30 s, il envoie un
    `Probe`, sans identité, à chaque partenaire du dernier rapport, aux
    adresses de l'annuaire. Un partenaire dont l'adresse est introuvable
    (annuaire muet, par exemple quand aucun Nœud n'est en ligne) est « hors
    ligne ». En attendant la première réponse, il porte la mention
    « vérification… ». L'état du dernier rapport n'est jamais repris
    (révisé le 2026-12-14). Au retour du Nœud, son rapport fait foi.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
