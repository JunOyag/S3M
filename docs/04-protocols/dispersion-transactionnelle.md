---
id: protocols.dispersion-transactionnelle
kind: narrative
title: "Protocole Transactionnel de Dispersion"
section: "§3.7"
status: draft
verified_by: []
---

# Protocole Transactionnel de Dispersion

Grâce à l'adressage par contenu (chaque bloc/stripe/nœud d'index est
identifié par le hash de son contenu), une nouvelle version d'un
[`dispersal.DispersalManifest`](../02-schemas/dispersal/DispersalManifest.md)
ne modifie jamais l'ancienne — elle construit un nouvel arbre à côté
(copy-on-write). Tant que la DHT pointe encore sur l'ancienne racine,
l'ancienne version reste intégralement valide et récupérable.

## Étapes

1. **Dispersion ascendante (bottom-up)** : les
   [`dispersal.Stripe`](../02-schemas/dispersal/Stripe.md) feuilles modifiées
   sont dispersées en premier, puis les niveaux d'index qui les référencent,
   jusqu'à la racine — jamais l'inverse.
2. **Seuil de confirmation** : chaque Stripe doit recevoir au moins **k+2**
   (réglage `min_confirmations`, abaissable jusqu'à 1 pour des essais sur
   un réseau local de quelques Nœuds, ajout du 2026-11-22 ; la tolérance
   aux pannes n'est alors plus garantie et le tableau de bord l'indique)
   confirmations partenaires avant que le niveau parent ne soit dispersé à
   son tour.
   Testé par `dispersal_order::each_level_waits_for_k_plus_2_confirmations_and_publication_comes_last`
   (`impl/node`) : un partenaire ne compte qu'une fois par stripe.
3. **Commit = publication DHT** : une fois la racine confirmée, publication
   **fire-and-forget** de la nouvelle entrée DHT (`dispersal_root_hash` +
   `dispersal_root_partners`) — voir
   [`network.dht-directory`](../01-network-dht/dht-directory.md#champs-publies)
   pour le détail des champs publiés.
4. **Purge différée** : après un délai de grâce, tombstones bilatéraux
   ([`protocols.tombstones`](tombstones.md)) sur les blocs orphelins de
   l'ancienne version. Le délai part de la publication de la nouvelle
   (précision du 2026-12-28) : tant qu'elle n'a pas eu lieu (DHT injoignable,
   partenaires sans place), les fragments que désigne le catalogue publié sont
   gardés, et ce catalogue continue d'être republié à son échéance.
5. **Reprise après crash** : l'état de dispersion est enregistré après chaque
   cycle dans la base du stockage
   ([`protocols.stockage-physique`](stockage-physique.md#surveillance-base)) ;
   adressage par hash ⇒ reprise idempotente. État de dispersion entièrement
   perdu :
   voir [reprise depuis le catalogue publié](#reprise-catalogue).

## Orchestration par le Nœud {: #orchestration }

Précisions d'implémentation (2026-11-20, `impl/SPEC_GAPS.md`) :

- **Blocs à disperser** : chaque bloc reçu d'un Utilisateur (`PutBlock`,
  [`protocols.echange-blocs`](echange-blocs.md)) entre dans l'assemblage
  progressif de [`protocols.erasure-coding`](erasure-coding.md#assemblage-progressif)
  (k = 4, coef = 3, constantes ; padding après `duree_max_idle_seconds`,
  60 s par défaut depuis le 2026-11-24). Le cycle de dispersion tourne
  toutes les 30 s. Un
  stripe partiel est recréé dès l'arrivée de vrais blocs ; l'ancien est
  purgé par tombstones.
- **Placement** : les coef×k fragments de parité vont à coef×k partenaires
  distincts, choisis par distance XOR entre `node_id` et `stripe_id`
  (`stripe_id` = SHA-256 des hashes de ses k blocs de données) parmi ceux
  qui acceptent l'échange selon la règle 1:1
  ([`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md#equilibre)) ;
  un partenaire injoignable ou qui refuse (`QuotaExceeded`) est remplacé par
  le suivant. Seul un reçu signé compte comme confirmation. Les fragments
  d'un stripe partent en parallèle (chacun vers son partenaire), un refus
  étant reporté sur le partenaire suivant (ajout du 2026-11-24). Si moins de
  partenaires que le seuil de confirmation ont encore de la place selon
  `hosted_for_partner`, aucun fragment n'est déposé, puisqu'il serait
  aussitôt mis au rebut. Le Nœud fait libérer le remplissage des
  partenaires pleins, puis réessaie au cycle suivant ; le motif, « en
  attente de place », s'affiche (ajout du 2026-11-28).
- **Arbre d'index** : un `IndexNode` tient dans un bloc chiffré
  ([`crypto.k-dispersal`](../03-crypto/k-dispersal.md)) ; il forme le bloc 0
  d'un stripe complet dont les k−1 autres blocs de données sont du padding,
  si bien que k fragments quelconques parmi N suffisent à le relire. Seuls
  les nœuds touchés par un changement du catalogue sont réémis, avec leurs
  ancêtres ([`protocols.index-adaptatif`](index-adaptatif.md#copy-on-write),
  révision du 2026-12-05) ; les stripes d'index remplacés sont purgés après
  un délai de grâce de 3 600 s.
- **Cadence** : les changements du catalogue sont regroupés ; une
  publication a lieu au plus toutes les `dispersal.publish_interval_s`
  secondes (600 par défaut, 60 au moins), à la première occasion une fois
  ce délai écoulé (ajout du 2026-12-05).
- **Publication** : `DispersalRootPointer` (avec `dispersal_root_stripe`)
  chiffré sous `K_attach`, signé par `sig_priv_dispersal`, publié sous sa
  [clé de recherche](../01-network-dht/dht-directory.md#cle-de-recherche) avec la
  [preuve d'origine](../07-deploiement/disaster-recovery.md#reprise) du Nœud, puis
  republié selon
  [`network.dht-directory`](../01-network-dht/dht-directory.md#expiration-et-republication).

## Copie locale jusqu'à la dispersion {: #copie-locale }

Ajout du 2026-11-25. Entre sa réception et sa dispersion, un bloc n'existe
que chez le Nœud. Le Connecteur garde donc une copie de chaque bloc envoyé
(`PutBlock`), dans la limite de `Q_max`
([`protocols.write-queue`](write-queue.md), 4 Gio par défaut ; au-delà, les
plus anciennes copies sont abandonnées), quel que soit l'accès aux fichiers.
À chaque surveillance, il interroge son Nœud par `BlockStatus` (un bit
« détenu » et un bit « pas encore dispersé » par hash,
[`protocols.echange-blocs`](echange-blocs.md)) :

- détenu et dispersé : copie supprimée ;
- détenu, pas encore dispersé : copie gardée ;
- absent (volume perdu avant la dispersion,
  [`securite.integrite-autoreparation#maintenance`](../05-securite/integrite-autoreparation.md#maintenance)) :
  bloc renvoyé (`PutBlock`).

Un bloc libéré par l'Utilisateur (`ReleaseBlocks`) perd aussitôt sa copie.
Les lectures se servent d'abord de cette copie : un fichier libéré de
l'appareil avant sa dispersion s'ouvre sans le Nœud (2026-12-14).
Le Nœud tient « pas encore dispersé » pour tout bloc en file ou en attente
de stripe, y compris pendant un cycle de dispersion, et pour tout bloc
dispersé qui ne figure pas encore dans un catalogue publié (cadence
ci-dessus) : jusque-là, le chemin de secours ne le retrouverait pas
(révision du 2026-12-05).

## Reprise depuis le catalogue publié {: #reprise-catalogue }

Ajout du 2026-12-05. L'état de dispersion du Nœud peut être perdu alors que
les blocs des Utilisateurs et l'état du Nœud sont intacts (base du stockage
illisible, fichier effacé). Tout redisperser laisserait les anciens
fragments chez les partenaires jusqu'à la réconciliation et doublerait le
trafic. Au démarrage, si l'état de dispersion est absent alors que des
Utilisateurs sont rattachés, le Nœud le reprend depuis ses catalogues
publiés :

1. L'Utilisateur passe en restauration : ni dispersion ni publication pour
   lui pendant la reprise ; les blocs reçus entre-temps attendent.
2. Le Nœud lit son catalogue en DHT et l'arbre d'index, comme la
   [restauration automatique](../07-deploiement/disaster-recovery.md#automatique),
   et reprend ses groupes ([`protocols.index-adaptatif`](index-adaptatif.md#copy-on-write)).
3. Les stripes de données sont repris **depuis le catalogue seul**, sans
   relire les données, puisque les blocs sont sur place. Un bloc absent
   localement est laissé à l'auto-réparation
   ([`securite.integrite-autoreparation`](../05-securite/integrite-autoreparation.md)).
4. Les blocs locaux absents du catalogue (reçus après la dernière
   publication) repassent en attente de dispersion.
5. La liste noire ([`securite.blacklist-fraude`](../05-securite/blacklist-fraude.md))
   est reprise de la sauvegarde du Nœud publiée en DHT
   ([snapshot](../07-deploiement/disaster-recovery.md#snapshot)).
6. Une réconciliation a lieu aussitôt avec chaque partenaire joignable
   ([`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md#reconciliation),
   première passe après une reprise).

Catalogue absent, illisible, ou pas relu en **10 min** : l'Utilisateur est
redispersé entièrement (comportement antérieur), et le journal le signale.

### Copie de secours de l'état {: #copie-secours }

Ajout du 2026-12-05. L'état de dispersion est gardé dans la base du
stockage ([`protocols.stockage-physique`](stockage-physique.md#surveillance-base)).
Quand une sauvegarde y échoue, le Nœud écrit son état exact, en mémoire,
dans `dispersal.json` : au premier échec, puis au plus toutes les 10 min
tant que l'échec dure, et à l'arrêt. Cette copie est effacée à la première
sauvegarde réussie dans la base (une copie périmée ferait repartir le Nœud
d'un état plus ancien que son catalogue publié). Au démarrage, l'état est
pris dans la copie de secours si elle existe (elle n'existe que si la base
a refusé une sauvegarde depuis la dernière réussie : elle est donc plus
récente), puis recopié dans la base ; sinon dans la base ; sinon repris
depuis les catalogues publiés (ci-dessus).

## Cas d'usage de ce protocole

Ce protocole "standard" est le mécanisme sous-jacent de plusieurs scénarios
qui ne sont **pas** redécrits ici, seulement référencés :

| Scénario | Page | Ce qui change par rapport au protocole standard |
|---|---|---|
| Changement de nœud hébergeur | [`protocols.migration-noeud`](migration-noeud.md) | Nouveau `K_attach`, ancien manifeste devient orphelin |
| Stripe partielle (padding par timeout) | [`protocols.erasure-coding`](erasure-coding.md#assemblage-progressif) | Nouveau `stripe_id` au remplacement du padding |
| Fraude PoS avérée d'un partenaire | [`securite.blacklist-fraude`](../05-securite/blacklist-fraude.md#reparation-proactive) | Déclenché immédiatement, hors cycle d'analyse quotidien |

## Diagramme

```mermaid
sequenceDiagram
  participant C as Connecteur
  participant N as Nœud
  participant P as Partenaires (k+2 min par stripe)

  C->>N: Écriture de blocs de données (séquentiel)
  N->>N: Regroupement en Stripe (k blocs)
  N->>P: Dispersion coef×k blocs de parité
  P-->>N: Confirmations (>= k+2)
  N->>N: Dispersion du niveau IndexNode parent
  N->>N: (répété jusqu'à la racine)
  N-->>N: Publication DHT fire-and-forget (dispersal_root_hash)
```

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
