---
id: protocols.migration-noeud
kind: narrative
title: "Migration vers un Nouveau Nœud"
section: "§3.7.1"
status: draft
verified_by: []
---

# Migration vers un Nouveau Nœud (Déménagement)

À tout moment, l'utilisateur peut changer de nœud hébergeur — que l'ancien
Nœud soit encore accessible ou définitivement perdu (ce cas couvre donc
aussi la reprise après perte totale du Nœud).

## Vue d'ensemble {: #vue-d-ensemble }

Arbitrage du 2026-12-09 (`impl/SPEC_GAPS.md`, entrée
`protocols.migration-noeud`). Le changement se fait depuis la page
« Changer de Nœud » du Connecteur
([`deploiement.packaging`](../07-deploiement/packaging.md#changer-de-noeud)) ;
l'identité reste en service sur l'ancien Nœud jusqu'à la bascule. Le
nouveau Nœud récupère les blocs de l'Utilisateur par deux voies, combinées
bloc par bloc :

1. **Transfert direct** depuis l'ancien Nœud joignable, sous une
   autorisation signée par l'Utilisateur ([ci-dessous](#transfert-direct)) ;
2. **Reconstruction depuis la parité** chez les partenaires de l'ancien
   Nœud, pour tout bloc que l'ancien Nœud ne fournit pas, ou s'il est
   injoignable ([ci-dessous](#reconstruction)).

Dans les deux cas, les blocs restent chiffrés par les clés de
l'Utilisateur ([`crypto.k-block`](../03-crypto/k-block.md)) : ni l'ancien
ni le nouveau Nœud ne peut lire les fichiers. Chaque bloc reçu est vérifié
par son hash avant d'être gardé.

## Déroulé {: #deroule }

1. **Rattachement** au nouveau Nœud (nouveau `salt`, nouveau
   [`crypto.k-attach`](../03-crypto/k-attach.md)), sans quitter l'ancien.
2. **Autorisation** : le Connecteur signe un
   [`network.MigrationGrant`](../02-schemas/network/MigrationGrant.md)
   (Utilisateur, ancien Nœud, nouveau Nœud, `migration_id` aléatoire,
   **24 h** de validité au plus) et l'envoie au nouveau Nœud par
   `StartMigration`, avec les adresses de l'ancien. Il la **renouvelle
   toutes les 12 h** (même `migration_id`) tant que la migration n'est pas
   terminée. Sans renouvellement (appareil éteint), le nouveau Nœud se met
   en pause (`WaitingGrant`) et reprend là où il en était.
3. **Transfert** : [direct](#transfert-direct), et
   [reconstruction](#reconstruction) pour ce qui manque. Le Connecteur suit
   l'avancement par `MigrationStatus` (`MigrationProgress` : blocs listés,
   reçus de l'ancien Nœud, reconstruits, introuvables).
4. **Écritures pendant le transfert** : elles continuent vers l'ancien
   Nœud, sur tous les appareils. Le nouveau Nœud relit la liste des blocs
   de l'ancien (`ListBlocks`) à chaque passe et récupère les nouveaux.
5. **[Bascule](#bascule)** quand le transfert est complet.

## Transfert direct {: #transfert-direct }

Le nouveau Nœud envoie à l'ancien `ListBlocks` puis `GetBlock`, avec un
`MigrationCredential` ([`protocols.echange-blocs`](echange-blocs.md#migration)).
L'ancien Nœud ne sert que si :

- la signature de `SignedMigrationGrant` est valide pour `user_id`, un
  Utilisateur qu'il héberge ;
- `old_node_id` est le sien et le `PeerId` du demandeur, authentifié par
  Noise, correspond à `new_node_id` : une autorisation interceptée ne sert
  à aucun autre pair ;
- l'autorisation n'a pas expiré et son `migration_id` n'a pas été révoqué
  (`CancelMigration`).

Elle ne permet que de **lire les blocs de cet Utilisateur** : rien n'est
libéré ni modifié sur sa base. Un ancien Nœud malveillant peut seulement
retenir des blocs ; ils sont alors reconstruits depuis la parité.

## Reconstruction depuis la parité {: #reconstruction }

Ancien Nœud injoignable, ou bloc qu'il ne fournit pas : `MigrationProgress`
passe `needs_handoff` à vrai et le Connecteur, **à ce moment-là
seulement**, transmet au nouveau Nœud ce qu'il faut pour reconstruire :

1. **Le Connecteur seul** — jamais le nouveau Nœud — re-dérive l'**ancien**
   `K_attach` et l'utilise **uniquement** pour déchiffrer l'entrée DHT
   elle-même, obtenant le pointeur de racine du catalogue de dispersion
   (`dispersal_root_hash`, `dispersal_root_partners`, `dispersal_root_salt`),
   puis calcule `K_dispersal_content`
   ([`crypto.k-dispersal`](../03-crypto/k-dispersal.md)). Il les transmet
   par `HandoffDispersal`, et son autorisation de secours déléguée par
   `Delegate` ([`protocols.echange-blocs`](echange-blocs.md#delegation)),
   renouvelée comme l'autorisation de migration — **jamais** l'ancien
   `K_attach` ni `sig_priv_dispersal`. **Aucune coopération de l'ancien
   Nœud n'est requise**, et le nouveau Nœud n'a structurellement jamais
   les moyens de signer quoi que ce soit sur l'ancienne entrée DHT.
2. Pour chaque stripe, le nouveau Nœud récupère k fragments de parité
   auprès de ces partenaires et reconstruit les k blocs de données
   originaux ([`protocols.erasure-coding`](erasure-coding.md)).

`K_dispersal_content` donne au nouveau Nœud la structure du catalogue
(stripes, hashes des fragments, partenaires), jamais le contenu des
fichiers.

## Bascule {: #bascule }

1. **Gel** : le Connecteur envoie à l'ancien Nœud `FreezeForMigration`,
   avec un `SignedMigrationNotice` (nouveau Nœud, ses adresses, nouveau
   sel). L'ancien Nœud refuse dès lors toute écriture de l'Utilisateur
   (`Failure` `Migrated` portant l'avis) et continue de servir la lecture
   au nouveau Nœud. Ancien Nœud injoignable : le Connecteur bascule quand
   même (le gel n'a plus d'objet) et renvoie le gel avec la libération
   (étape 5). Avant le gel, il se met à jour sur la dernière racine validée
   par les autres appareils, pour vérifier la bonne version.
2. **Dernière passe** : le nouveau Nœud récupère les blocs écrits depuis
   sa passe précédente.
3. **Vérification** : le Connecteur vérifie, par `BlockStatus`, que le
   nouveau Nœud détient chaque bloc de l'arborescence de la **version
   courante, lue par le Connecteur lui-même** (jamais d'après l'ancien
   Nœud, qui pourrait servir une version ancienne). Un bloc manquant que le
   Connecteur garde dans sa copie locale
   ([`protocols.dispersion-transactionnelle`](dispersion-transactionnelle.md#copie-locale))
   est renvoyé au nouveau Nœud ; s'il manque encore des blocs après
   3 minutes, la bascule échoue (`Failed`) : la migration est annulée
   auprès des deux Nœuds, le gel est levé et la page l'explique.
4. **Validation** : `CommitRoot` de cette racine, avec son descripteur
   scellé, chez le nouveau Nœud ; celui-ci disperse une nouvelle parité
   vers **ses propres partenaires** (pouvant recouper, en tout ou partie,
   les précédents) selon le protocole transactionnel standard
   ([`protocols.dispersion-transactionnelle`](dispersion-transactionnelle.md))
   et publie une nouvelle entrée DHT `DispersalManifest`, sous sa propre
   `sig_pub_dispersal`. Ce premier `CommitRoot` clôt la migration chez le
   nouveau Nœud. Le Connecteur publie l'entrée User avec le nouvel
   attachement. L'ancienne entrée `DispersalManifest` devient
   **orpheline** et suit le régime d'expiration standard : sans
   republication, elle expire au plus tard après 6 mois.
5. **Libération** : le Connecteur qui a conduit la migration envoie
   `ConcludeMigration` à l'ancien Nœud, qui libère les blocs de
   l'Utilisateur (avis de suppression à ses partenaires,
   [`protocols.tombstones`](tombstones.md)) et ne garde que l'avis,
   6 mois. Ancien Nœud injoignable à ce moment : le Connecteur garde la
   libération en attente et l'envoie quand il réapparaît.

**Autres appareils de l'identité** : une écriture refusée avec `Migrated`
présente l'avis ; l'appareil vérifie sa signature (sa propre identité),
se rattache au nouveau Nœud (adresses et sel de l'avis, ou entrée User si
l'ancien Nœud a disparu), puis rejoue ses modifications en attente sur la
nouvelle racine ([`protocols.write-queue`](write-queue.md#resolution-de-conflit)).
Il ne libère jamais rien chez l'ancien Nœud. Les blocs envoyés à l'ancien
Nœud mais pas encore validés restent dans sa copie locale jusqu'à leur
validation ([`protocols.dispersion-transactionnelle`](dispersion-transactionnelle.md#copie-locale)).

## Annulation {: #annulation }

Possible jusqu'à la bascule (étape 4), depuis la page « Changer de Nœud ».
Le Connecteur envoie `CancelMigration` aux deux Nœuds : le nouveau abandonne
le transfert, libère les blocs reçus et le compte ; l'ancien révoque
l'autorisation et lève le gel. L'identité reste sur l'ancien Nœud, sans
interruption ; il pourra plus tard se rattacher de nouveau au Nœud
abandonné, avec la même identité. Ce que garde le Nœud abandonné, que la page explique avant
de confirmer :

| Voie utilisée avant l'annulation | Ce que le Nœud abandonné a pu obtenir |
|---|---|
| Transfert direct seulement | Des copies de blocs chiffrés, illisibles ; leur libération est demandée, sans moyen de vérifier qu'elle est faite. |
| Reconstruction (`HandoffDispersal` envoyé) | En plus, `K_dispersal_content` : il peut lire la structure du catalogue de dispersion de l'ancien attachement (stripes, hashes, partenaires) tant que le sel d'attachement ne change pas : l'annulation lance donc une [rotation du sel d'attachement](../05-securite/rotation-attachement.md) avec l'ancien Nœud, sans changer d'identité. Ce qu'il a déjà lu ne s'efface pas ; il ne peut plus en suivre les évolutions. Le contenu des fichiers lui reste illisible. |

## Limite résiduelle

L'entrée DHT `DispersalManifest` porte une durée de vie de 6 mois — si le
Nœud d'origine est réellement hors service, elle expire dans la même
fenêtre que son entrée `Node`. Le risque résiduel porte sur l'érosion des
blocs de parité chez les partenaires pendant cette fenêtre : si trop de
partenaires ont été purgés sans réparation avant l'expiration, le nombre de
fragments récupérables peut passer sous le seuil k.

## Variante : perte sans compromission

Voir [`securite.incidents-compromissions`](../05-securite/incidents-compromissions.md#variante-perte-sans-compromission)
pour le cas où l'opérateur a perdu l'accès matériel sans compromission
avérée — les partenaires d'origine sont alors conservés plutôt que
renouvelés.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
