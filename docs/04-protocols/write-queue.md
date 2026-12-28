---
id: protocols.write-queue
kind: narrative
title: "Écriture Hors-Ligne — WriteQueue"
section: "§3.12.2"
status: draft
verified_by: []
---

# Écriture Hors-Ligne — File d'Attente Locale (`WriteQueue`)

Permet l'écriture (création, modification, suppression) même Nœud
injoignable — coupure réseau **totale** du Connecteur. Voir
[`fs.WriteQueue`](../02-schemas/fs/WriteQueue.md) pour la structure.

## Mécanisme

- **Écriture mise en file** : les nouveaux blocs sont chiffrés
  ([`crypto.k-block`](../03-crypto/k-block.md)) comme en fonctionnement
  normal et stockés temporairement en local ; la mutation FS correspondante
  est journalisée, horodatée, **sans** modifier `fs_root_hash`.
- **Lecture pendant la panne** : vue fusionnant le `UserManifest` local et
  la `WriteQueue` en attente.
- **Synchronisation au retour** : rejeu **strictement dans l'ordre
  d'horodatage** (upload des blocs, puis mutations FS). **Contrainte
  d'ordre impérative** : tous les `write_block` d'une chaîne doivent être
  confirmés avant que le `update_entry` qui les référence ne soit rejoué —
  aucune parallélisation ni réordonnancement autorisé, sous peine de
  pointeur orphelin.

## Résolution de conflit (multi-appareils) {: #resolution-de-conflit }

Le Nœud ne voit que des blocs opaques — il ne peut ni comparer leur
contenu, ni identifier quel fichier a changé. La détection est donc
**entièrement à la charge du Connecteur** : au moment de mettre en file, il
note `base_fs_root_hash` (voir
[`fs.WriteQueue`](../02-schemas/fs/WriteQueue.md)) ; à la synchronisation,
il compare au `fs_root_hash` réel. Une différence signale qu'un autre
appareil a écrit entre-temps. Résolution par **dernier écrit gagne**
(comparaison des `modified_at`,
[`fs.Attributes`](../02-schemas/fs/Attributes.md)) au niveau de chaque
élément concerné — le fichier perdant est conservé hors arborescence
(suffixe de conflit) plutôt que silencieusement écrasé.

Précisions d'implémentation (2026-11-23) :

- La racine écrite par l'autre appareil (et le sel qui permet de la lire)
  est relue dans l'entrée User
  ([`network.UserEntryPlaintext`](../02-schemas/network/UserEntryPlaintext.md)) ;
  si l'annuaire ne la donne pas encore, nouvel essai à la synchronisation
  suivante.
- Les modifications locales sont rejouées sur cette racine. Un élément
  modifié d'un seul côté prend cette modification ; modifié des deux, le
  `modified_at` le plus récent gagne et l'autre version est gardée sous
  « nom (conflit AAAA-MM-JJ HHhMM).ext » (UTC). Une suppression locale ne
  s'applique que si l'élément n'a pas changé de l'autre côté. Un dossier
  créé des deux côtés est fusionné.
- **Nœud qui a perdu une validation** : ne peut plus se produire, le Nœud
  écrit chaque validation sur disque avant de la confirmer
  ([`protocols.echange-blocs#commitroot-durable`](echange-blocs.md#commitroot-durable)).
  Le Connecteur ne cherche pas à le détecter : sans historique complet
  (purge, durée de conservation dépassée), il ne peut pas le distinguer
  d'une écriture d'un autre appareil.
- Cas particulier : un espace local neuf (changement de Nœud, nouvel
  appareil) qui a déjà des modifications avant d'avoir lu la racine se
  résout de la même façon, sans copie s'il n'y a pas de collision.

## Appareil au repos {: #appareil-au-repos }

Ajout du 2026-12-09. Un appareil qui n'a **aucune modification en attente**
relève toutes les 30 s, quand son Nœud est joignable, la racine courante
chez le Nœud (`CommitRoot` neutre, qui ne change rien). Si elle diffère de
la sienne **et que la sienne figure dans l'historique des versions du Nœud**
([`protocols.historique-versions`](historique-versions.md)) — preuve qu'un
autre appareil l'a remplacée —, il l'adopte : descripteur de racine gardé par le Nœud
([`crypto.k-self#k-root`](../03-crypto/k-self.md#k-root)), puis lecteur,
dossier synchronisé et Explorateur montrent la nouvelle version
([`protocols.acces-applicatif`](acces-applicatif.md), « Modifications
distantes »). Exceptions :

- **Modifications en attente** : rien n'est adopté ; la synchronisation
  suivante détecte la différence et applique la
  [résolution de conflit](#resolution-de-conflit).
- **Racine locale vide** (correction du 2026-12-28 ; appareil connecté avant le
  premier fichier) : elle n'entre jamais dans l'historique. La racine du Nœud
  est adoptée sans cette preuve : il n'y a rien à perdre.
- **Version ancienne servie par le Nœud** (la racine locale absente de son
  historique alors que la sienne y figure) : rien n'est adopté et l'alerte
  de retour en arrière s'affiche, comme pour un conflit.
- **Racine locale absente de l'historique du Nœud** (Nœud arrêté
  brutalement avant le 2026-12-09, historique désactivé, purgé
  ou injoignable) : rien n'est adopté ; l'appareil se met à jour à sa
  prochaine synchronisation, par la résolution de conflit.
- **Racine locale changée entre la lecture et l'adoption** : la relève
  suivante recommence.
- **Modification massive** (ajout du 2026-12-11) : avant d'adopter, l'appareil
  compte les éléments modifiés ou supprimés ; au-delà du seuil, il n'adopte
  pas et fait bloquer l'espace
  ([`protocols.historique-versions#modification-massive`](historique-versions.md#modification-massive)).

## Taille limite {: #taille-limite }

`Q_max = 4 GiO` par défaut, paramétrable via le dashboard Connecteur. Ce
budget est **partagé** avec
[`protocols.espace-secours`](espace-secours.md) — seule la stratégie de
dispersion diffère selon la connectivité disponible.

Le budget `Q_max` et l'**espace de travail** de reconstitution des fichiers
([`protocols.ecriture-differee`](ecriture-differee.md)) sont **deux budgets
indépendants** : le second est plafonné par l'espace disque local libre
moins une réserve réglable (`workspace_reserve_bytes`), et non par
`Q_max`.

## Gestion du quota multi-Connecteurs

Voir [`protocols.quota-sync`](quota-sync.md) pour le cas où plusieurs
Connecteurs du même Utilisateur écrivent hors-ligne en parallèle.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
