---
id: protocols.index-adaptatif
kind: narrative
title: "Arbre d'Index Adaptatif"
section: "§3.6"
status: draft
verified_by: []
---

# Arbre d'Index Adaptatif

Pour 1 TiO de données initiales (ratio 4x, voir
[`overview.architecture`](../00-overview/architecture.md)), il faut adresser
environ 2²⁶ ≈ 67 millions de blocs, soit ~4,19 millions de stripes (k=4). Une
structure plate est insuffisante de plusieurs ordres de grandeur — d'où
l'arbre adaptatif.

## Estimation de capacité

- [`dispersal.BlockEntry`](../02-schemas/dispersal/BlockEntry.md) sérialisé :
  ≈ **48 octets**.
- [`dispersal.Stripe`](../02-schemas/dispersal/Stripe.md) complète (N=16 pour
  k=4, coef=3) : ≈ **810 octets**.
- Un bloc de 64 KiO contient donc, avec marge de sécurité :
  **≤ 75 stripes par [`dispersal.IndexNode`](../02-schemas/dispersal/IndexNode.md)**
  (estimation). **Mesure** sur les types générés (Phase 3, `impl/protocol`,
  test `index::branching_factor_is_measured_for_n16`) : **F = 68** stripes
  complètes (N = 16) dans les 65 506 o de clair d'un bloc.

Avec F = 68 : 4,19M stripes / 68 ≈ 61 681 blocs feuilles ; / 68 ≈ 908
blocs de niveau 1 ; / 68 ≈ 14 blocs de niveau 2, qui tiennent dans une
seule racine. **3 niveaux d'indirection suffisent** pour
1 TiO par utilisateur, avec marge confortable au-delà.

## Croissance adaptative

Le [`dispersal.DispersalManifest`](../02-schemas/dispersal/DispersalManifest.md)
organise son catalogue en arbre — à petite échelle les `Stripe` sont
stockées directement à la racine ; au-delà de sa capacité, un niveau
d'indirection est ajouté, et ainsi de suite. **La profondeur ne grandit que
si nécessaire** (pas de profondeur fixe pré-allouée).

Chaque enfant de l'arbre est lui-même un `Stripe` complet (k fragments de
données + coef×k fragments de parité), pas un pointeur unique — la perte
d'un partenaire ne casse donc jamais un sous-arbre entier. Chiffrement de
chaque `IndexNode` enfant : voir
[`crypto.k-dispersal`](../03-crypto/k-dispersal.md).

## Réémission partielle {: #copy-on-write }

Ajout du 2026-12-05 (catalogues d'un million de fichiers). Une publication
ne réémet que les **feuilles dont un stripe a changé** (ajout, retrait,
fragment réparé), leurs ancêtres et la racine. Les autres nœuds sont repris
tels quels : même bloc, même sel, mêmes fragments
([`crypto.k-dispersal`](../03-crypto/k-dispersal.md)). Ajouter un stripe à
un catalogue de 262 000 stripes réémet ainsi 4 nœuds (≈ 3 Mio de fragments)
au lieu de l'arbre entier (≈ 3 Gio).

- **Feuilles stables** : une feuille est un groupe persistant de stripes,
  pas une tranche calculée par position. Les nouveaux stripes complètent la
  dernière feuille ; une feuille pleine (F stripes ; 60 dans
  l'implémentation, marge sur les 68 mesurés) en ouvre une nouvelle. Un
  stripe retiré fait réémettre sa feuille sans lui ; une feuille vide est
  retirée de son parent ; deux feuilles voisines qui tiennent ensemble
  dans F/2 stripes sont fusionnées. La même règle vaut à chaque niveau
  intermédiaire.
- **Numéros de partenaires stables** : un `partner_id`
  ([`dispersal.Partner`](../02-schemas/dispersal/Partner.md)) est attribué
  une fois et jamais réattribué ; son entrée reste dans la table tant
  qu'un nœud de l'arbre le cite. La table est portée par la racine, réémise
  à chaque publication : les adresses y sont toujours à jour.
- **Changement de `K_attach`** (rattachement, migration) : l'arbre entier
  est réémis.
- Après une restauration, le Nœud reprend les groupes tels qu'il les lit
  dans l'arbre publié.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
