---
id: agilite.tag-hybride
kind: narrative
title: "Tag d'Algorithme & Mode Hybride"
section: "§8.4"
status: draft
verified_by: []
---

# Tag d'Algorithme & Mode Hybride

## `key_algorithm` {: #key_algorithm }

| Tag | Algorithmes | Accepté |
|---|---|---|
| 0 | Ed25519 / X25519 seuls | non |
| 1 | ML-DSA / ML-KEM seuls | non |
| **2** | **hybride : les deux ensemble** | **oui, seul** |

Le mode hybride est le **format unique** (décision du 2026-12-28) : S3m n'est
pas en production, aucune identité ni donnée existante n'est à convertir. Il
n'y a donc ni option, ni négociation, ni double format. Un format unique
écarte aussi les attaques par repli vers l'algorithme le plus faible.

Le tag reste écrit pour permettre un changement ultérieur. Deux formats ne
coexisteront que pendant une **transition datée**, toujours sans négociation :
[`agilite.migration-vehicule`](migration-vehicule.md). Les tags 0 et 1 sont
rejetés « algorithme non supporté ». Un tag supérieur à 2 est rejeté « plus
récent : mise à jour nécessaire ».

## Pourquoi hybride

ML-KEM et ML-DSA sont récents. Si une faiblesse y était découverte, X25519 et
Ed25519 protégeraient encore ; si un ordinateur quantique cassait ces
derniers, ML-KEM et ML-DSA protégeraient toujours. Voir
[`agilite.k-attach-kem`](k-attach-kem.md) et
[`agilite.signature-mldsa`](signature-mldsa.md).

## Mise en service {: #mise-en-service }

En service depuis le 2026-12-28 : `K_attach`, toutes les signatures et
l'identité prouvée par la VDF. Ce qui reste classique, faute de prise en
charge par `libp2p` ou parce que l'échange est ponctuel, est listé dans
[`agilite.k-attach-kem`](k-attach-kem.md#limites) et
[`agilite.signature-mldsa`](signature-mldsa.md#identites).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
