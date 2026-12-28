---
id: network.SignedKeyUpgrade
kind: schema
title: "SignedKeyUpgrade"
section: "§8.5"
fbs_source: "schemas/network/DhtEnvelope.fbs#SignedKeyUpgrade"
status: draft
verified_by: []
---

# SignedKeyUpgrade

Table source : `schemas/network/DhtEnvelope.fbs#SignedKeyUpgrade` (ajout du 2026-12-28).

## Champs

```
--8<-- "network/SignedKeyUpgrade.table.md"
```

Avis de changement de clé, signé par l'ancienne et la nouvelle clé sur les
mêmes octets. Il est publié dans [`network.NodeEntry`](NodeEntry.md) et joint aux
échanges directs. Règles d'acceptation :
[`agilite.migration-vehicule`](../../08-agilite-crypto/migration-vehicule.md#avis).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
