---
id: network.KeyUpgradePayload
kind: schema
title: "KeyUpgradePayload"
section: "§8.5"
fbs_source: "schemas/network/DhtEnvelope.fbs#KeyUpgradePayload"
status: draft
verified_by: []
---

# KeyUpgradePayload

Table source : `schemas/network/DhtEnvelope.fbs#KeyUpgradePayload` (ajout du 2026-12-28).

## Champs

```
--8<-- "network/KeyUpgradePayload.table.md"
```

Contenu signé d'un avis de changement de clé, porté par
[`network.SignedKeyUpgrade`](SignedKeyUpgrade.md). Il ne contient ni date ni
numéro d'ordre : `new_algorithm` ne peut qu'augmenter, ce qui écarte le rejeu.
Règles : [`agilite.migration-vehicule`](../../08-agilite-crypto/migration-vehicule.md#avis).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
