---
id: node.SecurityKey
kind: schema
title: "SecurityKey"
section: "securite.mfa"
fbs_source: "schemas/node/SecurityKey.fbs#SecurityKey"
status: draft
verified_by: []
---

# SecurityKey

Table source : `schemas/node/SecurityKey.fbs#SecurityKey` (ajout du 2026-12-23).

## Champs

```
--8<-- "node/SecurityKey.table.md"
```

Clé de sécurité enregistrée comme facteur MFA. Écrite et lue par le Nœud
seul : dans [`node.AttachedUser`](AttachedUser.md) pour un Utilisateur, dans
[`network.NodeConfigBackup`](../network/NodeConfigBackup.md) pour
l'opérateur. Règles : [`securite.mfa`](../../05-securite/mfa.md).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
