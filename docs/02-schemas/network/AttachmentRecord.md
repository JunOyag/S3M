---
id: network.AttachmentRecord
kind: schema
title: "AttachmentRecord"
section: "§3.8, §3.11"
fbs_source: "schemas/network/UserEntry.fbs#AttachmentRecord"
status: draft
verified_by: []
---

# AttachmentRecord

Table source : `schemas/network/UserEntry.fbs#AttachmentRecord` (V3).

## Champs

```
--8<-- "network/AttachmentRecord.table.md"
```

Un attachement, courant ou passé, du User à un Nœud : de quoi re-dériver
[`crypto.k-attach`](../../03-crypto/k-attach.md) depuis la seed seule
(`node_id`, `salt`, `node_keys`). `node_keys` réunit la clé publique ML-KEM du
Nœud (1 184 octets) et l'identifiant de sa clé de signature (32) : les garder ici permet la re-dérivation même si le Nœud a disparu
([`agilite.k-attach-kem`](../../08-agilite-crypto/k-attach-kem.md#re-derivation)).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
