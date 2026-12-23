---
id: network.NodeConfigBackup
kind: schema
title: "NodeConfigBackup"
section: "deploiement.configuration-noeud"
fbs_source: "schemas/network/NodeEntry.fbs#NodeConfigBackup"
status: draft
verified_by: []
---

# NodeConfigBackup

Table source : `schemas/network/NodeEntry.fbs#NodeConfigBackup` (ajout du 2026-12-23).

## Champs

```
--8<-- "network/NodeConfigBackup.table.md"
```

Clair du champ `config_ciphertext` de [`network.NodeEntry`](NodeEntry.md).
Seul le Nœud, par sa phrase, l'écrit et le lit. Contenu, chiffrement et
restauration :
[`deploiement.configuration-noeud`](../../07-deploiement/configuration-noeud.md#publication).

`settings_json` reste du JSON, et non une table : `node.json` définit déjà
ces réglages, et une version différente du Nœud ignore ceux qu'elle ne
connaît pas.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
