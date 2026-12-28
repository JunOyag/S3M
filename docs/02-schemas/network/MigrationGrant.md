---
id: network.MigrationGrant
kind: schema
title: "MigrationGrant"
section: "protocols.migration-noeud"
fbs_source: "schemas/network/BlockExchange.fbs#MigrationGrant"
status: draft
verified_by: []
---

# MigrationGrant

Table source : `schemas/network/BlockExchange.fbs#MigrationGrant`.

## Champs

```
--8<-- "network/MigrationGrant.table.md"
```

Autorisation signée par l'Utilisateur (`SignedMigrationGrant`, signature hybride
par `priv_user` sur `L("s3m/sig/migration-grant/v1") ‖ grant`) de lire ses
blocs chez l'ancien Nœud au profit du seul `new_node_id`, 24 h au plus,
renouvelée toutes les 12 h par le Connecteur sous le même `migration_id`
tant que la migration dure. Lecture seule : rien n'est libéré sur sa
base. Le nouveau Nœud la présente dans un `MigrationCredential`. Règles :
[`protocols.echange-blocs`](../../04-protocols/echange-blocs.md#migration) ;
déroulé : [`protocols.migration-noeud`](../../04-protocols/migration-noeud.md#transfert-direct).

```
--8<-- "network/SignedMigrationGrant.table.md"
```
