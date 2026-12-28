---
id: agilite.migration-vehicule
kind: narrative
title: "Véhicule de Migration (Réutilisation)"
section: "§8.5"
status: draft
verified_by: []
---

# Véhicule de Migration

Le passage au mode hybride n'a demandé **aucune migration** : S3m n'était pas
en production ([`agilite.tag-hybride`](tag-hybride.md)). Cette page ne sert
qu'à un **changement d'algorithme ultérieur**, une fois S3m en service. Il
réutiliserait les mécanismes existants, sans en ajouter :

- **Nœud** : nouvelle identité, annoncée par le `migration_pointer` signé avec
  la clé de secours — voir
  [`securite.incidents-compromissions`](../05-securite/incidents-compromissions.md) ;
- **Utilisateur** : changement d'identité, avec la chaîne des anciennes clés —
  voir [`crypto.master-key-chain`](../03-crypto/master-key-chain.md).

La procédure est celle d'une identité compromise ; seul le déclencheur change.
Les blocs, chiffrés par des clés symétriques, ne sont pas concernés.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
