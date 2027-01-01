---
id: network.PhraseEvent
kind: schema
title: "PhraseEvent"
section: "§3.11"
fbs_source: "schemas/network/UserEntry.fbs#PhraseEvent"
status: draft
verified_by: [phrase_history::events_from_every_device_are_gathered]
---

# PhraseEvent

Table source : `schemas/network/UserEntry.fbs#PhraseEvent` (ajout du 2027-01-01).

## Champs

```
--8<-- "network/PhraseEvent.table.md"
```

Une ligne de l'historique d'affichage de la phrase de récupération, portée par le
champ `phrase_events` de
[`network.UserEntryPlaintext`](UserEntryPlaintext.md) : elle n'existe que chiffrée
sous `K_self`, lisible par l'Utilisateur sur ses seuls appareils. `device_id` est
celui de [`network.DeviceRecord`](DeviceRecord.md).

**Fusion entre appareils** : réunion des lignes, sans doublon, dans l'ordre des
dates ; 64 au plus. Aucune ligne n'est jamais retirée par un autre appareil. Une
ligne d'un type inconnu est ignorée. Les règles d'affichage et de vérification sont
dans
[`deploiement.packaging`](../../07-deploiement/packaging.md#historique-phrase).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
