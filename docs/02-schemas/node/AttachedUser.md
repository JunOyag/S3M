---
id: node.AttachedUser
kind: schema
title: "AttachedUser"
section: "§3.11"
fbs_source: "schemas/node/NodeManifest.fbs#AttachedUser"
status: draft
verified_by: []
---

# AttachedUser

Un utilisateur rattaché à ce Nœud.

## Champs

```
--8<-- "node/AttachedUser.table.md"
```

## `user_id` n'est pas un identifiant opaque

`user_id` n'est autre que `pub_user` (clé publique Ed25519 brute) — pas un
identifiant séparé. Combiné à `salt` (attachement `sel ‖ kem_ciphertext ‖ signataire`
remis par le Connecteur), le Nœud dispose directement des deux seules données
externes nécessaires pour re-dériver
[`crypto.k-attach`](../../03-crypto/k-attach.md) à tout moment, **sans
consultation de la DHT**.

## Attachement

`salt` porte l'attachement entier, soit 1 136 octets : le sel (16), le
chiffré ML-KEM (1 088), puis l'identifiant de la clé de signature hybride de
l'Utilisateur (32), voir
[`agilite.k-attach-kem`](../../08-agilite-crypto/k-attach-kem.md) et
[`agilite.tag-hybride`](../../08-agilite-crypto/tag-hybride.md). Il est vide
pour un Utilisateur ajouté par l'opérateur et pas encore venu
([rattachement manuel](../../04-protocols/partenariat-automatique.md#manuel)).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
