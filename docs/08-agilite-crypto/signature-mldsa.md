---
id: agilite.signature-mldsa
kind: narrative
title: "Signature : Ed25519 et ML-DSA"
section: "§8.3"
status: draft
verified_by: []
---

# Signature : Ed25519 et ML-DSA

Toute signature hybride en contient deux, Ed25519 et ML-DSA-65, sur les mêmes
octets. **Les deux doivent être valides.** Les libellés de signature
([`network.dht-directory`](../01-network-dht/dht-directory.md)) ne changent
pas.

## Clés

La graine de chaque clé de signature reste celle d'aujourd'hui (32 octets).
La paire ML-DSA en est tirée, de façon déterministe (FIPS 204) :

```
graine_mldsa = KDF(graine_ed25519, "mldsa65-keygen")
```

Casser Ed25519 donne le scalaire, pas la graine : la paire ML-DSA n'en est
pas affaiblie.

## Identifiant de clé {: #identifiant }

Une clé publique hybride fait 1 984 octets. Partout où une clé qui ne fait
que signer est publiée ou comparée, on emploie son **identifiant** de
32 octets :

```
id = SHA-256(0x02 ‖ clé publique Ed25519 (32) ‖ clé publique ML-DSA-65 (1 952))
```

L'identifiant engage les deux clés. Publier la seule clé Ed25519 ne
suffirait pas : qui la casserait signerait lui-même une clé ML-DSA de son
choix.

Clés concernées : `sig_pub_user`, `sig_pub_dispersal`, `sig_pub_emergency`,
`sig_pub_share`, `pub_node_announce`, `pub_node_recovery`, `grant_pub`.

## Identités {: #identites }

`node_id` et `user_id` restent la clé Ed25519 de l'identité. C'est elle que
`libp2p` authentifie (`PeerId`) et que [`K_attach`](k-attach-kem.md) convertit
en X25519. Une signature faite par une identité se vérifie en trois temps :

1. la clé Ed25519 jointe est celle de l'identité ;
2. les deux signatures sont valides ;
3. l'identifiant de la clé jointe est celui **retenu au premier contact**.

| Signataire | Vérificateur | Identifiant retenu |
|---|---|---|
| Utilisateur | son Nœud | dans l'attachement, lié à `K_attach` |
| Nœud | ses Connecteurs | avec sa clé ML-KEM, publié dans [`network.AttachmentRecord`](../02-schemas/network/AttachmentRecord.md) |
| Nœud | ses partenaires | premier échange signé, gardé avec le compte du partenaire |
| Nœud | pairs de l'annuaire | l'entrée déjà détenue : une autre clé hybride est refusée |
| Utilisateur | ses autres appareils | recalculé depuis la phrase |

**Limite** : au tout premier contact, la confiance repose sur Ed25519 seul,
comme le transport `libp2p`. Qui casserait Ed25519 pourrait alors se faire
passer pour un Nœud encore inconnu du vérificateur. Il ne pourrait pas
remplacer un Nœud, un partenaire ou un Utilisateur déjà connu. La limite
tombera quand `libp2p` acceptera des identités post-quantiques.

## Format {: #format }

La clé publique accompagne la signature, soit 5 357 octets :

| Champ | Octets |
|---|---|
| clé publique Ed25519 | 32 |
| clé publique ML-DSA-65 | 1 952 |
| signature Ed25519 | 64 |
| signature ML-DSA-65 | 3 309 |

Le vérificateur contrôle la longueur, puis l'identifiant attendu (ou la clé
Ed25519 de l'[identité](#identites)), puis les deux signatures. La validation
d'un appareil par clé de sécurité ([`securite.mfa`](../05-securite/mfa.md))
suit WebAuthn et n'est pas concernée.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
