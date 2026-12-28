---
id: agilite.signature-mldsa
kind: narrative
title: "Signature : Remplacement Direct (Ed25519 → ML-DSA)"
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

Une clé publique hybride fait 1 984 octets. Partout où une clé de signature
est publiée ou comparée, on emploie son **identifiant** de 32 octets :

```
id = SHA-256(0x02 ‖ clé publique Ed25519 (32) ‖ clé publique ML-DSA-65 (1 952))
```

L'identifiant engage les deux clés. Publier la seule clé Ed25519 ne
suffirait pas : qui la casserait signerait lui-même une clé ML-DSA de son
choix.

## Format {: #format }

La clé publique accompagne la signature, soit 5 357 octets :

| Champ | Octets |
|---|---|
| clé publique Ed25519 | 32 |
| clé publique ML-DSA-65 | 1 952 |
| signature Ed25519 | 64 |
| signature ML-DSA-65 | 3 309 |

Le vérificateur contrôle la longueur, puis l'identifiant attendu, puis les
deux signatures.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
