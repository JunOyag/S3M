---
id: agilite.kem-vs-nike
kind: narrative
title: "Contrainte Structurelle : un KEM n'est pas un NIKE"
section: "§8.1"
status: draft
verified_by: []
---

# Contrainte Structurelle : un KEM n'est pas un NIKE

S3m combine chaque primitive asymétrique classique avec son équivalent
post-quantique normalisé : X25519 avec ML-KEM-768 (FIPS 203), Ed25519 avec
ML-DSA-65 (FIPS 204). Ce **mode hybride est le seul accepté** (décision du
2026-12-28, voir [`agilite.tag-hybride`](tag-hybride.md)).

## X25519 est un NIKE

Les deux parties calculent le même secret **indépendamment**, sans rien
s'échanger. [`crypto.k-attach`](../03-crypto/k-attach.md) reposait
entièrement sur cette propriété.

## ML-KEM est un KEM

Structurellement asymétrique : l'Initiator encapsule un secret avec la clé
publique du Responder et obtient `(shared_secret, kem_ciphertext)` ; le
Responder doit **recevoir** `kem_ciphertext` pour décapsuler. Aucun KEM
post-quantique normalisé ne reproduit le calcul « chacun de son côté » de
X25519 : c'est une contrainte du problème mathématique sous-jacent (réseaux
euclidiens), pas un détail d'implémentation.

Deux conséquences, traitées par
[`agilite.k-attach-kem`](k-attach-kem.md) : le Nœud conserve
`kem_ciphertext`, et le Connecteur doit pouvoir retrouver le secret qu'il a
encapsulé.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
