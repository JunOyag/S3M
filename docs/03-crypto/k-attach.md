---
id: crypto.k-attach
kind: narrative
title: "K_attach — Métadonnées de Dispersion"
section: "§3.8"
status: draft
verified_by: []
---

# K_attach — Métadonnées de Dispersion

Clé partagée **Nœud ↔ Connecteur**, propre à un attachement (User, Node)
donné. Chiffre exclusivement le contenu du
[`dispersal.DispersalManifest`](../02-schemas/dispersal/DispersalManifest.md)
— jamais le contenu réel des blocs (ça, c'est le rôle de
[`crypto.k-block`](k-block.md)).

## Dérivation

`K_attach` combine deux secrets, l'un classique (X25519), l'autre
post-quantique (ML-KEM-768) :

```
K_attach = KDF(X25519(…) ‖ secret_ML-KEM, "attach-hybrid", salt, pub_node_kem, kem_ciphertext, signataire)
```

Le détail de la partie ML-KEM (clé du Nœud, aléa dérivé, chiffré) est dans
[`agilite.k-attach-kem`](../08-agilite-crypto/k-attach-kem.md#derivation).

Pour la partie X25519, les identités (`priv_user`/`pub_user`,
`priv_node`/`pub_node`) sont des paires Ed25519. Pour éviter de mélanger
primitives de signature et d'échange de clé, chaque partie convertit sa
paire avant l'échange :

```
priv_user_x25519 = ed25519_to_x25519(priv_user)
pub_node_x25519  = ed25519_to_x25519(pub_node)
```

Le `salt` (16 octets) est fixé par le **Connecteur** au moment de
l'attachement. Il remet au Nœud l'**attachement**
`salt ‖ kem_ciphertext ‖ signataire` (1 136 octets), conservé dans
[`node.AttachedUser`](../02-schemas/node/AttachedUser.md). De son côté, il
garde le `salt` et la clé ML-KEM du Nœud dans l'historique `attachments` de
l'entrée DHT User (voir
[`network.dht-directory`](../01-network-dht/dht-directory.md)). Le sel peut
être renouvelé sans changer d'identité
([`securite.rotation-attachement`](../05-securite/rotation-attachement.md)).

!!! note "Pourquoi convertir Ed25519 → X25519 plutôt qu'utiliser directement une paire X25519 ?"
    Réutiliser une même paire de clés pour signature (Ed25519) et échange
    (X25519 brut) est un mélange de primitives à proscrire. La conversion
    birationnelle standard permet de dériver les deux usages depuis une
    **seule** seed BIP-39, sans clé supplémentaire à gérer — cohérent avec
    [`deploiement.disaster-recovery`](../07-deploiement/disaster-recovery.md).

## Reconstruction côté Nœud — sans consultation DHT

`pub_user` est stocké directement comme `user_id` dans
[`node.AttachedUser`](../02-schemas/node/AttachedUser.md) (pas un identifiant
opaque séparé), et l'attachement y est également conservé. Le Nœud dispose donc
localement des deux seules données externes nécessaires : aucune requête DHT
n'est requise pour re-dériver `K_attach` à tout moment.

## Portée de signature dérivée

```
sig_priv_dispersal = KDF(K_attach, "dispersal-signing")
```

Les deux parties peuvent calculer cette paire, mais **seul le Nœud signe**
en fonctionnement normal — voir
[`protocols.dispersion-transactionnelle`](../04-protocols/dispersion-transactionnelle.md)
et [`protocols.suppression-dispersal`](../04-protocols/suppression-dispersal.md)
pour la justification de cette asymétrie et ses implications en migration.

## Clés dérivées de K_attach

`K_attach` sert elle-même de racine à d'autres clés à portée plus étroite —
détaillées sur leur propre page plutôt que redites ici :

- [`crypto.k-dispersal`](k-dispersal.md) — chiffrement des blocs internes de
  l'arbre d'index (`K_dispersal_content` / `K_dispersal_block`)
- espace de secours (`K_emergency_content`, `sig_priv_emergency`) — voir
  [`protocols.espace-secours`](../04-protocols/espace-secours.md)

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
