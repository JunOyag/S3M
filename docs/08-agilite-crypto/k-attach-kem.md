---
id: agilite.k-attach-kem
kind: narrative
title: "Redesign de K_attach en mode KEM"
section: "§8.2"
status: draft
verified_by: []
---

# Redesign de K_attach en mode KEM

`K_attach` combine le secret X25519 et un secret ML-KEM-768. Il faut casser
**les deux** pour lire ce qu'il protège : une copie du trafic ou des entrées
DHT faite aujourd'hui reste illisible pour un futur ordinateur quantique.

## Clé ML-KEM du Nœud {: #cle-noeud }

```
graine = KDF(priv_node, "mlkem768-keygen", —, u8(0)) ‖ KDF(priv_node, "mlkem768-keygen", —, u8(1))
(pub_node_kem, priv_node_kem) = ML-KEM-768.KeyGen(graine)      # graine d ‖ z, FIPS 203
```

`pub_node_kem` fait 1 184 octets. La paire se retrouve depuis la phrase du
Nœud : rien de plus à sauvegarder.

Le Connecteur la demande au Nœud (`NodeKeys`, sans identifiant) avant son
premier rattachement. La réponse est signée par `priv_node` sous le libellé
`"s3m/sig/node-keys/v1"` ; une clé que le Nœud attendu n'a pas signée est
refusée. Il la garde ensuite sur l'appareil et la publie avec l'attachement
([`network.AttachmentRecord`](../02-schemas/network/AttachmentRecord.md)).

## Dérivation {: #derivation }

```
# Connecteur — à l'attachement, puis à tout moment :
aléa = KDF(priv_user, "mlkem768-encaps", salt, pub_node_kem)
(secret_pq, kem_ciphertext) = ML-KEM-768.Encaps(pub_node_kem, aléa)

# Nœud — à tout moment :
secret_pq = ML-KEM-768.Decaps(priv_node_kem, kem_ciphertext)

# Les deux :
K_attach = KDF(X25519(…) ‖ secret_pq, "attach-hybrid", salt, pub_node_kem, kem_ciphertext, signataire)
```

- `signataire` est l'identifiant (32 octets) de la clé de signature hybride de
  l'Utilisateur ([`agilite.signature-mldsa`](signature-mldsa.md#identites)).
  Lié à `K_attach`, il ne peut pas être remplacé en chemin.
- `salt ‖ kem_ciphertext ‖ signataire` (1 136 octets) est remis au Nœud à l'attachement, à
  chaque renouvellement du sel et à chaque changement d'identité. Le Nœud le conserve : il
  redérive `K_attach` localement, sans nouvel échange.
- Un `kem_ciphertext` altéré ne produit pas d'erreur : ML-KEM rend alors un
  autre secret, donc un autre `K_attach`, et la preuve d'authentification du
  Connecteur échoue.

- Le Nœud ne rend aux appareils que le sel (`Attached`, `SaltRotated`) : ils
  recalculent le reste.

## Le Connecteur ne conserve aucun secret {: #re-derivation }

Avec un aléa tiré au hasard, le Connecteur ne pourrait plus recalculer
`K_attach` : il aurait fallu conserver `shared_secret`, chiffré sous
`K_self`. L'aléa est donc **dérivé** de `priv_user`, du sel et de la clé du
Nœud. Le Connecteur retrouve le même secret avec sa phrase, le `salt` et
`pub_node_kem`. Il conserve cette clé publique avec l'attachement, pour les
anciens Nœuds dont l'entrée DHT a expiré.

- `priv_user` est la **graine** Ed25519. Casser Ed25519 donne le scalaire,
  issu de SHA-512 de cette graine, pas la graine : l'aléa reste secret.
- Un sel neuf donne un aléa neuf. Le même aléa ne sert jamais pour deux
  clés de Nœud, puisque `pub_node_kem` entre dans sa dérivation.
- FIPS 203 demande un aléa venant d'un générateur approuvé : cette
  dérivation s'en écarte volontairement. S3m ne revendique pas la
  conformité FIPS.

## Ce qui reste classique {: #limites }

**Le chiffrement de transport** (Noise, QUIC) dépend de `libp2p`. Un trafic
enregistré aujourd'hui y reste exposé : métadonnées, pas contenu des fichiers,
déjà chiffré avec des clés symétriques.

Deux échanges ne sont plus classiques depuis le 2026-12-29 :

- l'invitation d'un Utilisateur à un partage emploie X25519 **et** ML-KEM
  ([`protocols.partage`](../04-protocols/partage.md#invitation)). Une invitation
  envoyée avant reste exposée : renouveler le partage ;
- l'enveloppe de rotation remise à un autre appareil ajoute à X25519 un secret
  de l'ancienne phrase
  ([`securite.incidents-compromissions`](../05-securite/incidents-compromissions.md#cle-enveloppe)).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
