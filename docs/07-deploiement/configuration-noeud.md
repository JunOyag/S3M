---
id: deploiement.configuration-noeud
kind: narrative
title: "Configuration du Nœud : secrets chiffrés et sauvegarde dans l'annuaire"
section: "§7.1, §7.3"
status: draft
verified_by: []
---

# Configuration du Nœud : secrets chiffrés et sauvegarde dans l'annuaire

Ajout du 2026-12-23. Les réglages du Nœud qui aideraient un attaquant sont
chiffrés sur le disque. La configuration est aussi publiée, chiffrée, dans
l'entrée du Nœud dans l'annuaire : une restauration depuis la phrase la
retrouve.

## Clé {: #cle }

```
K_node_config = KDF(priv_node, "node-config")
```

[Convention KDF](../03-crypto/symmetric-suite.md#kdf-hkdf-sha256), sans sel ni
entrée publique. Elle est distincte de
[`K_node_self`](../03-crypto/k-node-self.md). Elle sert deux usages, séparés
par leur AAD :

| Chiffré | Libellé AAD |
|---|---|
| Fichier local des secrets | `"node-local-secrets"` |
| `config_ciphertext` de l'annuaire | `"dht-node-config"` |

Trame et AAD : celles des
[blobs chiffrés](../01-network-dht/dht-directory.md#blobs-chiffres), avec un
nonce aléatoire neuf à chaque écriture.

## Secrets chiffrés sur le disque {: #disque }

Le fichier `secrets.bin` du répertoire de données contient :

- **toute la section des [alertes](packaging.md#alertes)** : serveur,
  utilisateur et mot de passe SMTP, expéditeur, destinataires, webhook (son
  URL contient souvent un jeton) et fenêtre ;
- **le MFA des Utilisateurs** : secrets TOTP, empreintes des codes de secours,
  clés de sécurité, compteurs d'essais ;
- **le MFA de l'opérateur** : secret et état du TOTP, clés de sécurité,
  compteurs d'essais.

Ces données ne figurent plus ni dans `node.json`, ni dans `state.json`, ni
dans `operations-noeud.json`.

**Reste en clair** ce que le Nœud lit avant d'avoir sa phrase
([coffre local](packaging.md#coffre-local)) : chemins, volumes, ports, adresses
d'écoute, et le jeton de l'[API locale](packaging.md#api-locale), nécessaire
pour afficher l'écran de déverrouillage. Les réglages sans valeur pour un
attaquant restent aussi dans `node.json`, lisibles et modifiables à la main.

- **Écriture** : atomique (fichier temporaire, puis renommage).
- **Conversion** : au démarrage, des secrets trouvés en clair (version
  antérieure, ou section `alerts` ajoutée à la main) sont d'abord écrits dans
  `secrets.bin`, relus, puis retirés du fichier en clair. Un arrêt entre les
  deux étapes ne perd rien : la conversion recommence.
- **Traces** : l'ancien texte peut subsister sur le disque ou dans une
  sauvegarde. Après la conversion, le tableau de bord conseille de changer le
  mot de passe SMTP.
- **Nœud verrouillé** : aucune alerte ne peut partir par courriel ou webhook
  avant le déverrouillage.
- **Fichier illisible** (abîmé, ou écrit avec une autre phrase) : il est mis de
  côté, jamais effacé, et une alerte le signale au tableau de bord. Le Nœud
  reprend sa configuration dans l'annuaire et le MFA des Utilisateurs dans son
  [snapshot](disaster-recovery.md#snapshot). Tant que le MFA n'est pas
  retrouvé, les opérations des Utilisateurs qu'il protège sont **refusées** : un
  fichier abîmé ne vaut jamais « pas de MFA ». Le TOTP de l'opérateur, lui, est
  perdu : comme après une [restauration](#restauration).

## Publication dans l'annuaire {: #publication }

Le champ `config_ciphertext` de
[`network.NodeEntry`](../02-schemas/network/NodeEntry.md) porte un
[`network.NodeConfigBackup`](../02-schemas/network/NodeConfigBackup.md)
chiffré.

- **Publiés** : tous les réglages de `node.json` et des alertes, mot de passe
  SMTP compris, et les clés de sécurité de l'opérateur (leur partie publique).
- **Jamais publié** : le secret TOTP de l'opérateur. Chiffré sous une clé issue
  de la phrase, il serait lisible par qui la vole et ne protégerait plus de ce
  vol ([`deploiement.appairage-admin`](appairage-admin.md#administration)).
- **Non publiés**, car propres à la machine : `seed_file`, `identity_index`,
  `data_dir`, `volumes`, `listen`, `dht_listen`, `blocks_listen`, `api_port`,
  `admin_listen`, `public_ip`, `public_ip6`, `public_port`. Tout nouveau réglage est classé
  « publié » ou « propre à la machine » ; un test refuse un réglage non classé.
- **Non publiés**, car trop changeants : dernier pas TOTP, compteurs de
  signatures et d'essais.
- **MFA des Utilisateurs** : absent d'ici. Il est déjà dans le snapshot
  ([`node.AttachedUser`](../02-schemas/node/AttachedUser.md)).
- **Forme du clair** : `u32be(longueur) ‖ NodeConfigBackup ‖ zéros`, complété
  jusqu'au multiple de 4 096 o supérieur. La taille publiée ne révèle donc pas
  la longueur d'un réglage.
- **Limite** : 16 384 o. Au-delà, l'entrée est publiée avec la dernière
  configuration qui tenait, et le tableau de bord le signale.
- **Rythme** : 1 à 2 min après la dernière modification (vérifiée chaque
  minute), 11 min au plus après la première, puis à chaque
  [republication](../01-network-dht/dht-directory.md#expiration-et-republication)
  de l'entrée.
- **Compatibilité** : une version antérieure ignore ce champ ; la signature
  porte sur les octets transmis et reste valable.

## Restauration {: #restauration }

Pendant la [restauration automatique](disaster-recovery.md#automatique), la
configuration est appliquée dès que l'entrée du Nœud est lue (étape 3), avant
le snapshot et sans l'aide des partenaires.

- Les réglages publiés remplacent ceux de l'installation neuve. Ceux propres à
  la machine sont gardés.
- Ceux qui ne se changent pas en marche sont écrits dans `node.json` et
  s'appliquent au prochain démarrage ; l'accueil le signale.
- Un réglage inconnu ou invalide est ignoré et noté au journal ; les autres
  s'appliquent.
- Les clés de sécurité de l'opérateur sont actives aussitôt. Son TOTP est à
  activer de nouveau, avec un nouveau QR code et la preuve de la phrase ; un
  bandeau le demande, sauf si l'opérateur l'avait retiré (`totp_disabled`).
- Entrée sans `config_ciphertext`, ou champ indéchiffrable : la restauration
  continue avec les réglages par défaut, et le tableau de bord demande de
  vérifier les alertes et le MFA.
- Le [gel](disaster-recovery.md#automatique) de la restauration empêche une
  installation neuve d'écraser la configuration publiée.

## Limites {: #limites }

- **Phrase en clair sur le disque** : qui lit le disque lit aussi la phrase, et
  donc les secrets. Ce chiffrement vaut ce que vaut le
  [rangement de la phrase](packaging.md#coffre-local).
- **Phrase du Nœud volée** : la configuration publiée est lisible, mot de passe
  SMTP compris. L'annuaire n'efface rien à la demande : une ancienne copie peut
  subsister. Il faut donc un mot de passe d'application **dédié** aux alertes,
  à révoquer chez le fournisseur en cas de vol ; le formulaire le rappelle.
- **Programme malveillant** sous le compte du Nœud : non couvert.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
