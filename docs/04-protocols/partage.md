---
id: protocols.partage
kind: narrative
title: "Partage de Fichiers et de Dossiers"
section: "§3.12.6"
status: draft
verified_by: []
---

# Partage de Fichiers et de Dossiers

Fonctionnalité ajoutée le 2026-11-22. Un propriétaire confie **en lecture**
un fichier, ou un dossier avec toute son arborescence, à un Utilisateur
S3m désigné ou par un lien S3m. Le partage ne révèle **ni la clé maîtresse
ni aucune clé hors de l'élément partagé**, et suit les modifications de
l'élément. Étapes suivantes, hors de cette page : espace partagé en
écriture (droits de modification et de suppression, Utilisateurs S3m
seulement), menu contextuel de l'Explorateur, accès depuis un navigateur.

## Clés d'élément {: #cles-element }

Chaque version d'un fichier ou d'un répertoire a sa clé d'élément,
dérivée de la clé maîtresse ; les clés de ses blocs en dérivent
([`crypto.k-block`](../03-crypto/k-block.md)) :

```
K_elem  = KDF(master_key[version], "element", encryption_salt)
K_block = KDF(K_elem, "block", —, u32(index_du_bloc))
```

Chaque entrée d'un répertoire ([`fs.DirectoryEntry`](../02-schemas/fs/DirectoryEntry.md))
porte la clé d'élément de l'enfant, chiffrée sous celle du répertoire :

```
K_child_wrap = KDF(K_elem du répertoire, "child-wrap")
wrapped_key  = Encrypt(K_child_wrap, K_elem de l'enfant)   // 12 + 32 + 16 = 60 o
AAD          = L("s3m/child-key") ‖ encryption_salt de l'enfant
```

Qui détient la clé d'un répertoire lit donc toute son arborescence, et
rien d'autre ; le propriétaire, lui, redérive tout de la clé maîtresse.
Ce changement de dérivation n'est pas rétrocompatible : il a été accepté
le 2026-11-22, le projet n'étant pas en production.

## Secret et clés d'un partage {: #cles }

Un partage = un destinataire (ou un lien) ; chacun a son secret `S`
(32 o d'un CSPRNG), tiré à la création :

| Valeur | Dérivation | Usage |
|---|---|---|
| `share_id` | `SHA-256(L("s3m/share-id") ‖ S)` | identifiant connu du Nœud (autorisation, retrait) |
| `K_share_content` | `KDF(S, "share-content")` | chiffre le pointeur du partage |
| `sig_priv_share` | graine `KDF(priv_user, "share-signing", —, share_id)` | signe l'entrée de l'annuaire ; **propriétaire seul** |
| clé de l'annuaire | `SHA-256(sig_pub_share ‖ "share")` | recherche de l'entrée |

Le **jeton de partage** transmis au destinataire est `S ‖ sig_pub_share`
(64 o). `S` permet de lire, `sig_pub_share` de vérifier que l'entrée vient
du propriétaire : un destinataire ne peut pas réécrire le pointeur.

## Pointeur vivant dans l'annuaire {: #pointeur }

Entrée [`network.ShareEntry`](../02-schemas/network/ShareEntry.md)
([`network.dht-directory`](../01-network-dht/dht-directory.md#champs-publies)),
signée par `sig_priv_share`, `seq` strictement croissant. Son contenu
chiffré, `SharePointer`, donne la version courante : `first_block_hash`,
`element_key` (la `K_elem` de cette version), nom, taille, Nœud du
propriétaire et ses adresses, autorisation de lecture. Le Connecteur du
propriétaire le republie **à chaque synchronisation qui change
l'élément** (nouvelle version, donc nouvelle clé d'élément) et toutes les
2 592 000 s ; TTL 15 552 000 s. Un élément renommé ou déplacé reste suivi
tant que le Connecteur le retrouve ; supprimé, le partage passe à
`revoked`.

## Lecture chez le Nœud du propriétaire {: #lecture }

Le propriétaire signe une **autorisation de partage** (`SignedShareGrant`
de [`protocols.echange-blocs`](echange-blocs.md)) : son `user_id`, le Nœud
qui la sert, `share_id`, expiration facultative. N'importe quel Connecteur
la présente (`ShareCredential`) pour lire par `GetBlock` les blocs de ce
propriétaire. Le Nœud vérifie la signature par `pub_user` d'un de ses
Utilisateurs, avec la clé hybride de son attachement, l'expiration et la liste des partages retirés, puis sert
avec un débit limité (1 000 blocs par minute et par partage). Il ne voit
que du chiffré : il ne sait ni ce qui est partagé ni avec qui.

## Destinataire {: #destinataire }

- **Utilisateur S3m** : le propriétaire désigne le destinataire par son
  [code de contact](#code-de-contact), dont il vérifie l'empreinte, ou par le
  pseudo du contact qui l'a déjà. L'[invitation](#invitation) `S3MS2:…`
  chiffre le jeton pour lui seul. Le propriétaire la transmet par le moyen de son choix (courriel, messagerie) ; seul le
  destinataire peut l'ouvrir.
- **Lien S3m** : `s3m://partage#<base32(jeton)>`. Le jeton est après le
  `#` : il n'est jamais envoyé à un serveur. Qui détient le lien lit ; il
  s'ouvre dans n'importe quelle installation de S3m, même sans compte.

## Code de contact {: #code-de-contact }

Ajout du 2026-12-29 (validé par l'utilisateur). Le `user_id` donne la clé
X25519 d'un Utilisateur, pas sa clé ML-KEM. Il la remet donc avec son
identifiant, dans un texte à copier ou un [QR code animé](#qr-anime) :

```
clé ML-KEM = ML-KEM-768.KeyGen(graine tirée de priv_user)        # comme celle du Nœud
corps      = user_id (32 o) ‖ n (u8) ‖ n × (key_algorithm (u8) ‖ longueur (u16 BE) ‖ clé)
code       = "S3MC1:" ‖ base32(corps ‖ Ed25519(priv_user, L("s3m/sig/contact-card/v1") ‖ corps))
```

La clé se retrouve avec la phrase : rien de plus à sauvegarder. Le code fait
environ 2 000 caractères ; espaces et retours à la ligne sont ignorés.

- **Une clé retenue ne change pas** : pour un même `user_id` et un même
  algorithme, une autre clé est refusée. Ed25519 suffit donc pour signer le
  code : la falsifier demanderait un ordinateur quantique au moment du premier
  échange.
- **Aucun repli** : sans la clé du destinataire, l'invitation est refusée et
  S3m dit quel code demander. Un identifiant seul reste accepté pour ajouter un
  contact.
- **Échange automatique** : chaque pointeur porte le code de son propriétaire
  (`owner_card`). Le destinataire peut l'inviter à son tour sans rien lui
  demander, y compris après une rotation d'identité du propriétaire.
- **Conservation** : [`deploiement.contacts`](../07-deploiement/contacts.md#cles).
- **Plusieurs clés** : le code en porte deux pendant un changement d'algorithme
  ([`agilite.migration-vehicule`](../08-agilite-crypto/migration-vehicule.md#invitations)).
  Une clé d'algorithme inconnu est ignorée ; un code qui n'en a aucune connue
  demande de mettre S3m à jour.

### QR code animé {: #qr-anime }

Ajout du 2027-01-01 (validé par l'utilisateur). Un code de contact tient dans un
QR code, mais de 125 × 125 points : une caméra n'en lit rien dès que l'image est un
peu floue. La clé ML-KEM occupe presque toute la place : un seul QR code ne peut pas
être beaucoup moins dense. L'écran fait donc défiler de petits QR codes de 41 × 41
points (version 6, correction L, mode alphanumérique), 4 par seconde, en boucle :

```
morceau = "S3MQ1:" ‖ i ‖ "/" ‖ n ‖ ":" ‖ repère ‖ ":" ‖ 172 caractères du code
```

- `i` va de 1 à `n` (12 pour une clé). Le lecteur range les morceaux dans
  n'importe quel ordre et affiche combien il en a lu.
- `repère` : 8 derniers caractères du code, donc de sa signature. Un morceau d'un
  autre repère fait recommencer. Il ne protège rien : une fois réuni, le code est
  vérifié par sa signature, comme un code collé.
- Un QR code qui porte le code entier est encore lu.
- Chaque image de la caméra est réduite par moyennes successives, à 240, 300, 360,
  480 ou 720 lignes : en petit, le bruit disparaît ; en grand, un QR code éloigné
  reste lisible.
- **Limite assumée** : une photo ou une impression ne suffit pas. À distance, le
  texte du code se copie et se colle, ou l'[image animée](#qr-image) s'envoie.

### Image animée à envoyer {: #qr-image }

Ajout du 2027-01-01 (demandé par l'utilisateur). « Enregistrer le QR code (GIF) »
télécharge le QR code animé en un fichier GIF : mêmes QR codes et même rythme qu'à
l'écran, en boucle, deux couleurs, 10 pixels par point (490 × 490). Le destinataire
l'affiche sur un autre écran et le scanne comme celui d'un tableau de bord.

- L'image ne contient que le code de contact, donc des clés publiques. Comme pour le
  texte, l'empreinte se compare de vive voix.
- **Limite assumée** : S3m ne lit pas le fichier lui-même. Avec un seul écran, c'est
  le texte du code qu'il faut demander.

## Invitation {: #invitation }

```
(secret_pq, kem_ciphertext) = ML-KEM-768.Encaps(clé ML-KEM du destinataire, aléa neuf)
K = KDF(X25519(éph, pub_user_x25519) ‖ secret_pq, "share-invite-hybrid", —,
        pub éphémère, clé ML-KEM du destinataire, kem_ciphertext)
invitation = "S3MS2:" ‖ base32(key_algorithm (0x02) ‖ pub éphémère ‖ kem_ciphertext ‖ nonce ‖ AEAD(K, jeton))
AAD = L("s3m/share-invite", user_id du destinataire, key_algorithm)
```

Conversion Ed25519 → X25519 de [`crypto.k-attach`](../03-crypto/k-attach.md).
Qui garde une copie de l'invitation doit casser les **deux** échanges pour
l'ouvrir. Un `key_algorithm` plus récent demande de mettre S3m à jour. Les
invitations `S3MS1:` (X25519 seul) sont refusées : le propriétaire en prépare
une nouvelle. Une invitation ne sert qu'une fois : un partage déjà ajouté n'en
dépend plus.

## Côté Connecteur {: #connecteur }

- **Page « Partages »** du tableau de bord
  ([`deploiement.packaging`](../07-deploiement/packaging.md)) : explorateur
  de ses fichiers, choix d'un fichier ou d'un dossier, d'un destinataire
  ou d'un lien, d'une expiration ; liste des partages donnés (retrait) et
  reçus (ajout d'une invitation ou d'un lien, retrait de la liste).
- **Partages reçus** affichés dans le lecteur ou le dossier synchronisé
  ([`protocols.acces-applicatif`](acces-applicatif.md)), en lecture seule :
  `.shared\<pseudo du propriétaire> — <nom>`. Les blocs sont
  lus chez le Nœud du propriétaire et vérifiés comme les siens
  ([`protocols.integrite-lecture`](integrite-lecture.md)). Le dossier
  s'appelle toujours `.shared`, quelle que soit la langue (avant le
  2026-12-04 : `Partagés avec moi`). Ce nom est réservé à la racine de
  l'espace : y créer, importer ou renommer un élément `.shared` est refusé.

## Après une rotation d'identité {: #apres-rotation }

Ajout du 2026-12-09 (`impl/SPEC_GAPS.md`, décision de l'orchestrateur :
les partages continuent sans interruption, rien à faire pour personne).

- **Re-signature** : après la
  [rotation d'identité](../05-securite/incidents-compromissions.md#rotation-user),
  le Connecteur du propriétaire re-signe chaque autorisation de partage
  active avec la nouvelle identité (même `share_id`) et republie le
  pointeur. La graine `sig_priv_share` de chaque partage, dérivée de
  l'ancienne identité, est gardée dans la liste des partages donnés
  (pas l'ancienne phrase) pour continuer à signer le pointeur.
- **Succession attestée** : le pointeur porte, dans `owner_successions`,
  la succession « ancienne → nouvelle identité » signée par le Nœud
  (`SignedUserSuccession`, [`protocols.echange-blocs`](echange-blocs.md)).
  Elle est remise avec l'exécution de `RotateUser`, puis à tout appareil
  qui la demande sous l'ancienne identité (`FetchRotation`, une fois son
  enveloppe reçue) : rotation différée de 72 h, autres appareils. Après
  plusieurs rotations manquées, elle mène directement à l'identité
  actuelle.
  Le Nœud accepte l'autorisation re-signée : son signataire est un de ses
  Utilisateurs. L'ancienne autorisation est refusée dès la rotation : la
  lecture reprend quand le Connecteur a redémarré et que le destinataire
  a relu l'annuaire (quelques minutes).
- **Vérification par le destinataire** : son Connecteur retient, pour
  chaque partage reçu, le propriétaire et le Nœud lus à la première
  lecture. Il n'accepte un nouveau propriétaire que si chaque succession
  est signée par ce Nœud et enchaîne depuis le propriétaire retenu, et un
  autre Nœud que s'il est annoncé par un avis de migration valide
  ([changement de Nœud](#changement-noeud)). Sinon, le pointeur est ignoré et le destinataire averti (« partage
  modifié par un tiers ? »). Le tiers qui détient l'ancienne phrase peut
  signer un pointeur, mais pas une succession du Nœud. Le propriétaire
  publie toujours au-dessus de la version en place dans l'annuaire : une
  version posée par ce tiers ne bloque pas les siennes.
- **Limite et option** : avec l'ancienne phrase, le tiers a pu lire
  l'espace local, donc les secrets `S` des partages : il peut lire ce qui
  est partagé jusqu'au retrait. Après la rotation, l'Explorateur affiche
  une fois : « Vos partages continuent. Si quelqu'un a pu lire vos
  partages, renouvelez-les » (accueil et page Partages) ; « Renouveler les partages » tire un
  nouveau secret par partage, retire l'ancien et prépare les nouvelles
  invitations et liens à transmettre.

Un partage dont le [code du destinataire](#code-de-contact) manque n'est pas
renouvelé : il reste en place, S3m dit quel code demander et le renouvellement
reste proposé.

## Changement de Nœud du propriétaire {: #changement-noeud }

Ajout du 2026-12-28. Le Connecteur du propriétaire republie ses pointeurs
dès que son Nœud, ou l'adresse de celui-ci, change, sans attendre une
modification de l'élément. Le destinataire vérifie ce changement auprès du
Nœud qu'il a retenu, à la dernière adresse connue de celui-ci : il envoie
`MigrationStatus` avec son autorisation de partage (`ShareCredential`) et
reçoit l'avis de migration signé par le propriétaire
(`SignedMigrationNotice`), gardé 6 mois par l'ancien Nœud. Débit : 64
demandes par seconde et par demandeur, rafale 256.

- Avis valide : le nouveau Nœud est retenu. Plusieurs changements
  successifs sont suivis l'un après l'autre (8 au plus).
- L'ancien Nœud répond qu'il ne connaît aucun départ : pointeur ignoré,
  destinataire averti comme ci-dessus.
- L'ancien Nœud ne répond pas : pointeur gardé en attente, nouvel essai
  automatique. S'il a disparu pour de bon, le destinataire demande
  confirmation au propriétaire, retire le partage et l'ajoute de nouveau
  (le propriétaire et le Nœud sont alors retenus à nouveau).

## Retrait {: #retrait }

Le propriétaire retire un partage : son Connecteur envoie `RevokeShare` à
son Nœud, qui refuse désormais l'autorisation, et publie un pointeur
`revoked`. Le retrait ne vaut que pour les partages de l'Utilisateur qui le
demande (10 000 au plus par Utilisateur ; précisé le 2026-12-31). **Ce qu'un destinataire a déjà téléchargé ne peut pas lui être
repris** : c'est la limite de tout partage chiffré. Pour couper aussi
l'accès aux versions suivantes, le partage est retiré, pas seulement mis à
jour.

## Limites {: #limites }

- Le partage est en lecture seule. L'écriture partagée viendra à l'étape
  suivante.
- Le destinataire voit la taille, le nom et l'arborescence de l'élément
  partagé, pas le reste de l'espace du propriétaire.
- Les noms viennent du propriétaire : une entrée dont le nom est vide, `.`,
  `..`, ou contient `/`, `\` ou un caractère nul est écartée, le reste du
  partage s'affiche (ajout du 2026-12-31).
- Le Nœud du propriétaire doit être joignable par le destinataire : un
  Nœud joignable seulement sur le réseau local ne sert que ce réseau.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
