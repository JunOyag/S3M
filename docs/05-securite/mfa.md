---
id: securite.mfa
kind: narrative
title: "Authentification multifacteur (MFA) et clés de sécurité"
section: "§5.2, §7.3"
status: draft
verified_by: []
---

# Authentification multifacteur (MFA) et clés de sécurité

Ajout du 2026-12-23. Le 2FA (code TOTP) devient un MFA : l'opérateur du Nœud et
chaque Utilisateur peuvent enregistrer une **clé de sécurité**, en plus du TOTP
ou à sa place. Cette page décrit les clés. Restent décrits ailleurs, inchangés :

- le TOTP, les codes de secours et les délais de l'Utilisateur :
  [`securite.incidents-compromissions`](incidents-compromissions.md#2fa) ;
- le TOTP et les actions critiques du Nœud :
  [`deploiement.packaging`](../07-deploiement/packaging.md#2fa-noeud) et
  [`deploiement.appairage-admin`](../07-deploiement/appairage-admin.md#administration).

## Règles {: #regles }

- **Un seul facteur suffit** : là où un code TOTP est accepté, une clé
  enregistrée l'est aussi. Le niveau de protection est donc celui du facteur le
  plus faible ; qui veut s'en tenir à la clé retire le TOTP.
- **MFA actif** : au moins un facteur enregistré, TOTP ou clé.
- **Sans facteur, ou facteur perdu** : les délais existants s'appliquent, 72 h
  pour une opération sensible et 7 jours pour le retrait du MFA par un
  Utilisateur.
- **Nombre** : 8 clés au plus par Utilisateur et pour l'opérateur. En
  enregistrer deux est conseillé.
- **Codes de secours** (Utilisateur) : créés avec le premier facteur, quel qu'il
  soit. L'opérateur du Nœud n'en a pas : il lui reste le délai de 72 h.
- **Blocage après 5 codes faux** : il ne concerne que les codes. Une clé reste
  acceptée pendant le blocage et y met fin, car sa signature ne se devine pas.

## Clés acceptées {: #cles }

WebAuthn (FIDO2) dans le navigateur, sur les tableaux de bord.

| | Windows | macOS | Linux |
|---|---|---|---|
| Clé USB FIDO2 | oui | oui | oui ; règle `udev` à ajouter sur certaines distributions |
| Clé intégrée | Windows Hello | Touch ID | aucune en standard |

Compatibilité **à confirmer par des essais** sur chaque système, en particulier
Safari avec `http://localhost` et les navigateurs Snap ou Flatpak. Si le
navigateur ne prend pas WebAuthn en charge, le tableau de bord le dit et propose
les autres facteurs.

Une clé intégrée reste en général liée à son ordinateur. L'écran
d'enregistrement prévient qu'il faut une clé USB pour s'en servir depuis un
autre poste, notamment pour administrer le Nœud à distance.

Le nom de la clé est exigé et contrôlé avant de demander les mots de la
phrase. Dès qu'une clé est enregistrée, l'écran explique ses deux boutons :
« Ajouter une clé de sécurité » demande un code (Nœud : sans code, ajout
différé de 72 h) ; « Utiliser une clé de sécurité » fait le même ajout,
autorisé par une clé déjà enregistrée (2026-12-24).

Dans le Connecteur, tout formulaire qui demande un code 2FA montre aussi
« Utiliser une clé de sécurité » (2026-12-24). Sans clé sur le compte, le bouton
le dit et mène à l'ajout : une clé enregistrée sur le tableau de bord du Nœud
ne vaut pas pour le compte de l'Utilisateur, et inversement.

## Défi et vérification {: #verification }

**Le Nœud vérifie toujours**, pour ses Utilisateurs comme pour l'opérateur. Le
Connecteur ne fait que présenter le défi au navigateur et transmettre la
réponse.

```
défi = SHA-256( L("s3m/<réseau>/mfa/challenge/v1") ‖ L(pub_node) ‖ L(pub_user)
                ‖ L(opération) ‖ L(empreinte des paramètres) ‖ nonce )
```

- `L(·)` : encodage de longueur de la
  [convention KDF](../03-crypto/symmetric-suite.md#kdf-hkdf-sha256). `pub_user`
  est vide pour l'opérateur. `opération` est son nom en UTF-8 : colonne
  « Opération » du [tableau](#utilisateur) pour un Utilisateur, nom de l'action
  du tableau de bord pour l'opérateur, `login` pour la connexion à distance.
- `nonce` : 32 octets aléatoires tirés par le Nœud, valables 2 min, utilisables
  **une fois**, liés au pair et à l'opération demandée. Un pair a 4 défis en
  cours au plus ; le plus ancien est oublié.
- **Ajout d'une clé avec un MFA déjà actif** : deux défis distincts, l'un pour
  la nouvelle clé, l'autre pour la clé qui autorise l'ajout.
- Le défi couvre l'opération et ses paramètres : une réponse obtenue pour une
  purge ne peut pas autoriser un changement d'identité.

Le Nœud refuse la réponse si l'une de ces vérifications échoue :

1. la clé est enregistrée pour cet Utilisateur ou cet opérateur ;
2. le type est `webauthn.get` (`webauthn.create` à l'enregistrement) et le défi
   est celui qu'il recalcule ;
3. l'origine est exactement `http://localhost:<port>`. L'API locale impose son
   propre port ; par un canal distant, tout port est accepté, car le Nœud ne
   connaît pas celui du Connecteur ;
4. l'empreinte de `rpId` est celle de `localhost`, et la présence de
   l'utilisateur est attestée ;
5. la signature est valable avec la clé publique enregistrée ;
6. le compteur de signatures, s'il n'est pas nul, dépasse le dernier accepté.
   Sinon la clé a pu être copiée : refus, et message ou alerte.

Algorithmes : ES256, EdDSA et RS256 (certaines versions de Windows Hello). La
vérification de l'utilisateur par la clé (code PIN, empreinte) est demandée
sans être exigée. Aucune attestation de fabricant n'est demandée : elle
révélerait le modèle de la clé. Les signatures se vérifient avec des
bibliothèques auditées, jamais avec du code maison.

## Clés de l'Utilisateur {: #utilisateur }

Requêtes ajoutées à [`protocols.echange-blocs`](../04-protocols/echange-blocs.md),
Connecteur → son Nœud, avec `UserCredential`.

```
--8<-- "network/GetMfaChallenge.table.md"
```
```
--8<-- "network/MfaChallenge.table.md"
```
```
--8<-- "network/AddSecurityKey.table.md"
```
```
--8<-- "network/RemoveSecurityKey.table.md"
```
```
--8<-- "network/SecurityKeyAssertion.table.md"
```

`RotateUser`, `PurgeRoots`, `Set2fa` et `Remove2fa` portent un champ
`assertion`, rempli à la place du code. Paramètres couverts par le défi
(`binding` est leur SHA-256) :

| Opération | Paramètres |
|---|---|
| `AddKey` | nom de la clé, en UTF-8 |
| `RemoveKey` | `credential_id` |
| `SetTotp` | nouveau secret TOTP |
| `RemoveMfa` | un octet : `totp_only` |
| `Rotate` | `new_user_id ‖ new_salt` |
| `Purge` | `u64be(before)` |

- **Enregistrer** : sans MFA actif, le Connecteur demande d'abord la
  [preuve de la phrase](incidents-compromissions.md#preuve-phrase), puis crée
  les codes de secours. MFA déjà actif : un facteur valide est exigé.
- **Retirer une clé** : un facteur valide est toujours exigé. Retirer le
  dernier facteur équivaut à retirer le MFA. Tout est perdu : `Remove2fa`, sans
  code, retire l'ensemble après 7 jours.
- **Retirer le TOTP seul** (`totp_only`) : refusé s'il ne reste aucune clé.
- **Conservation** : `security_keys` de
  [`node.AttachedUser`](../02-schemas/node/AttachedUser.md), donc gardées à la
  restauration du Nœud et au changement d'identité. Après un changement de Nœud,
  elles sont à enregistrer de nouveau, comme le TOTP.
- **Versions antérieures** : un ancien Nœud répond `Malformed` à
  `GetMfaChallenge` ; le Connecteur ne propose alors que le TOTP. Un ancien
  Connecteur dont l'Utilisateur n'a que des clés utilise un code de secours.

## Clés de l'opérateur du Nœud {: #noeud }

- **Enregistrement et retrait** : depuis le tableau de bord local seulement,
  comme l'affichage du QR code. Le premier facteur exige la preuve de la phrase
  du Nœud. Ensuite, ajouter une clé, en retirer une ou retirer le TOTP sont des
  [actions critiques](../07-deploiement/packaging.md#2fa-noeud) : immédiates avec
  un facteur, différées de 72 h sans. La phrase seule ne permet donc pas
  d'ajouter aussitôt son propre facteur.
- **Actions critiques** : le formulaire propose « code » ou « clé de sécurité ».
- **Paramètres couverts par le défi** : le JSON des valeurs du formulaire, clés
  triées, sans espace, sans le facteur ni les mots de la preuve de la phrase ;
  pour l'ajout d'une clé, son nom seul ; pour la connexion, une chaîne vide.
  L'application des volumes est aussi refusée si leur liste de modifications a
  changé depuis le défi : le Nœud la compare lui-même.
- **Secret TOTP affiché mais jamais confirmé** : oublié à l'enregistrement de la
  première clé. Ajouter ensuite une application est une action critique.
- **Session à distance** : fermée dès que le facteur qui l'a ouverte est retiré
  ou remplacé.
- **Administration à distance** : messages ajoutés au
  [canal](../07-deploiement/appairage-admin.md#canal).

  | Requête | Réponse |
  |---|---|
  | `{"mfa_challenge":{"op":…,"binding":hex}}` | `{"mfa_challenge":{"nonce":hex,"expires_at":…,"credentials":[hex]}}` |
  | `{"login":{"assertion":{…}}}` | `{"session":{"token":hex}}` |

  Le redémarrage à distance et les actions critiques acceptent de même
  `assertion` à la place du code, chaque fois avec un nouveau défi.
- **Identifiants de clés** : le défi de connexion les donne avant toute
  authentification, car les clés USB simples en ont besoin. Ils n'identifient
  ni une personne ni un modèle de clé.
- **TOTP retiré** : la connexion par code est refusée.
- **Indépendance de la phrase** : ni les clés de sécurité ni le
  [TOTP, tiré au hasard](../07-deploiement/appairage-admin.md#administration), ne
  se déduisent des 24 mots.
- **Sauvegarde** : les clés font partie de la
  [configuration publiée](../07-deploiement/configuration-noeud.md#publication) ;
  le secret TOTP n'en fait jamais partie.

## Menaces {: #menaces }

| Menace | Réponse |
|---|---|
| Phrase volée, clé de sécurité chez la victime | opération refusée sans facteur ; retrait du MFA différé de 7 jours et annulable |
| Réponse interceptée ou rejouée | nonce à usage unique, lié au pair et à l'opération |
| Site web qui imite S3m | la clé ne répond que pour `localhost` |
| Autre programme servi sur `localhost` | il peut demander une signature, mais pas pour un défi du Nœud, lié au pair et à l'opération |
| Programme malveillant dans la session de l'utilisateur | non couvert |
| Nœud malveillant | non couvert pour ses Utilisateurs : c'est lui qui vérifie |

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
