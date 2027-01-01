---
id: protocols.api-s3
kind: narrative
title: "API compatible S3"
section: "§3.12.8"
status: draft
verified_by: []
---

# API compatible S3

Ajout du 2026-12-30. Le Connecteur peut présenter un dossier de l'espace aux
logiciels qui savent écrire dans un stockage S3 (restic, rclone, Duplicati…).
C'est une autre façade de l'espace, à côté du lecteur, du dossier
synchronisé et de la page web
([`protocols.acces-applicatif`](acces-applicatif.md)) : mêmes fichiers, mêmes
clés de chiffrement, même file d'écriture. Le Nœud et les partenaires ne
voient aucune différence, et aucun format n'est modifié.

## Exposition {: #exposition }

- **Désactivée par défaut**, activée par l'utilisateur, par identité (mode
  expert, page « API S3 »).
- **Boucle locale par défaut** : `http://localhost:<port>` (8780 par défaut,
  réglable), en `127.0.0.1` et `::1`. L'utilisateur peut ouvrir l'API au
  réseau local ou à Internet ([portée](#portee)). C'est la seule exception à
  la règle « aucun service réseau pour l'accès aux fichiers ».
- **Requêtes signées** (AWS Signature Version 4) : une requête anonyme, mal
  signée, ou signée par une clé révoquée ou expirée est refusée. La signature protège
  aussi d'une page web malveillante ouverte dans un navigateur.
- **Adresses de type chemin** : `http://localhost:<port>/<bucket>/<clé>`. La
  région est libre (`us-east-1` convient).

## Portée {: #portee }

Trois niveaux, au choix de l'utilisateur, présentés sur un schéma qui va de
l'ordinateur à Internet. Élargir demande une confirmation ; désactiver l'API
ramène au premier niveau.

| Portée | Machines admises |
|---|---|
| Ce PC (par défaut) | cet ordinateur ; rien n'écoute ailleurs que sur la boucle locale |
| Réseau local | aussi celles du même réseau |
| Internet | toutes |

Au-delà de « Ce PC », l'API écoute sur toutes les adresses de l'ordinateur,
IPv4 et IPv6, sur le même port.

**« Réseau local »** admet les adresses privées et de lien local (IPv4 et
IPv6), et en IPv6 celles qui partagent les 64 premiers bits de l'adresse
jointe. La plage 100.64.0.0/10 n'est admise que si l'adresse jointe en fait
partie (VPN qui l'emploie). Toute autre connexion est fermée sans être lue. Ce
filtre ne remplace pas le pare-feu : une box qui masque l'adresse d'origine
fait passer une connexion d'Internet pour une connexion locale.

**« Internet »** demande l'adresse publique de la box, ou un nom de domaine,
ajoutée au certificat et aux réglages à copier. S3m n'ouvre aucun port : la
page donne la redirection à créer dans la box (protocole, port, adresse de
l'ordinateur) et rappelle les limites (adresse qui change, IPv6 sans
redirection, adresse IPv4 partagée par l'opérateur). S3m ne vérifie pas que
l'accès fonctionne de l'extérieur. Un VPN évite cette exposition.

L'ancien interrupteur « Connexions d'autres machines », s'il était allumé, vaut
« Réseau local ».

## Accès distant {: #acces-distant }

Règles communes à « Réseau local » et « Internet » :

- **HTTPS obligatoire** pour les autres machines : `https://<adresse>:<port>`.
  Une requête HTTP venue d'ailleurs est refusée ; ce qu'elle contient est jeté
  sans être regardé. Cet ordinateur garde `http://localhost`.
- **TLS 1.3 seulement**, avec l'échange de clés hybride X25519 + ML-KEM-768
  quand le logiciel le connaît. Un logiciel plus ancien se connecte sans la
  protection post-quantique du transport.
- **Certificat propre à l'appareil** : une autorité créée au premier usage,
  dont la clé privée reste dans un fichier réservé au compte. L'utilisateur
  donne son certificat public à l'autre machine (`restic --cacert`,
  `rclone --ca-cert`). Il reste valable si l'adresse change : le certificat de
  chaque connexion porte l'adresse jointe, le nom demandé et l'adresse
  publique saisie.
- **Mêmes clés d'accès**, mêmes [droits](#droits), rien d'autre. Le tableau de bord
  reste réservé à cet ordinateur.
- 256 connexions à la fois au plus, dont 64 par appareil (en IPv6, par réseau
  /64) ; une connexion qui n'aboutit pas en 10 secondes est fermée.

## Clés d'accès {: #cles }

Une clé est un identifiant et un secret tirés au hasard : elle ne dérive
d'aucune clé de S3m et ne permet de déchiffrer rien d'autre. Le secret est
affiché une fois. Il est gardé sur l'appareil, dans un fichier réservé au
compte, car la vérification d'une signature en a besoin ; il n'est jamais
publié ni synchronisé. Une clé se nomme et se révoque, avec effet immédiat.
Dix clés au plus, sans compter les révoquées.

Durée de validité et trace des révocations : ajout du 2027-01-01, à la demande
de l'utilisateur.

- **Durée de validité** : illimitée (présélectionnée), 30, 60 ou 90 jours, ou un
  nombre de jours de 1 à 3650. Elle se compte depuis la création, à l'heure de
  l'appareil. Une clé créée avant cet ajout est illimitée.
- **Échéance** : signalée dans la liste 7 jours avant. Ensuite, la clé est
  refusée. Une requête déjà commencée se termine ; un objet envoyé en plusieurs
  parties s'arrête à la partie suivante.
- **Modification** : une seule fenêtre règle le nom, la durée et les
  [droits](#droits). Une nouvelle durée part du jour même et rend valable une clé
  expirée, avec le même secret ; sans nouvelle durée, l'échéance ne bouge pas.
- **Clé révoquée** : définitive, son secret est effacé aussitôt. Son nom, son
  identifiant et la date restent affichés 30 jours, ou jusqu'à ce que
  l'utilisateur la retire de la liste.

## Buckets reliés à un dossier {: #buckets-relies }

Ajout du 2026-12-30, à la demande de l'utilisateur. Un bucket peut aussi
désigner un dossier placé ailleurs que dans `/S3`. Le menu d'un dossier, dans
« Mes fichiers », le crée et le retire. C'est une étiquette sur le dossier :
rien n'est copié ni déplacé.

- **Un dossier précis** : jamais la racine de l'espace, ni `.shared`, ni un
  dossier déjà dans `/S3`. Le nom suit les règles S3 et doit être libre. Si un
  dossier du même nom apparaît ensuite dans `/S3`, le bucket relié l'emporte.
- **Aucune clé n'y a accès d'office** : le [droit](#droits) se donne clé par
  clé, en lecture seule si l'utilisateur ne choisit pas l'écriture.
- **Dossier renommé ou déplacé dans S3m** : le bucket le suit. Par une autre
  voie (lecteur, dossier synchronisé, autre appareil) : « dossier
  introuvable », et le bucket n'est plus servi. Un autre dossier mis à la même
  place n'est pas servi non plus. Pour rétablir l'accès : retirer le bucket,
  le recréer sur le dossier, puis redonner les droits.
- **Dossier supprimé dans S3m** : le bucket est retiré.
- **Bucket retiré** : l'accès cesse aussitôt, le dossier et ses fichiers
  restent. Un logiciel S3 ne peut pas supprimer un bucket relié.

## Droits par clé et par bucket {: #droits }

Trois droits : aucun accès, lecture seule, lecture et écriture. L'écriture
comprend la suppression des objets. Ils se règlent page « API S3 », dans un
tableau qui montre le droit appliqué à chaque ligne : les buckets d'une clé, ou
les clés d'un bucket. L'effet est immédiat.

| Bucket | Droit d'une clé |
|---|---|
| dans `/S3` | celui choisi pour ce bucket, sinon celui de la clé pour les nouveaux buckets de `/S3` (lecture et écriture à la création, réglable) |
| relié à un dossier | celui choisi pour ce bucket, sinon aucun |

- La liste des buckets ne montre que ceux que la clé peut lire.
- Changer le droit des nouveaux buckets de `/S3` ne change pas celui des
  buckets présents.
- Un bucket de `/S3` renommé dans S3m garde ses droits ; supprimé dans S3m ou
  par un logiciel S3, il les perd. Renommé par une autre voie, il compte comme
  un nouveau bucket.
- Créer un bucket demande l'écriture sur les nouveaux buckets de `/S3`.
- Copier un objet demande la lecture à la source et l'écriture à la
  destination.
- **Propres à cet appareil** : les clés, les droits et les liens ne sont ni
  publiés ni synchronisés. Sur un autre appareil du même compte, ils sont à
  recréer ; les fichiers, eux, y sont.
- Une clé créée avant l'ajout des droits garde la lecture et l'écriture dans
  `/S3`, et n'ouvre aucun dossier relié.
- Un bucket relié retiré emporte ses droits : le même nom repris plus tard
  repart sans aucun.

## Modifier ou supprimer un bucket {: #modifier-bucket }

Ajout du 2027-01-01, à la demande de l'utilisateur. Page « API S3 », sur la
ligne du bucket, une seule fenêtre règle le nom et les [droits](#droits).

| | Bucket de `/S3` | Bucket relié |
|---|---|---|
| Nouveau nom | le dossier est renommé aussi | le dossier garde son nom |
| Droits déjà donnés | suivent le bucket | suivent le bucket |
| Fin du bucket | « Supprimer » : dossier et fichiers supprimés, après confirmation | « Retirer » : dossier et fichiers restent |

- Le nouveau nom suit les règles S3 et doit être libre. Un refus ne change
  rien, droits compris.
- L'ancien nom cesse aussitôt de répondre : les logiciels doivent recevoir le
  nouveau.
- Un dossier de `/S3` ignoré à cause de son nom se renomme au même endroit.
- Chaque bouton des listes de buckets et de clés dit son effet au survol.
- Les fichiers d'un bucket supprimé restent récupérables dans
  l'[historique des versions](historique-versions.md).

## Correspondance {: #correspondance }

| S3 | Espace S3m |
|---|---|
| bucket | dossier `/S3/<bucket>`, ou [dossier relié](#buckets-relies) ; un nom hors des règles S3 n'est pas présenté |
| objet `a/b.txt` | fichier `/S3/<bucket>/a/b.txt` ; les dossiers intermédiaires sont créés |
| objet `a/` (vide) | dossier vide `a` |

- **Clé refusée** : segment vide, `.`, `..`, de plus de 255 octets, ou
  caractère nul. `a` et `a/b` ne peuvent pas exister ensemble : un fichier
  n'est pas un dossier. Le refus dit pourquoi.
- **Suppression** : les dossiers devenus vides disparaissent, sauf le bucket.
  Un logiciel S3 ne supprime un bucket que vide ; S3m
  [le supprime avec ses fichiers](#modifier-bucket).
- **Listage** : ordre des octets de la clé, 1 000 clés au plus par page.
- **ETag** : MD5 du contenu, ou forme `<MD5>-<n>` pour un envoi en plusieurs
  parties. ETag, type et métadonnées (`x-amz-meta-*`) sont gardés sur
  l'appareil, pas dans
  [`fs.DirectoryEntry`](../02-schemas/fs/DirectoryEntry.md). Pour un fichier
  écrit par une autre voie ou un autre appareil, l'ETag est déduit de la
  taille et de la date, avec un tiret : aucun logiciel ne le prend pour un MD5.
- **Date** : `x-amz-meta-mtime` (rclone), si elle est donnée, devient la date
  du fichier ; elle est rendue même sans les métadonnées gardées.

## Opérations {: #operations }

Buckets : lister, créer, vérifier, supprimer, région. Objets : écrire, lire
(entier ou plage), interroger, copier, supprimer (un ou plusieurs), lister
(versions 1 et 2). Envoi en plusieurs parties : ouvrir, envoyer, lister,
terminer, abandonner. Les conditions `If-Match` et `If-None-Match` sont
appliquées. Toute autre opération est refusée (`NotImplemented`) : versions
S3, droits par objet (ACL, politiques), verrouillage, étiquettes, chiffrement demandé par le
client, copie d'une partie, envoi par formulaire de page web (refusé sans
attendre son contenu).

## Écriture {: #ecriture }

1. Le corps est reçu dans un fichier d'attente de l'appareil. Les sommes de
   contrôle fournies (`Content-MD5`, `x-amz-checksum-*`, en en-tête ou en fin
   de corps) sont vérifiées ; un écart est refusé.
2. L'objet complet prend sa place **d'un coup** : un envoi interrompu ne
   laisse ni objet partiel ni ancien objet abîmé.
3. La réponse « OK » veut dire **enregistré sur cet appareil**, comme pour le
   lecteur ([`protocols.ecriture-differee`](ecriture-differee.md)). L'envoi au
   Nœud puis la dispersion suivent.

**File pleine.** Quand le volume en attente atteint le budget hors ligne
([`protocols.write-queue`](write-queue.md)), une écriture attend jusqu'à
45 secondes, puis est refusée par `SlowDown` (503), que les logiciels savent
retenter. Un objet plus gros que le budget est accepté si rien n'attend.

**Refus pendant un envoi.** Un logiciel peut envoyer tout son fichier avant de
lire la réponse. Après un refus, la connexion n'est donc pas coupée aussitôt :
la suite de l'envoi est jetée jusqu'à sa fin, pendant 30 secondes au plus
(10 pour une requête HTTP venue d'ailleurs) ou 2 secondes sans rien recevoir.

**Envois en plusieurs parties** jamais terminés : effacés après 7 jours.

## Panne du Nœud

Les écritures attendent sur l'appareil, dans la limite du budget. Les
lectures suivent le
[chemin de secours](integrite-lecture.md#noeud-hors-ligne) ; un contenu
illisible pour l'instant donne `ServiceUnavailable` (503), jamais « objet
absent ».

## Conséquences pour une sauvegarde

- Le quota chez le Nœud et l'historique des versions s'appliquent : un objet
  supprimé occupe encore la place pendant la durée de l'historique
  ([`protocols.historique-versions`](historique-versions.md)).
- Un nettoyage qui supprime beaucoup d'objets peut déclencher la protection
  contre les modifications massives : la synchronisation attend alors
  l'accord de l'utilisateur. L'API ne contourne pas cette protection.
- Une première sauvegarde volumineuse est vite acceptée, mais lentement
  dispersée : des partenaires récents limitent ce qu'ils hébergent
  ([`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md)). Garder
  l'ordinateur et le Nœud allumés jusqu'à la fin de l'envoi.
- L'API ne remplace pas une seconde copie des données ailleurs que dans S3m.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
