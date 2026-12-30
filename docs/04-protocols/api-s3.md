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
  réglable), en `127.0.0.1` et `::1`. Un interrupteur, éteint par défaut,
  admet les autres machines ([accès distant](#acces-distant)). C'est la seule
  exception à la règle « aucun service réseau pour l'accès aux fichiers ».
- **Requêtes signées** (AWS Signature Version 4) : une requête anonyme, mal
  signée, ou signée par une clé révoquée est refusée. La signature protège
  aussi d'une page web malveillante ouverte dans un navigateur.
- **Adresses de type chemin** : `http://localhost:<port>/<bucket>/<clé>`. La
  région est libre (`us-east-1` convient).

## Accès distant {: #acces-distant }

Ajout du 2026-12-30, à la demande de l'utilisateur. L'interrupteur
« Connexions d'autres machines » fait écouter l'API sur toutes les adresses
de l'ordinateur, IPv4 et IPv6, sur le même port. L'allumer demande une
confirmation ; désactiver l'API l'éteint.

- **HTTPS obligatoire** pour les autres machines : `https://<adresse>:<port>`.
  Une requête HTTP venue d'ailleurs est refusée sans être lue. Cet ordinateur
  garde `http://localhost`.
- **TLS 1.3 seulement**, avec l'échange de clés hybride X25519 + ML-KEM-768
  quand le logiciel le connaît. Un logiciel plus ancien se connecte sans la
  protection post-quantique du transport.
- **Certificat propre à l'appareil** : une autorité créée au premier usage,
  dont la clé privée reste dans un fichier réservé au compte. L'utilisateur
  donne son certificat public à l'autre machine (`restic --cacert`,
  `rclone --ca-cert`). Il reste valable si l'adresse change : le certificat de
  chaque connexion porte l'adresse jointe et le nom demandé.
- **Mêmes clés d'accès**, même dossier `/S3`, rien d'autre. Le tableau de bord
  reste réservé à cet ordinateur.
- 256 connexions à la fois au plus ; une connexion qui n'aboutit pas en
  10 secondes est fermée.

**Hors du réseau local.** S3m n'ouvre aucun port sur la box ni dans le
pare-feu. À travers une redirection de port, utiliser un nom de domaine : le
certificat ne porte pas l'adresse publique de la box. Un VPN évite d'exposer
l'API à Internet.

## Clés d'accès {: #cles }

Une clé est un identifiant et un secret tirés au hasard : elle ne dérive
d'aucune clé de S3m et ne permet de déchiffrer rien d'autre. Le secret est
affiché une fois. Il est gardé sur l'appareil, dans un fichier réservé au
compte, car la vérification d'une signature en a besoin ; il n'est jamais
publié ni synchronisé. Une clé se nomme et se révoque, avec effet immédiat.
Dix clés au plus.

Une clé donne accès à tout le dossier `/S3`, et à rien d'autre.

## Correspondance {: #correspondance }

| S3 | Espace S3m |
|---|---|
| bucket | dossier `/S3/<bucket>` ; un nom hors des règles S3 n'est pas présenté |
| objet `a/b.txt` | fichier `/S3/<bucket>/a/b.txt` ; les dossiers intermédiaires sont créés |
| objet `a/` (vide) | dossier vide `a` |

- **Clé refusée** : segment vide, `.`, `..`, de plus de 255 octets, ou
  caractère nul. `a` et `a/b` ne peuvent pas exister ensemble : un fichier
  n'est pas un dossier. Le refus dit pourquoi.
- **Suppression** : les dossiers devenus vides disparaissent, sauf le bucket.
  Un bucket ne se supprime que vide.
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
S3, droits par objet, verrouillage, étiquettes, chiffrement demandé par le
client, copie d'une partie.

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
