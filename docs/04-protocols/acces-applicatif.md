---
id: protocols.acces-applicatif
kind: narrative
title: "Accès Applicatif — Lecteur Monté natif"
section: "§3.12"
status: draft
verified_by: []
---

# Accès Applicatif — Lecteur Monté & Récupération Paresseuse

Le Connecteur expose les données de l'utilisateur sous forme d'un **lecteur
monté natif**, via un pilote de système de fichiers en espace utilisateur,
derrière un **trait de système de fichiers commun** dans le moteur :

- **WinFsp** sous Windows — cible de la première version ;
- **FUSE** sous Linux ([lecteur FUSE](#lecteur-fuse)), puis macOS (macFUSE ou
  FUSE-T, choix à trancher à ce moment).

Le moteur n'a qu'une implémentation de la logique de fichiers ; chaque
système fournit son backend. **Aucun service réseau n'est exposé pour
l'accès aux fichiers** (la V2 prévoyait WebDAV, retiré en V3), sauf
l'[API compatible S3](api-s3.md), désactivée par défaut, limitée à la
boucle locale sauf choix de l'utilisateur (exception du 2026-12-30). Prérequis
d'installation : WinFsp ou FUSE, sauf en [mode dossier](#mode-dossier)
([`deploiement.packaging`](../07-deploiement/packaging.md)).

Les écritures du lecteur se font par plages d'octets sur une copie locale
reconstituée, synchronisée de façon différée — voir
[`protocols.ecriture-differee`](ecriture-differee.md).

## Chemin normal (direct, lecture et écriture)

Les k blocs de données originaux étant toujours conservés en clair-chiffré
sur le nœud hébergeur lui-même, la lecture consiste simplement à demander
directement au Node le bloc correspondant (par `block_hash`) — **aucune
reconstruction Reed-Solomon** ni sollicitation des partenaires n'est
nécessaire. Seul ce chemin permet d'altérer les données de façon durable —
voir [`protocols.fs-structure`](fs-structure.md) pour l'encodage exact.

!!! warning "SPOF en écriture confirmée — compromis assumé"
    Le Nœud reste le seul point de vérité pour une écriture *confirmée et
    dispersée* : sa panne bloque toute confirmation durable, quelle que soit
    la robustesse de la redondance en lecture. La
    [`protocols.write-queue`](write-queue.md) atténue l'impact perçu pendant
    une panne courte, sans supprimer ce compromis structurel du modèle «
    souverain » — l'utilisateur reste libre de changer de Nœud à tout moment
    ([`protocols.migration-noeud`](migration-noeud.md)) si les pannes sont
    trop fréquentes.

## Chemin de secours (reconstruction, lecture seule) {: #chemin-de-secours }

Si le nœud hébergeur est indisponible, le Connecteur peut reconstruire,
pour chaque bloc recherché, les k blocs de la stripe correspondante à
partir de k fragments de parité récupérés directement chez les partenaires
([`protocols.erasure-coding`](erasure-coding.md)), afin d'afficher
l'arborescence et de consulter les fichiers déjà confirmés. Ce chemin reste
**strictement en lecture seule** pour les données déjà dispersées — les
écritures pendant l'indisponibilité passent par
[`protocols.write-queue`](write-queue.md) (coupure totale) ou
[`protocols.espace-secours`](espace-secours.md) (Nœud seul injoignable).

## Lecteur FUSE (Linux) {: #lecteur-fuse }

Ajout du 2026-12-25. Le Connecteur monte l'espace de l'utilisateur dans un
dossier, sans être root, avec le programme `fusermount3` du système (paquet
`fuse3`). Lectures, écritures et synchronisation sont celles du lecteur
Windows ; rien ne change pour le Nœud ni pour les partenaires.

- **Emplacement** : `~/S3m` par défaut, réglable ; une identité
  supplémentaire a son propre dossier, comme en
  [mode dossier](#mode-dossier). Le dossier est créé s'il manque. S'il
  n'est pas vide, le montage est refusé, pour ne pas masquer des fichiers
  existants. Un montage laissé par un arrêt brutal du Connecteur est
  démonté au démarrage suivant.
- **Choix** : `lecteur` ou `web` ([mode web](#mode-web)) ; le mode
  `dossier` n'existe pas sous Linux. Sans réglage, `lecteur` si FUSE est
  disponible, sinon `web`, et le tableau de bord indique le paquet à
  installer.
- **Accès** : réservé au compte qui a lancé le Connecteur. Les autres
  comptes, root compris, sont refusés par le système (pas d'option
  `allow_other`). Les fichiers sont présentés comme appartenant à ce
  compte.
- **Droits** : seul le droit d'exécution est conservé, dans
  `attributes.permissions` de
  [`fs.DirectoryEntry`](../02-schemas/fs/DirectoryEntry.md) : 755 pour un
  fichier exécutable, 644 sinon (valeur absente ou nulle : 644), 755 pour un
  répertoire. Les autres changements de droits, de propriétaire ou de
  groupe sont acceptés sans effet, pour ne pas faire échouer les copies.
  Sur tout système, modifier ou déplacer un fichier garde son droit
  d'exécution.
- **Dates** : une date de modification imposée (`cp -p`, `rsync -t`,
  `touch`) est conservée dans `attributes.modified_at`, à la seconde.
- **Liens** : la création de liens symboliques et physiques est refusée
  (`EPERM`), comme celle des fichiers spéciaux.
- **Noms** : ils distinguent majuscules et minuscules, comme sous Windows.
  Un nom contenant `\` est refusé (`EINVAL`), ce caractère étant un
  séparateur pour les autres appareils. Un nom que Windows ne peut pas
  afficher (caractères `< > : " | ? *`, nom réservé comme `CON`, point ou
  espace final) ou qui ne diffère d'un voisin que par la casse est accepté ;
  le tableau de bord le signale.
- **Fichier supprimé ou remplacé pendant qu'il est ouvert** : il disparaît du
  dossier aussitôt, mais les programmes qui l'ont ouvert continuent de le
  lire et de l'écrire jusqu'à sa fermeture. Son contenu n'est alors plus
  synchronisé.
- **Nœud injoignable** : un fichier absent de l'appareil, et que le
  [chemin de secours](#chemin-de-secours) ne peut pas fournir, donne
  aussitôt une erreur de lecture (`EIO`), sans bloquer le gestionnaire de
  fichiers.
- **Partages reçus** : `.shared` est en lecture seule (`EROFS`).
- **`fsync`, démontage** : règles de
  [`protocols.ecriture-differee`](ecriture-differee.md).

## Mode dossier (sans pilote) {: #mode-dossier }

Ajout du 2026-11-22. Installer WinFsp demande un compte administrateur. Sans
lui, le Connecteur expose les fichiers dans un **dossier synchronisé** du
système, sans pilote ni droit d'administration : **Cloud Files** sous
Windows 10 1709 et plus (volume NTFS), **File Provider** sous macOS (plus
tard ; extension d'application signée). Linux n'en a pas besoin :
[FUSE](#lecteur-fuse) y monte sans être root.

- **Choix** : réglage « accès aux fichiers » = `lecteur` (lettre, WinFsp),
  `dossier` ou `web` ([mode web](#mode-web), 2026-12-10). L'assistant propose `dossier` par défaut, même si WinFsp
  est installé (2026-11-23) ; le Connecteur le prend d'office si WinFsp
  est absent.
  Emplacement par défaut : `%USERPROFILE%\S3m`.
- **Fantômes** : chaque fichier et dossier y apparaît comme un fantôme
  (taille et dates, aucun contenu). Le contenu d'un dossier est fourni à sa
  première ouverture, celui d'un fichier à sa première lecture, par les
  mêmes lectures que le lecteur monté : la récupération reste
  [paresseuse](#recuperation-paresseuse-lazy). Un fichier lu reste disponible
  hors ligne jusqu'à « Libérer de l'espace ».
- **Libérer de l'espace** (2026-11-23, tableau de bord, page Fichiers) :
  le contenu des fichiers à jour (déjà chez le Nœud) est retiré du disque,
  pour tout le dossier ou un sous-dossier ; ils redeviennent des fantômes,
  rien n'est supprimé. Un fichier pas encore envoyé n'est jamais touché.
  **Libération automatique** réglable (`free_after_days`, 0 : jamais) :
  chaque heure, fichiers ni ouverts ni téléchargés depuis ce nombre de
  jours. Les dates d'un fichier étant celles de son auteur, le Connecteur
  note l'instant de chaque téléchargement (`telechargements.json` dans les
  données de l'identité).
- **Toujours garder sur cet appareil** (2026-11-23) : fichiers et dossiers
  choisis (`keep_offline`, chemins de l'espace) téléchargés et épinglés
  (« toujours disponible » dans l'Explorateur), jamais libérés ; ce qui
  s'ajoute dans un dossier gardé est téléchargé à son tour. Un fichier
  épinglé autrement (`attrib +P`) n'est pas libéré non plus.
- **Noms impossibles** (2026-12-31) : un élément dont le nom contient un
  caractère refusé par Windows (`< > : " | ? *`, `/`, `\`, caractère de
  contrôle), ou n'est fait que de points et d'espaces, n'est pas montré dans le
  dossier ; il reste dans l'espace. Aucun chemin local n'est construit hors du
  dossier synchronisé.
- **Modifications locales** : écrites par l'application dans le vrai
  fichier. Le Connecteur les détecte, attend 2 s sans nouvelle écriture,
  relit le fichier et n'enregistre que les blocs de 64 Kio qui diffèrent,
  puis le marque synchronisé ; la suite est celle de
  [`protocols.ecriture-differee`](ecriture-differee.md). Créations,
  suppressions et renommages suivent le même chemin.
- **Suppression et corbeille** (2026-12-14) : le Connecteur autorise la
  demande de Windows, mais ne retire l'élément de l'espace qu'une fois parti
  du disque. Windows demande en effet pour chaque fichier d'un dossier avant
  de le mettre à la corbeille, relit alors les fichiers libérés, et peut
  renoncer. Un dossier remis en place (corbeille, déplacement) est enregistré
  avec son contenu. Un fichier supprimé pendant qu'un autre programme le tient
  ouvert (antivirus, indexation) ne quitte le disque qu'à sa fermeture : le
  Connecteur attend ce moment pour l'enregistrer. Un élément en cours de
  suppression n'est jamais recréé par une mise à jour venue d'ailleurs.
- **Nœud injoignable** : un changement local qui ne peut pas être enregistré
  faute de lire l'espace (ancien contenu ou répertoire absent de l'appareil)
  est repris au retour du Nœud : essais après 5 s, puis de plus en plus
  espacés, jusqu'à 5 min.
- **Connecteur fermé** (2027-01-01) : ce qui a été créé, modifié, renommé ou
  supprimé dans le dossier pendant ce temps est enregistré à sa réouverture. Le
  Connecteur le déduit d'un relevé de ce que le dossier montrait
  (`dossier.json` dans les données de l'identité : numéro du fichier sur le
  disque, taille, date), refait au plus toutes les 30 s et à l'arrêt.
    - Changé aussi ailleurs entre-temps : règles de la
      [résolution de conflit](write-queue.md#resolution-de-conflit). Un
      fichier supprimé ici et modifié ailleurs est gardé ; modifié des deux
      côtés, le plus récent garde le nom et l'autre est gardé à côté ; d'un
      dossier supprimé ici, seul reste ce qui a changé ou s'est ajouté ailleurs.
    - Dossier synchronisé effacé en entier, déplacé, recréé ou désinscrit de
      Windows : aucune suppression n'en est déduite, les fichiers y reviennent.
      De même sans relevé (premier lancement d'une version qui le tient).
    - Noms échangés ou renommés en chaîne entre eux : l'espace fait foi, les
      anciens noms reviennent.
- **Modifications faites ailleurs** (autre appareil, Explorateur du tableau
  de bord, changements annulés) : dans les dossiers déjà
  ouverts, les fantômes sont créés, supprimés ou remplacés ; un fichier
  modifié localement et pas encore enregistré n'est pas remplacé. Celles de
  cet appareil n'attendent pas l'envoi : 2 s de calme suffisent.
- **Limite** : un fichier lu est conservé en clair dans le profil de
  l'utilisateur, comme la copie locale du lecteur monté.

## Mode web (tableau de bord seul) {: #mode-web }

Ajout du 2026-12-10. Réglage « accès aux fichiers » = `web` : ni lecteur
ni dossier synchronisé, aucun pilote. Les fichiers ne sont accessibles que
par l'[Explorateur](../07-deploiement/packaging.md#explorateur) du tableau
de bord (parcourir, importer, télécharger, garder hors connexion), avec les
mêmes lectures et écritures que les autres modes : cache de blocs bruts
chiffrés ([cache local](../07-deploiement/packaging.md#cache-local)),
[`protocols.ecriture-differee`](ecriture-differee.md),
[`protocols.write-queue`](write-queue.md) et
[`protocols.espace-secours`](espace-secours.md). Une identité en mode web
n'occupe ni lettre de lecteur ni dossier synchronisé. Le cache ne garde
que des blocs chiffrés ; restent en clair sur le disque les modifications
pas encore envoyées (copie de travail,
[`protocols.ecriture-differee`](ecriture-differee.md)) et les fichiers
téléchargés par l'utilisateur (correction du 2026-12-16).

Le mode est un réglage local de l'appareil : le pseudo publié de
l'identité n'est pas modifié. L'affichage du mode (suffixe « (accès web
uniquement) ») est décrit dans
[`deploiement.packaging`](../07-deploiement/packaging.md#acces-web).

## Vérification d'intégrité

Voir [`protocols.integrite-lecture`](integrite-lecture.md) pour le
mécanisme de recalcul de hash à chaque bloc reçu, et la procédure en cas
d'incohérence.

## Récupération paresseuse (lazy)

Dans les deux cas de lecture, le Connecteur ne résout que les blocs
strictement nécessaires à la portion de l'arborescence effectivement
consultée — sans jamais forcer un parcours ou téléchargement anticipé de
l'intégralité des données, cohérent avec le passage à l'échelle décrit dans
[`protocols.index-adaptatif`](index-adaptatif.md).

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
