---
marp: true
paginate: true
title: S3M, le stockage en essaim
---

<!--
style: |
  section { font-size: 23px; padding: 42px 56px; justify-content: flex-start; }
  h1 { font-size: 46px; } h2 { font-size: 36px; } h3 { font-size: 29px; margin: 0 0 12px; }
  img { display: block; max-width: 100%; max-height: 440px; margin: 6px auto; }
  table { font-size: 18px; } blockquote { font-size: 19px; }
  section.court img { max-height: 310px; }
  section.dense table { font-size: 15px; } section.dense { font-size: 19px; }
-->

# S3M : votre stockage, en essaim

Une alternative décentralisée à AWS S3, pour ceux qui ont déjà un NAS, un VPS ou un Raspberry Pi à la maison.

![Trois étapes : chiffrer chez soi, garder chez soi, disperser ailleurs](assets/schema-tldr.png)

- **Vous** chiffrez, **votre Nœud** garde une copie, **12 inconnus** gardent de quoi la reconstruire.
- Le prix : pour 1 Go protégé, vous hébergez environ 3 Go pour les autres.
- L'accès : un lecteur réseau, un dossier synchronisé, une page web, ou une API S3 pour vos logiciels de sauvegarde.

---

## Sommaire

1. [Principes directeurs](#partie-1)
2. [Quickstart Nœud : de zéro à opérationnel](#partie-2)
3. [Quickstart Utilisateur : créer son identité](#partie-3)
4. [Annexes](#partie-4)
   - [A. Mode expert du Nœud, écran par écran](#annexe-a)
   - [B. Mode expert du Connecteur, écran par écran](#annexe-b)
   - [C. Pannes et reconstruction](#annexe-c)
   - [D. Compromission, messagerie et MFA](#annexe-d)
   - [E. Diagnostic, monitoring, dépannage](#annexe-e)
   - [F. Threat model et limites](#annexe-f)
   - [G. Prochaines évolutions, conclusion et checklist de test](#annexe-g)

> Les captures viennent d'un réseau de démonstration jetable : 17 Nœuds testnet sur un seul PC. Les phrases, clés et QR codes visibles n'ont aucune valeur, les adresses locales sont fictives.

---

<a id="partie-1"></a>

## 1. Principes directeurs

### S3, avec un M : l'essaim contre le verrouillage

| | AWS S3 | S3M |
|---|---|---|
| Qui tient les disques | Un fournisseur | Vous, plus 12 pairs par groupe de blocs |
| Qui tient les clés | Vous ou le fournisseur, selon la configuration | Vous seul : 24 mots |
| Ce que vous payez | Go stockés, requêtes, sorties | Disque, électricité, upload |
| Partir | Rapatrier les données | Changer de Nœud, même identité |
| En cas de problème | Un contrat et un support | Vous êtes le support |

**Souveraineté** : votre identité ne dépend d'aucun compte. **Décentralisation** : aucun serveur central ne détient les données ni l'annuaire.

---

### Trois rôles : Connecteur, Nœud, Essaim

![Le Connecteur chiffre, le Nœud garde une copie et répartit la parité chez 12 partenaires](assets/schema-architecture.png)

Le **Connecteur** est un exécutable portable. Le **Nœud** tourne en permanence. Les données circulent sérialisées en FlatBuffers, dans des blocs chiffrés avec en-tête de version.

---

### Résilience : la vie d'un fichier

![Quatre blocs de données donnent douze blocs de parité ; quatre fragments suffisent à reconstruire](assets/schema-dispersion.png)

3 × le volume chez les partenaires, plus la copie du Nœud : **4 × au total**. Perdre le Nœud **et** 8 partenaires sur 12 (66 %) reste réparable.

---

### Zero-knowledge : qui voit quoi

![Tableau de ce que voient le poste, le Nœud, un partenaire et un observateur de l'annuaire](assets/schema-confiance.png)

« Zero-knowledge » veut dire ici : **l'hébergeur ne peut pas lire**. Il ne s'agit pas de preuves à divulgation nulle, et des métadonnées restent visibles.

---

### Ce que S3M ne fait pas

- **Pas de magie au démarrage** : il faut 12 partenaires distincts et de la confiance, qui se gagne en semaines.
- **Pas de bouton « mot de passe oublié »** : phrase perdue et appareils perdus, données perdues.
- **Pas d'anonymat** : les adresses des Nœuds sont publiques, votre Nœud voit votre IP.
- **Pas de protection contre un PC infecté** : il lit ce que vous lisez.
- **Pas une sauvegarde unique** : la version affichée est 0.1.0-beta.13. Gardez une copie ailleurs.

Le détail est en [annexe F](#annexe-f).

---

<a id="partie-2"></a>

## 2. Quickstart Nœud

### Prérequis

| Besoin | Pourquoi |
|---|---|
| Une machine allumée en permanence | Les partenaires notent votre disponibilité |
| Un disque local, 4 × le volume à protéger | 1 part pour vous, 3 pour les partenaires |
| Port **4001 en TCP et UDP** joignable | Échange de blocs et annuaire |
| Port 4003 TCP (facultatif) | Administration à distance |
| Un upload correct | Chaque Go écrit en envoie 3 |
| Du papier | 24 mots pour le Nœud, 24 autres pour vous |

Linux x86 ou ARM, macOS et Windows sont prévus. Un Raspberry Pi convient ; évitez la carte SD pour les données.

---

### Dimensionner avant d'installer

![Un quart de l'espace pour les utilisateurs, trois quarts pour les partenaires](assets/schema-equilibre.png)

Le Nœud calcule cet équilibre et passe au rouge si vous promettez trop. Exemple : 100 Gio de disque, 20 Gio promis aux utilisateurs, équilibre de 3,35 pour un objectif de 3.

---

### Installer avec Docker (hôte Linux)

Téléchargez l'image de votre processeur (`x64`, ou `arm64` pour un Raspberry Pi) et le fichier `compose` de la [dernière version](https://github.com/JunOyag/S3M/releases), dans un dossier du NAS :

```bash
docker load -i S3m-0.1.0-beta.13-docker-x64.tar.gz
mv S3m-0.1.0-beta.13-compose.yaml compose.yaml
id                       # reportez uid et gid dans PUID et PGID
mkdir donnees
docker compose up -d
docker compose logs      # code d'appairage
```

Ouvrez ensuite S3m sur un ordinateur du même réseau : ce Nœud y apparaît « à configurer ».

- Le dashboard n'écoute que sur le serveur lui-même. À distance : `ssh -L 8765:localhost:8765 mon-nas`, puis ouvrez l'URL des logs (`http://localhost:8765/…`).
- **Docker Desktop** (Windows, macOS) : `--network host` ne relie pas le conteneur au poste. Prenez le binaire.
- Pour essayer sans risque : activez `S3M_NET: testnet` dans `compose.yaml`.
- **Synology, QNAP, Portainer** : importez l'image dans l'interface, puis créez un projet avec `compose.yaml`.
- Tout le Nœud est dans `donnees` : gardez ce dossier lors d'une mise à jour.

---

### Installer avec le binaire

```powershell
.\s3m-node.exe init D:\s3m
.\s3m-node.exe --lang fr D:\s3m\node.json
```

![Sortie console du premier lancement : URL du tableau de bord et code d'appairage](assets/noeud-binaire.png)

La console donne l'URL du dashboard et le **code d'appairage**. L'URL contient un jeton d'accès : ne la partagez pas.

---

### Premier lancement : une identité temporaire

![Assistant du Nœud : code d'appairage, nouvelle identité ou restauration](assets/noeud-assistant.png)

Rien n'est publié tant que vous n'avez pas choisi. Machine sans écran ? Dans S3m, sur le même réseau local, ouvrez l'assistant du Nœud « à configurer » avec le code d'appairage.

---

### Nouvelle identité : 24 mots sur papier

![Phrase de récupération de 24 mots du Nœud](assets/noeud-phrase.png)

« Afficher ma phrase », recopiez-la sur la fiche imprimée, puis « Vérifier » : ensuite, S3m ne la montre plus. Elle reconstruit le Nœud entier. Pas de photo, pas sur cette machine. Elle est **différente** de votre phrase d'utilisateur.

---

### Scanner le QR code 2FA

![QR code de double authentification du Nœud](assets/noeud-2fa.png)

Scannez-le avec Aegis, 2FAS ou équivalent. Il servira à l'administration à distance et aux actions critiques. L'activation se confirme ensuite sur la page **Sécurité**, avec un code à 6 chiffres. Une [clé de sécurité](#cles-securite) peut remplacer ce code.

---

### Le Nœud démarre

![Accueil du Nœud en mode simple : bandeau 2FA, cartes d'état](assets/noeud-accueil.png)

Le Nœud calcule d'abord sa **preuve VDF**, une minute environ de calcul séquentiel qui rend coûteuse la création d'identités en masse. Le bandeau rouge reste tant que la 2FA n'est pas activée.

---

### Ajouter un disque

![Panneau d'ajout d'un volume : chemin et capacité](assets/noeud-disques.png)

Stockage > Disques > **Ajouter un volume**, puis **Appliquer**. Un disque local dédié par volume, un dossier vide.

> Piège : sans 2FA activée, toute modification de volume attend **72 h**. Activez la 2FA d'abord.

---

### Être joignable depuis Internet

Le Nœud essaie dans cet ordre :

1. **UPnP** : la box ouvre le port. Activé dès que l'identité est fixée.
2. **AutoNAT** : des pairs testent si vous êtes joignable.
3. **Relais** : un autre Nœud public fait passer les connexions. Lent, et cela pèse sur votre score.
4. **Perçage de NAT** (DCUtR) : retour à une connexion directe.

**À la main** : redirigez 4001 TCP **et** UDP sur la box, puis renseignez « adresse IP publique » dans Réseau > Connexion (mode expert).

**En IPv6** : le Nœud écoute aussi, sans réglage. Autorisez 4001 TCP **et** UDP vers lui dans le pare-feu IPv6 de la box : S3m ne l'ouvre pas. L'adresse est publiée dès qu'un autre Nœud a réussi à s'y connecter.

Derrière un CGNAT, l'IPv6 suffit pour les pairs qui l'ont aussi ; les autres passent par un relais. Sinon, demandez une IPv4 dédiée à votre opérateur ou prenez un petit VPS.

---

### Trouver des partenaires : 12 au minimum, 16 visés

![Liste des partenaires : score, fragments confiés et reçus](assets/noeud-expert-partenaires.png)

La recherche est automatique. Un nouveau partenaire ne reçoit que **16 Mio** de confiance, doublés tous les 7 jours sans manquement. C'est la période de chauffe : laissez tourner.

---

### Accueillir des utilisateurs, à commencer par vous

![Utilisateurs rattachés et réglages du rattachement automatique](assets/noeud-expert-utilisateurs.png)

Le rattachement automatique est **désactivé par défaut**. Activez-le le temps de vous inscrire, ou ajoutez-vous à la main avec votre identifiant.

---

<!-- _class: court -->

### Alertes, puis checklist

![Réglage des alertes : fenêtre, webhook, SMTP](assets/noeud-expert-alertes.png)

- [ ] 24 mots sur papier, hors du serveur
- [ ] 2FA activée et alerte d'essai reçue
- [ ] Joignabilité au vert, 12 partenaires ou plus
- [ ] Équilibre du stockage à 3 ou plus
- [ ] Clé d'annonce créée ([annexe D](#annexe-d))

---

<!-- _class: court -->

<a id="partie-3"></a>

## 3. Quickstart Utilisateur

### Lancer `S3m.exe`

![Assistant de premier lancement du Connecteur](assets/connecteur-assistant.png)

Exécutable portable, pas de service Windows. Tout tient sur cette page : phrase, choix du Nœud, accès aux fichiers. Les données vont dans `%APPDATA%\S3m`.

---

### Sous Linux : l'application `S3m`

```bash
./installer.sh   # facultatif : ajoute S3m au menu des applications
./S3m            # ou « S3m » dans ce menu
```

Même assistant, même icône et même menu que sous Windows. Les données vont dans `~/.local/share/S3m`.

**Pas d'icône ?** GNOME la cache sans l'extension AppIndicator. La page « Mes identités » offre les mêmes commandes : relancez `S3m` pour la rouvrir.

---

### Serveur Linux sans écran : `s3m-connector`

```bash
./s3m-connector --lang fr
```

La console affiche l'adresse de l'assistant et la commande `ssh -L` à lancer depuis votre ordinateur. Relancez la même commande ensuite : S3m démarre directement.

Une seule identité à la fois, prise dans le même dossier que l'application `S3m`.

---

### Créer son identité

![Phrase de récupération de 24 mots de l'utilisateur](assets/connecteur-phrase.png)

Votre compte, ce sont ces 24 mots. Pas d'e-mail, pas de mot de passe, pas de serveur qui puisse les réinitialiser. Recopiez-les sur deux papiers, **vérifiez-les**, et rangez-les dans deux lieux différents.

---

<!-- _class: court -->

### Choisir son propre Nœud

![Trois Nœuds trouvés sur le réseau local : fermé, à configurer, choisi](assets/connecteur-choix-noeud.png)

- **Même réseau local** : votre Nœud apparaît dans la liste, cliquez sur « Choisir ». Une nouvelle recherche met les lignes à jour sans vider le tableau.
- **« À configurer »** : un Nœud tout juste installé. Son code d'appairage ouvre son assistant.
- **Ailleurs** : copiez « adresse du nœud » depuis l'accueil du Nœud.

---

<!-- _class: court -->

### Lecteur, dossier synchronisé ou web

![Formulaire de démarrage : dossier synchronisé refusé, car une autre identité l'utilise](assets/connecteur-acces.png)

| Accès | Pour qui | À savoir |
|---|---|---|
| Dossier synchronisé | Habitués de OneDrive | Windows ; rien à installer, NTFS requis |
| Périphérique (`P:`, ou `~/S3m` sous Linux) | Adeptes du lecteur réseau | Demande WinFsp, ou `fuse3` sous Linux |
| Web | Poste de passage | Fichiers dans le dashboard seulement |

**Plusieurs identités sur le poste ?** Un dossier chacune. Un dossier déjà pris, ou imbriqué avec un autre, est refusé dès la saisie.

---

### La preuve d'identité : 1 à 2 minutes d'attente

![Mise en route : preuve d'identité en cours, connexion au Nœud en attente](assets/connecteur-attente-preuve.png)

Votre poste fait un calcul, une seule fois par identité : il décourage la création de comptes en masse. Le Nœud en a besoin pour vous authentifier. « En attente » ne veut donc pas dire « en panne » : la connexion se fait toute seule ensuite.

---

### Si le Nœud refuse

![En-tête « Rattachement refusé par votre Nœud » et étape 3 en erreur](assets/connecteur-refus.png)

Le Nœud répond, mais son rattachement automatique est fermé ou complet. Transmettez votre identifiant à son opérateur. Une fois ajouté, S3m se connecte seul.

---

### Rattachement au Nœud

![Section Nœud rattaché : adresse, joignabilité, dernier contact](assets/connecteur-mon-noeud.png)

- **Rattachement automatique ouvert** : rien à faire, comptez 1 à 2 min de preuve d'identité.
- **Fermé** : transmettez votre identifiant à l'opérateur, qui le saisit dans Utilisateurs > Ajouter un utilisateur.

---

### Premier fichier

![Le lecteur S: dans l'Explorateur Windows](assets/connecteur-lecteur.png)

Copiez, glissez, enregistrez comme d'habitude : le chiffrement se fait avant l'envoi.

---

### Les mêmes fichiers dans le navigateur

![Explorateur web du Connecteur avec import et historique des versions](assets/connecteur-explorateur.png)

Import, partage, versions passées. La page est servie par votre poste sur `localhost` : elle n'est pas accessible depuis un autre appareil.

---

### L'icône : cinq états

![États de l'icône : à jour, synchronisation, Nœud injoignable, erreur, pause](assets/systray-etats.png)

La couleur suit l'état de l'identité la plus mal en point. L'orange n'est pas une panne : vos écritures sont gardées en local. Le rouge demande une action.

---

### Le menu de l'icône

![Menu de la zone de notification et sous-menu de l'identité](assets/systray-menu.png)

- Une ligne par identité : perso, famille, asso.
- **Démonter** : retire les fichiers de ce poste sans supprimer l'identité.
- **Suspendre** : l'envoi attend, les écritures restent journalisées.

---

### Activer la 2FA, tout de suite

![Activation de la 2FA : QR code et codes de secours](assets/connecteur-2fa.png)

Mon compte > Sécurité renforcée. Notez les 10 codes de secours. Vous préférez une clé USB ou Windows Hello ? Voir les [clés de sécurité](#cles-securite). **Second appareil** : lancez S3m, « Reprendre cette identité », saisissez les 24 mots ; le premier appareil est prévenu.

---

<a id="partie-4"></a>

## 4. Annexes

- [A. Mode expert du Nœud](#annexe-a)
- [B. Mode expert du Connecteur](#annexe-b)
- [C. Pannes et reconstruction](#annexe-c)
- [D. Compromission, messagerie et MFA](#annexe-d)
- [E. Diagnostic, monitoring, dépannage](#annexe-e)
- [F. Threat model et limites](#annexe-f)
- [G. Prochaines évolutions, conclusion et checklist](#annexe-g)

Dans les tableaux, « Défaut » est la valeur d'une installation neuve. Les captures peuvent en différer : la démo accueille des utilisateurs, utilise d'autres ports et tourne sur une seule machine.

---

<a id="annexe-a"></a>

## A. Mode expert du Nœud

### A.1 Accueil : l'état d'abord

![Accueil expert : bandeau 2FA et cartes d'état](assets/noeud-expert-accueil.png)

L'interrupteur **Mode expert**, en haut à droite, révèle les réglages. Le bandeau rouge disparaît avec la 2FA.

---

### A.1 Accueil : santé et équilibre

![Santé du Nœud, équilibre du stockage et identité](assets/noeud-expert-accueil-2.png)

Chaque ligne en rouge dit quoi faire. Ici « Réseau » est rouge, car la démo est isolée d'Internet.

---

<!-- _class: dense -->

### A.1 Accueil : ce que vous pouvez faire

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Nom du Nœud | vide | Publié en clair dans l'annuaire, 64 octets au plus. N'y mettez ni votre nom ni votre adresse. |
| Redémarrer le Nœud | action | Applique les réglages en attente (ports, écoute). |
| Exporter en CSV | action | Présent sur chaque tableau, pour vos propres scripts. |

**Cas d'usage** : une carte orange ou rouge. Partez toujours de « Santé du Nœud », colonne « Que faire ? ».

---

### A.1 Sécurité : 2FA et clés

![Page Sécurité du Nœud : 2FA et clés de sécurité](assets/noeud-securite.png)

À faire le premier jour : 4 mots de la phrase, puis un code ou une [clé](#cles-securite). Les mots demandés changent à chaque ouverture de la grille.

---

### A.1 Sécurité : phrase secrète du Nœud

![Rangement de la phrase : coffre du système ou phrase de passe](assets/noeud-securite-phrase.png)

Le choix : **redémarrer seul** (coffre du système) ou **résister au vol de la machine** (phrase de passe, 8 caractères au moins). Avec une phrase de passe, le Nœud attend d'être déverrouillé après chaque coupure.

---

<!-- _class: court -->

### A.1 Sécurité : remplacer le Nœud

![Annonce du Nœud de remplacement : identifiant et code 2FA](assets/noeud-remplacement.png)

Nouvelle machine, ou clé qui a fui ? Donnez l'identifiant du nouveau Nœud, déjà démarré. Vos utilisateurs voient son empreinte et décident ; laissez l'ancien allumé jusqu'à leur départ. **Phrase volée ?** Envoyez plutôt une [alerte](#annexe-d).

---

### A.2 Utilisateurs

![Utilisateurs rattachés, rattachement automatique, historique](assets/noeud-expert-utilisateurs.png)

Vous voyez une empreinte, un quota et une activité. Jamais un nom de fichier.

---

### A.2 Utilisateurs : la fiche

![Fiche d'un utilisateur : quota, inactivité, pseudo, message](assets/noeud-expert-utilisateurs-edition.png)

Le bouton « Éditer » ouvre la fiche. Le pseudo saisi ici reste local à votre Nœud.

---

<!-- _class: dense -->

### A.2 Utilisateurs : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Rattachement automatique | désactivé | Tout Connecteur qui connaît votre adresse peut s'inscrire. À ouvrir le temps d'une inscription. |
| Quota par utilisateur | 10 Gio | Accordé à chaque inscription automatique. Réserve 3 fois ce volume chez vos partenaires. |
| Nombre maxi d'utilisateurs | 10 | Quota × maximum = budget promis. C'est lui qui compte dans l'équilibre. |
| Délai d'inactivité | 180 jours | Suppression après ce silence. 0 = jamais ; sinon 180 jours au moins. |
| Ajouter un utilisateur | manuel | Identifiant et quota. La voie propre quand le rattachement automatique est fermé. |
| Conservation des versions | 30 jours | Historique compté dans le quota de chacun. 0 = aucun retour arrière. |

**Cas d'usage** : « la famille seulement ». Laissez l'automatique fermé, ajoutez chacun à la main, passez l'inactivité à 0 pour celui qui voyage six mois.

---

### A.3 Messages

![Conversations avec les utilisateurs et clé d'annonce](assets/noeud-expert-messages.png)

Un canal de service entre l'opérateur et ses utilisateurs, chiffré en transit, conservé 30 jours.

---

### A.3 Messages : actions

![Écrire à tous, clé d'annonce, alerte de compromission](assets/noeud-expert-messages-actions.png)

L'alerte se signe avec la phrase d'annonce, pas avec celle du Nœud.

---

<!-- _class: dense -->

### A.3 Messages : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Écrire à tous | - | 4 096 octets au plus. Maintenance, changement de quota. |
| Créer la clé d'annonce | aucune | 24 mots affichés **une seule fois**. À ranger ailleurs que ceux du Nœud. |
| Remplacer la clé d'annonce | 2FA ou 72 h | Phrase d'annonce perdue. Chaque utilisateur doit accepter. |
| Alerte : ce Nœud est compromis | 2FA ou 72 h | Bandeau chez tous vos utilisateurs, avec un Nœud de remplacement facultatif. |

**Cas d'usage** : créez la clé d'annonce **avant** d'accueillir du monde. Elle ne protège que les Connecteurs qui l'ont déjà mémorisée. Scénario complet en [annexe D](#annexe-d).

---

### A.4 Disques

![Volumes, procédure de remplacement, journal](assets/noeud-expert-disques.png)

Les changements se préparent dans une liste, puis partent ensemble avec « Appliquer ».

---

<!-- _class: dense -->

### A.4 Disques : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Ajouter un volume | - | Chemin d'un dossier vide et capacité. Les conteneurs sont créés par tranches de 4 Gio. |
| Éditer la capacité | - | À réduire ou à augmenter selon la place réelle. |
| Retirer | - | Disque encore lisible : les blocs sont déplacés d'abord. |
| Déclarer perdu | - | Disque mort : les blocs sont reconstruits depuis le réseau. |
| Effacer et réutiliser | non | Autorise un dossier qui contient déjà des données. Elles sont perdues. |
| Appliquer | 2FA ou 72 h | Un intrus sur votre session ne peut pas vider vos disques en silence. |

**Cas d'usage** : remplacer un disque qui vieillit. Ajoutez le nouveau, appliquez, retirez l'ancien, appliquez, attendez la fin au journal des volumes, débranchez.

---

### A.5 Espace de secours

![Réserve offerte aux utilisateurs d'autres Nœuds en panne](assets/noeud-expert-secours.png)

Vous gardez quelques blocs pour des inconnus dont le Nœud est tombé. Ils font de même pour vous.

---

<!-- _class: dense -->

### A.5 Espace de secours : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Taux de réserve | 1 % | De 0 à 10 % de la capacité. 0 = vous n'aidez personne. |
| Espace par utilisateur | 1 Gio | Plafond par déposant, contre les abus. |
| Retour de ce Nœud : bilan | lecture | Après une panne : blocs récupérés, refusés pour quota, introuvables. |

**Cas d'usage** : après une coupure de votre box, vérifiez ici que « Blocs introuvables » vaut 0.

---

### A.6 Protection : dispersion

![Redondance, paramètres k et parité, dernier cycle](assets/noeud-expert-protection.png)

**Redondance 300 %** : les 12 fragments de parité de chaque groupe sont en place.

---

### A.6 Protection : contrôles et sauvegarde

![Contrôles de possession, vérification locale, sauvegarde du Nœud](assets/noeud-expert-protection-controles.png)

Le Nœud vérifie ses partenaires, puis ses propres disques, et disperse sa propre configuration.

---

<!-- _class: dense -->

### A.6 Protection : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Délai de padding | 1 min | Attente avant de compléter un groupe de 4 blocs. Plus long : moins de bourrage, mais protection plus tardive. |
| Partenaires minimum par stripe | 0 (soit 6) | Réservé aux essais. En production, n'y touchez pas. |
| Délai de grâce avant purge | 1 h | Attente avant d'effacer les anciens fragments. |
| Challenges par cycle | 16 | Preuves de stockage demandées. Plus haut : fraude vue plus tôt, plus de trafic. |
| Période d'analyse / fenêtre | 1 jour / 1 jour | Calcul de la disponibilité. Allongez si vos pairs s'éteignent la nuit. |
| Vérification locale (scrubbing) | 1 jour | Relit les blocs et répare la corruption silencieuse. Espacez sur un disque lent. |
| Redémarrage si base corrompue | non | À activer si un superviseur (Docker, systemd) relance le Nœud. |

**Cas d'usage** : sur un Raspberry Pi avec un disque USB, passez la vérification locale à 7 jours si les E/S saturent.

---

### A.7 Partenaires

![Seize partenaires, score et fragments échangés](assets/noeud-expert-partenaires.png)

« Confiés / reçus » doit rester proche de l'équilibre : c'est du troc.

---

### A.7 Partenaires : la fiche

![Fiche d'un partenaire : score, latence, confiance, purge à venir](assets/noeud-expert-partenaire-detail.png)

Score = 0,5 × fiabilité + 0,3 × disponibilité + 0,2 × vitesse.

---

### A.7 Partenaires : réglages

![Accueil et recherche de partenaires](assets/noeud-expert-partenaires-reglages.png)

En haut, ce que vous offrez ; en bas, ce que vous cherchez.

---

<!-- _class: dense -->

### A.7 Partenaires : accueil

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Accepter les propositions | oui | Non : vous gardez les partenaires actuels, sans en recevoir de nouveaux. |
| Partenaires au plus | 32 | Plafond de connexions et de suivi. |
| Espace offert automatique | oui | Calculé d'après l'équilibre. Non : la valeur fixe ci-dessous s'applique. |
| Espace offert (Mio) | 10240 | Utilisé si l'automatique est coupé ou incalculable. |
| Confiance initiale | 256 fragments | 16 Mio. L'augmenter expose davantage à un inconnu qui disparaît. |
| Période de confiance | 7 jours | La confiance double à chaque période sans manquement. |
| Remplissage de l'espace promis | oui | Données factices qui prouvent que l'espace promis existe. Consomme de l'upload. |
| Partenaires par sous-réseau | 2 | Par /24 en IPv4, par /48 en IPv6. Évite que 12 « partenaires » soient la même baie. |

**Cas d'usage** : « entre copains ». Montez la confiance initiale avec des gens connus, mais gardez la limite par sous-réseau. La démo est à 0 car tout tient sur un PC.

---

<!-- _class: dense -->

### A.7 Partenaires : recherche

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Recherche automatique | oui | Non : vous choisissez chaque partenaire à la main. |
| Partenaires visés | 0 (auto : 16) | 12 suffisent à peine ; 16 laissent une marge de remplacement. |
| Seuil de placement | 0,5 | Sous ce score, plus de nouveau fragment. |
| Seuil de retrait | 0,35 | Sous ce score, le partenaire est candidat au remplacement. |
| Durée avant retrait | 7 jours | Tolère une box en panne pendant un week-end prolongé. |
| Ajouter un partenaire | manuel | Identifiant et adresse, pour un ami ou votre second site. |
| Réhabiliter | action | Reprend un partenaire en retrait, après sa panne expliquée. |

**Cas d'usage** : partenaires qui défilent sans cesse ? Regardez d'abord **votre** joignabilité, avant de baisser les seuils.

---

### A.8 Flux et espace

![Schéma des flux entre Connecteurs, Nœud et partenaires](assets/noeud-expert-flux.png)

Latence et volumes sur 24 h, par lien. Aucun réglage. Utile pour repérer un partenaire lent ou estimer l'upload mensuel.

---

### A.9 Carte du monde

![Carte du réseau, vide sur la démo](assets/noeud-expert-carte.png)

La carte est vide ici : base de géolocalisation absente et adresses locales. En production, elle montre si vos partenaires dépendent tous du même pays.

---

### A.10 Géolocalisation

![Réglages de géolocalisation](assets/noeud-expert-geolocalisation.png)

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Enregistrer l'adresse des utilisateurs | oui | Mettez « non » si vous hébergez des tiers : moins vous en savez, mieux c'est. |
| Mettre à jour la base | action | Télécharge la base DB-IP. La recherche se fait ensuite en local. |

---

### A.11 Connexion

![Adresses, ports et accès depuis Internet](assets/noeud-expert-connexion.png)

L'écran à ouvrir en premier quand « Joignabilité » n'est pas verte. UPnP et IPv6 sont désactivés ici : la démonstration n'écoute que sur le PC lui-même.

---

<!-- _class: dense -->

### A.11 Connexion : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Adresse d'écoute | 0.0.0.0:4001 | TCP et UDP sur le même port. À changer si le port est pris. |
| Adresse IP publique, port public | vide | À renseigner si UPnP est absent : redirection manuelle, VPS. |
| IPv6 | oui | Écoute aussi en IPv6, même port. Sans effet sur une machine sans IPv6. |
| Adresse IPv6 publique | vide | Vide : détectée, puis publiée après l'essai réussi d'un autre Nœud. Renseignée : publiée telle quelle. |
| Nœuds d'amorçage | liste du réseau | Points d'entrée dans l'annuaire. À compléter pour un réseau privé. |
| Ouverture de port UPnP | oui après l'assistant | Non si vous gérez vous-même le pare-feu. |
| Annonce sur le réseau local | oui | mDNS : vos Connecteurs trouvent le Nœud. Coupez-la sur un réseau partagé. |
| Port du tableau de bord | 8765 | Local uniquement. |
| Rendre le service de relais | oui | Aide les pairs derrière un NAT, si vous êtes public. |
| Réservations / durée / volume | 16 / 10 min / 16 Mio | Plafonds du relais. À baisser sur une ligne modeste. |
| Toujours réserver un relais | non | Oui si la détection se trompe derrière un CGNAT. |

**Cas d'usage** : le cas du VPS. UPnP non, IP publique renseignée, 4001 TCP et UDP ouverts dans le pare-feu de l'hébergeur.

---

### A.11 Connexion : annuaire

![Entrée du Nœud dans l'annuaire et republication](assets/noeud-expert-connexion-annuaire.png)

Lecture seule. Surveillez **Identité peut-être dupliquée** : jamais deux Nœuds avec la même phrase, vos partenaires y verraient une fraude.

---

### A.12 Administration à distance

![Réglages de l'administration à distance](assets/noeud-expert-distance.png)

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Administration à distance | oui | Ouvre le dashboard depuis votre Connecteur, avec un code 2FA ou une clé de sécurité. Non : accès local ou SSH. |
| Adresse à saisir dans S3m | - | IP et port à copier dans votre Connecteur, la première fois. |
| Adresse d'écoute | 0.0.0.0:4003 | N'ouvrez ce port sur la box que si vous administrez depuis l'extérieur. |

---

### A.13 Alertes

![Canaux d'alerte : fenêtre, webhook, SMTP](assets/noeud-expert-alertes.png)

Trois canaux cumulables. Un tableau de bord que personne ne regarde ne prévient personne.

---

<!-- _class: dense -->

### A.13 Alertes : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Fenêtre sur cette machine | oui | Windows seulement. Inutile sur un serveur sans écran. |
| Webhook | vide | POST JSON `{node, alert, detail}`, toujours en anglais. À relier à une passerelle de notification. |
| Serveur, utilisateur, mot de passe SMTP | vide | Chiffrés sur le disque et dans l'annuaire, mais lisibles par qui détient les 24 mots du Nœud : créez un mot de passe d'application dédié. Gmail l'exige : `smtp.gmail.com:587`. |
| Destinataires | vide | Séparés par des virgules. |
| Envoyer une alerte d'essai | action | À lancer après chaque changement. Un échec est écrit au journal. |

**Cas d'usage** : un NAS dans un placard. Un webhook vers votre outil de notification, plus un courriel en secours : disque mourant, base corrompue, horloge fausse.

---

### A.14 Planification

![Tour des traitements et historique](assets/noeud-expert-planification.png)

Lecture seule, sur place ou à distance. Répond à « pourquoi ce traitement n'est-il pas encore passé ? ». Cochez **Anomalies seulement** pour ne voir que les échecs.

---

### A.15 Monitoring

![Écran Monitoring : processeur, mémoire, disques et réseau sur 24 heures](assets/noeud-monitoring.png)

La machine sur 24 h, par tranches de 1 h à 5 s : processeur, température (°C ou °F), mémoire, disques, réseau. Glissez sur un graphique pour zoomer. *Historique simulé pour la capture.*

---

### A.15 Monitoring : être prévenu

![Seuils d'alerte du processeur, de la mémoire et des disques](assets/noeud-monitoring-seuils.png)

Un seuil dépassé assez longtemps déclenche une alerte, par les canaux de l'[écran Alertes](#annexe-a). **Cas d'usage** : un disque qui se remplit prévient avant de bloquer les écritures.

---

### A.16 Journal

![Journal filtrable et exportable](assets/noeud-expert-journal.png)

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Conservation du journal | 90 jours | À réduire pour garder moins de traces, à allonger pour enquêter. |

Toujours en anglais, dans toutes les langues de l'interface.

---

### A.17 Diagnostic

![Version, date de build, fichier de configuration, migration](assets/noeud-expert-diagnostic.png)

Lecture seule. Trois réflexes : quelle version tourne (rappelée en bas du menu), où est `node.json`, et un réglage attend-il un redémarrage ?

---

<!-- _class: court -->

<a id="annexe-b"></a>

## B. Mode expert du Connecteur

### B.1 Accueil

![Accueil expert du Connecteur](assets/connecteur-expert-accueil.png)

Une carte par sujet : espace, synchronisation, écriture d'urgence, file d'écriture. **Synchroniser maintenant** envoie sans attendre le délai d'inactivité.

---

### B.2 Mes fichiers

![Explorateur web, favoris et historique](assets/connecteur-expert-fichiers.png)

Import, favoris, partage, versions. Le dossier `.shared` contient ce que d'autres partagent avec vous.

---

### B.3 Synchronisation : accès et historique

![Accès aux fichiers et historique des versions](assets/connecteur-expert-synchronisation.png)

L'historique est votre réponse au rançongiciel : « Restaurer tout l'espace à cette version ».

---

### B.3 Synchronisation : lecteur et file hors ligne

![Lecteur, file d'écriture, blocs pas encore dispersés](assets/connecteur-expert-synchronisation-2.png)

**Blocs pas encore protégés par le réseau** : tant qu'ils n'ont pas été dispersés, une copie reste sur ce poste.

---

<!-- _class: dense -->

### B.3 Synchronisation : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Accès choisi | au démarrage | Dossier synchronisé, périphérique ou web. Modifiable sans perdre l'identité. |
| Toujours libérer l'espace | oui (périphérique, web) | Protège contre le **vol du PC** : aucun fichier en clair ne reste sur le disque. Réglable en dossier synchronisé seulement ; chaque ouverture retélécharge. |
| Libérer seulement si deux copies | non | Garde le fichier ici tant que deux copies n'existent pas. Plus sûr, mais il reste lisible sur ce poste un moment. |
| Libération automatique (dossier) | 0 = jamais | Rend la place des fichiers non ouverts depuis N jours. Pour un petit SSD. |
| Seuil de modification massive | 100 | 10 au moins. Au-delà, la synchronisation se bloque et demande votre accord. |
| Purger une version / tout l'historique | 2FA ou 72 h | Rend le quota, supprime le retour arrière. |
| Nettoyer les blocs inutilisés | action | Rend le quota des blocs que plus rien n'utilise. Rien de récupérable n'est perdu. |

**Cas d'usage** : vous renommez 5 000 photos ? Le blocage est normal, acceptez-le. Vous n'avez rien fait ? Refusez, débranchez le poste, restaurez une version.

---

### B.3 bis API S3 : restic, rclone…

![Page API S3 : adresses, portée, clés d'accès](assets/connecteur-expert-api-s3.png)

Désactivée par défaut, puis joignable par cet ordinateur seulement. Créez une clé par logiciel et copiez ses réglages : le secret ne s'affiche qu'une fois. Chaque dossier de `/S3` est un bucket ; le reste de vos fichiers n'est pas visible, sauf les dossiers que vous choisissez.

```bash
export AWS_ACCESS_KEY_ID=… AWS_SECRET_ACCESS_KEY=…
restic -r s3:http://localhost:8780/sauvegarde init
restic -r s3:http://localhost:8780/sauvegarde backup ~/Documents
```

« Terminé » veut dire enregistré sur cet ordinateur : laissez S3M finir l'envoi avant de l'éteindre.

---

### B.3 bis API S3 : créer un bucket

Un bucket est un dossier placé dans `/S3`. **Créez-en un avant d'envoyer des fichiers** : à la racine, S3 n'accepte que des buckets.

| Depuis | Créer le bucket `photos` |
|---|---|
| S3M | « Mes fichiers », dossier `S3` (à créer s'il manque), « Nouveau dossier » : `photos` |
| Cyberduck | à la racine, sans « Path » : Fichier → Nouveau dossier |
| rclone | `rclone mkdir s3m:photos` |

![Dans S3M, le bucket photos est le dossier S3/photos](assets/connecteur-s3-bucket.png)

Nom : 3 à 63 caractères, minuscules sans accent, chiffres, tirets et points. Un dossier `Mes_Photos` reste invisible pour les logiciels S3 : « Modifier », sur sa ligne, le renomme. Après un changement de nom, donnez le nouveau à vos logiciels. « Supprimer » efface le bucket **et ses fichiers**.

---

### B.3 bis API S3 : où vont les fichiers

`rclone copy ~/Photos/2026 s3m:photos/2026` envoie les photos dans le bucket. Elles apparaissent dans S3M, sous `S3/photos/2026` :

![Les fichiers envoyés par S3, dans S3/photos/2026](assets/connecteur-s3-fichiers.png)

Le chemin S3 `photos/2026/plage.jpg` est le fichier `/S3/photos/2026/plage.jpg` de votre espace. Ce sont des fichiers ordinaires : ouvrez-les, partagez-les ou restaurez une version. Dans l'autre sens, un fichier déposé dans ce dossier est visible par le logiciel S3.

---

### B.3 bis API S3 : ouvrir un autre dossier

*Depuis la 0.1.0-beta.11.* Dans « Mes fichiers », menu ⋯ du dossier → **API S3** → « Créer un bucket vers ce dossier… ». Le dossier reste à sa place et porte le nom du bucket en étiquette.

![Création d'un bucket vers un dossier, en lecture seule](assets/connecteur-s3-relier.png)

Renommé ou déplacé dans S3M, le dossier garde son bucket. Renommé depuis le lecteur, il devient « introuvable » : retirez le bucket, puis recréez-le. Retirer le bucket coupe l'accès sans toucher aux fichiers.

---

### B.3 bis API S3 : qui a droit à quoi

![Buckets, clés autorisées et droits](assets/connecteur-s3-droits.png)

« Modifier », sur un bucket ou sur une clé : aucun accès, lecture seule, ou lecture et écriture. L'écriture permet aussi de supprimer. Un dossier relié n'est ouvert qu'aux clés que vous choisissez ; donnez une clé à chaque logiciel, avec le strict nécessaire. La première ligne vaut pour les buckets créés plus tard dans `/S3`. Vos clés d'avant gardent leur accès à `/S3`, sans plus.

Une clé peut avoir une **durée de validité** : illimitée, 30, 60, 90 jours ou un autre nombre. L'échéance est signalée 7 jours avant ; « Modifier » la repousse, même après coup, sans rien changer dans votre logiciel. Une clé révoquée l'est pour de bon ; elle reste affichée 30 jours.

Clés, droits et dossiers reliés restent **sur cet ordinateur** : sur un autre appareil, recréez-les.

---

### B.3 bis API S3 : qui peut se connecter ?

*Depuis la 0.1.0-beta.11.* Choisissez sur le schéma, puis « Appliquer » :

![Schéma : ce PC, réseau local, box, Internet](assets/connecteur-s3-portee.png)

| Choix | Qui | À faire |
|---|---|---|
| **Ce PC** | vos logiciels, ici | rien |
| **Réseau local** | les appareils de chez vous ; les adresses d'Internet sont refusées | pare-feu, certificat, une clé |
| **Internet** | toute machine peut tenter, une clé reste nécessaire | la même chose, plus la redirection dans la box |

Sur un Wi-Fi public, revenez à « Ce PC » : le réseau local y est celui de tout le monde.

---

### B.3 bis API S3 : depuis une autre machine

« Afficher le certificat » : enregistrez-le dans `s3m.pem` sur l'autre machine, et créez-lui une clé.

```bash
restic --cacert s3m.pem -r s3:https://192.168.1.20:8780/sauvegarde backup ~/Documents
rclone --ca-cert s3m.pem copy ~/Photos s3m:photos
```

**Par Internet**, saisissez l'adresse publique de la box ou un nom de domaine : elle remplace `192.168.1.20`. S3M affiche la redirection à recopier dans la box, mais ne la crée pas et ne peut pas vérifier l'accès : essayez en 4G. Un VPN reste plus sûr qu'un port ouvert.

---

### B.4 Partages

![Partages donnés et reçus](assets/connecteur-expert-partages.png)

Un partage transmet des clés, pas une copie : quelqu'un qui a déjà lu un fichier l'a lu, même après retrait. Vous changez d'identité ou de Nœud ? Vos partages continuent.

---

<!-- _class: dense -->

### B.4 Partages : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Partager avec un contact | - | Lui seul peut déchiffrer. Il faut son code de contact (sa page Contacts, « Copier mon code de contact »). |
| Lien public | - | Toute personne qui a le lien peut lire. À traiter comme un mot de passe. |
| Expiration | à choisir | Fixez-en toujours une pour un lien public. |
| Ajouter un partage reçu | - | Collez le lien ou l'invitation ; le contenu apparaît dans `.shared`. |

**Cas d'usage** : photos de vacances pour la famille : un partage de dossier par contact, 30 jours.

---

### B.5 Contacts

![Contacts, code de contact et QR code](assets/connecteur-expert-contacts.png)

| Action | Effet et cas d'usage |
|---|---|
| Ajouter un contact | Son code de contact `S3MC1:…`, collé, ou lu par la caméra sur son écran (QR code animé). **Comparez l'empreinte de vive voix.** Sans ce code, vous ne pouvez pas l'inviter à un partage ; il arrive seul avec un partage reçu de lui. Son identifiant seul est accepté, après confirmation. |
| Enregistrer le QR code (GIF) | Votre QR code en image animée, à envoyer. La personne l'affiche sur un autre écran et la scanne avec S3m. |
| Exporter / importer | Pour donner la liste à un proche. Vos propres appareils ont déjà tous la même. |

Un contact change d'identité ? Sa fiche suit seule s'il partage quelque chose avec vous. Sinon, demandez-lui son nouveau code de contact.

---

### B.6 Mon Nœud : rattachement et audit

![Nœud rattaché et audit de la dispersion](assets/connecteur-expert-noeud.png)

L'audit vérifie que **votre** Nœud disperse vraiment, sans le croire sur parole.

---

### B.6 Mon Nœud : espace et administration

![Espace, Nœuds proposés, administration à distance](assets/connecteur-expert-noeud-2.png)

L'adresse d'administration est préremplie avec celle de votre Nœud. Il reste un code 2FA à saisir, ou une clé de sécurité à présenter.

---

<!-- _class: dense -->

### B.6 Mon Nœud : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Nom du Nœud | vide | Étiquette locale, utile avec plusieurs identités. |
| Contrôle du catalogue | 1 jour | Relit la liste des fragments publiée par le Nœud. |
| Contrôle des fragments | 6 h | Interroge les partenaires en direct. |
| Fragments par contrôle | 8 | Plus haut : fraude vue plus tôt, plus de trafic. |
| Délai de dispersion toléré | 1 jour | Au-delà, un bloc non dispersé devient un constat. |
| Lancer l'audit maintenant | action | Après une panne, ou avant de confier des données importantes. |
| Administrer mon Nœud à distance | - | Code 2FA ou clé de sécurité, IP et port du Nœud (préremplis), phrase de passe si le Nœud est verrouillé. |

**Cas d'usage** : votre Nœud est chez un ami. Lancez l'audit une fois par mois et lisez les constats.

---

### B.7 Messages

![Messages du Nœud et réponse](assets/connecteur-expert-messages.png)

10 messages par 24 h, 4 Kio de quota chacun, conservés 30 jours. Ce n'est pas une messagerie : c'est le téléphone de service.

---

<!-- _class: court -->

### B.8 Changer de Nœud

![Migration vers un autre Nœud](assets/connecteur-expert-changer-noeud.png)

| Champ | Effet et cas d'usage |
|---|---|
| Identifiant et adresse | Le nouveau Nœud récupère vos blocs depuis l'ancien, ou depuis la parité si l'ancien est mort. |

Vous continuez à travailler pendant le transfert. L'annulation est possible jusqu'à la bascule. **Réactivez ensuite la 2FA** : elle dépend du Nœud.

---

### B.9 Écriture d'urgence

![État de l'écriture d'urgence, inactive](assets/connecteur-expert-urgence.png)

Lecture seule. « Inactive (Nœud joignable) » est l'état normal. Le mécanisme est détaillé en [annexe C](#annexe-c).

---

### B.10 Flux et espace

![Flux entre le poste, le Nœud et ses partenaires](assets/connecteur-expert-flux.png)

Votre poste n'écrit qu'à votre Nœud. C'est lui qui paie l'upload vers les partenaires.

---

### B.11 Mon compte : identité et appareils

![Identité et appareils](assets/connecteur-expert-compte.png)

Un appareil que vous ne reconnaissez pas ? Direction [annexe D](#annexe-d).

---

### B.11 Mon compte : sécurité

![2FA et clés de sécurité du compte](assets/connecteur-expert-compte-2.png)

Partout où un code est demandé, une clé de sécurité fait l'affaire. Phrase volée ? « Changer d'identité », plus bas sur la page : voir [D.2](#annexe-d).

---

<!-- _class: dense -->

### B.11 Mon compte : options

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Pseudo | vide | Étiquette lisible ; seule l'empreinte prouve l'identité. |
| Renommer cet appareil | nom du poste | Visible de vos seuls appareils. |
| Activer / retirer la 2FA | non activée | Retrait sans code ni clé : 7 jours d'attente. |
| Clés de sécurité | aucune | 8 au plus. Deux sont conseillées, l'une gardée en lieu sûr. |
| Renouveler la clé d'attachement | action | Après une migration annulée. Refusé tant qu'un dépôt d'urgence existe. |
| Changer d'identité | 2FA ou 72 h | Phrase volée : nouveaux 24 mots, l'ancienne identité est révoquée. |

**Cas d'usage** : vous vendez un PC. Démontez l'identité et effacez le disque. Si le PC a été **volé** et n'était pas chiffré, changez d'identité.

---

<!-- _class: court -->

### B.12 Stockage local

![Emplacement et taille du cache](assets/connecteur-expert-stockage-local.png)

| Option | Défaut | Effet, et quand y toucher |
|---|---|---|
| Emplacement du cache | dossier de l'identité | À déplacer vers un disque plus grand. |
| Taille maximale | 2 Gio | Plus grand : moins de relectures réseau. |
| Vider le cache | action | Rend la place ; n'efface aucun fichier. |

---

### B.13 État de santé

![État général du Connecteur](assets/connecteur-expert-sante.png)

À joindre à toute demande d'aide, après avoir masqué les identifiants.

---

### B.13 État de santé : suite

![Incidents, annuaire et configuration](assets/connecteur-expert-sante-2.png)

**Budget hors ligne** (4 Gio) et **intervalle de surveillance** (5 min) se lisent ici et se changent dans `connector.json`.

---

### B.14 Journal

![Journal du Connecteur](assets/connecteur-expert-journal.png)

Conservation : 90 jours par défaut. Filtre, plage de dates et export CSV pour reconstituer un incident.

---

<!-- _class: court -->

<a id="annexe-c"></a>

## C. Pannes et reconstruction

### C.1 Nœud éteint : vous continuez

![Accueil du Connecteur avec le Nœud hors ligne](assets/connecteur-hors-ligne.png)

Lecture : cache local, sinon reconstruction depuis les partenaires. Écriture : file locale. Rien à faire, sauf rallumer le Nœud.

---

### C.2 La WriteQueue : utile, mais bornée

![File d'écriture hors ligne avec une modification en attente](assets/connecteur-writequeue.png)

- **Saturation** : 4 Gio, partagés avec l'écriture d'urgence. File pleine, nouvelles écritures refusées.
- **Conflits** : deux appareils modifient le même fichier ? Une copie de conflit est créée, rien n'est fusionné.
- **Intégrité** : avant dépôt, la file n'existe que sur ce poste. Disque perdu, écritures perdues.

---

### C.3 Écriture d'urgence : l'EmergencyManifest

![Chronologie de l'écriture d'urgence](assets/schema-urgence.png)

Après 5 min sans Nœud, le Connecteur dépose ses blocs chiffrés chez 4 Nœuds de secours et publie un **EmergencyManifest**. Chaque bloc n'est que chez **un** Nœud de secours : c'est un filet, pas une dispersion.

---

### C.3 Quand le dépôt d'urgence échoue

![Écriture d'urgence en échec : 0 Nœud de secours trouvé, 4 nécessaires](assets/connecteur-urgence.png)

Cas réel de la démo : ses Nœuds n'ont que des adresses locales, absentes de l'annuaire. **0 trouvé, 4 nécessaires.** Les écritures restent alors sur ce poste, en sécurité tant que son disque l'est.

---

<!-- _class: court -->

### C.4 Nœud détruit : tout reconstruire

![Identité existante reconnue : nouveau QR code et bouton Démarrer et restaurer le Nœud](assets/noeud-restauration.png)

1. Nouvelle machine, disque vide, même installation.
2. « Identité existante », « Saisir les 24 mots » **du Nœud**, puis « Démarrer et restaurer le Nœud ».
3. Le Nœud lit sa fiche d'annuaire, sa configuration, puis reconstruit chaque utilisateur depuis 4 fragments sur 12.

Les adresses changent ? Refaites la redirection de ports. N'attendez pas : les fragments d'un Nœud muet sont purgés après 6 mois.

---

<!-- _class: court -->

### C.5 PC détruit : retrouver ses fichiers

![Grille de saisie des 24 mots d'une identité existante](assets/connecteur-reprise.png)

Lancez S3m, « J'ai déjà une identité S3m », « Saisir les 24 mots » **de l'utilisateur**. L'annuaire indique votre Nœud.

| Perdu | Récupérable ? |
|---|---|
| PC seul, ou Nœud seul | Oui, avec la phrase correspondante |
| PC **et** Nœud | Oui, avec les deux phrases |
| Phrase, mais un appareil fonctionne encore | Copiez vos fichiers, puis changez d'identité |
| Phrase et tous les appareils | **Non** |

---

<a id="annexe-d"></a>

## D. Compromission, messagerie et MFA

### D.1 Pourquoi la 2FA change tout

Sans elle, 24 mots volés suffisent pour vous **évincer** de votre compte.

| Action | Avec un code ou une clé | Sans l'un ni l'autre, ou 2FA inactive |
|---|---|---|
| Changer d'identité, purger l'historique | Immédiat | 72 h, annulable |
| Retirer la 2FA (utilisateur) | Immédiat | 7 jours |
| Volumes, clé d'annonce, alerte (Nœud) | Immédiat | 72 h, annulable |
| Administrer le Nœud à distance | Possible | **Impossible** |

5 codes faux : blocage de 15 min. Une clé de sécurité passe quand même, et lève le blocage.

**Ce qu'elle ne fait pas** : elle ne chiffre rien. Un voleur de phrase peut toujours **lire** vos fichiers. Côté utilisateur, elle est contrôlée par votre Nœud seulement : un Nœud malveillant peut l'ignorer.

---

<!-- _class: court -->

<a id="cles-securite"></a>

### D.1 Clés de sécurité : le code en moins

![Clés de sécurité du Nœud : clé enregistrée et ajout d'une autre](assets/noeud-cles-securite.png)

- **Lesquelles** : clé USB FIDO2, Windows Hello, Touch ID. Un **seul** facteur suffit : clé ou code.
- **Enregistrer** : 4 mots de la phrase pour la première. Ensuite, « Ajouter » demande un code, « Utiliser » une clé déjà enregistrée.
- **Clé intégrée** : elle ne sert que sur son ordinateur.
- **Contre l'hameçonnage** : un site qui imite S3m n'obtient rien, la clé ne répond qu'à `localhost`.

---

### D.1 Clés de sécurité : côté utilisateur

![Section Clés de sécurité du compte utilisateur, dans le Connecteur](assets/connecteur-cles-securite.png)

La première clé donne 10 codes de secours : notez-les. Si tout est perdu, le retrait attend 7 jours et reste annulable.

---

<!-- _class: court -->

### D.2 Phrase utilisateur volée : changer d'identité

![Clé d'attachement et changement d'identité, dans le Connecteur](assets/connecteur-rotation.png)

1. Depuis un poste sain : Mon compte > **Changer d'identité**, avec un code 2FA ou une clé de sécurité.
2. Notez les 24 **nouveaux** mots. Le Nœud transfère le compte et révoque l'ancienne identité.
3. Les appareils que vous **cochez** suivent seuls ; les autres demandent la nouvelle phrase. Ne cochez que ceux que vous reconnaissez.
4. Rechiffrez depuis l'explorateur (« Tout rechiffrer ici »). Les anciennes clés s'effacent seules quand plus rien n'en dépend.
5. Vos partages continuent. Si le voleur a pu les lire : « Renouveler les partages ».

---

### D.3 Les 72 heures qui sauvent

![Changement d'identité différé, annulable](assets/connecteur-operations-attente.png)

Sans 2FA, la demande attend et le Nœud envoie un message. **Vous n'avez rien demandé ? Annulez, puis changez d'identité vous-même.**

Limite : ce qui a déjà été lu reste compromis. Le voleur peut aussi avoir agi le premier.

---

### D.4 Nœud compromis : quelle clé a fui ?

| Ce qui a fui | Réponse | Ce qui protège vos utilisateurs |
|---|---|---|
| Session du dashboard | Fermez-la, redémarrez, annulez les opérations en attente | 2FA et délai de 72 h |
| Clé du Nœud, sans la phrase | Nouvelle identité, pointeur de migration signé par la clé de secours | Leur accord explicite |
| **Les 24 mots du Nœud** | Alerte signée par la **clé d'annonce** | La clé mémorisée par leur Connecteur |
| 24 mots **et** phrase d'annonce | Téléphone, courriel, visite | Rien dans le protocole |

Les fichiers restent illisibles dans tous les cas : leurs clés ne sont pas sur le Nœud. Ce qui est en jeu, c'est la disponibilité et les métadonnées.

---

### D.5 Nœud compromis : le déroulé

1. **Isoler** : coupez le Nœud du réseau. Ne relancez pas la même phrase ailleurs en parallèle.
2. **Préparer** : nouveau Nœud, nouvelle phrase, sur une machine réinstallée.
3. **Alerter** : Utilisateurs > Messages > « Alerte : ce Nœud est compromis », avec la phrase d'annonce et l'identifiant du nouveau Nœud. Simple changement de machine, sans vol de phrase ? « Annoncer le remplacement », page Sécurité, suffit.
4. **Confirmer** par un autre canal l'empreinte du nouveau Nœud.
5. **Migrer** : chaque utilisateur accepte « Changer de Nœud ». Ses blocs viennent de l'ancien Nœud ou de la parité.

L'alerte est aussi copiée dans l'annuaire : elle arrive même si l'ancien Nœud reste éteint. Pour l'envoyer, un Nœud doit être en marche ; prévoyez un court redémarrage, si possible hors de portée de l'intrus.

---

### D.6 Rotation des clés : laquelle, quand ?

| Clé | Quand | Effet |
|---|---|---|
| Identité utilisateur (24 mots) | Phrase vue, poste volé | Nouveaux mots, ancienne identité révoquée |
| Clé d'attachement | Migration annulée | Le Nœud pressenti perd l'accès au catalogue |
| Clé d'annonce | Phrase d'annonce perdue | Chaque utilisateur doit accepter |
| 2FA | Téléphone perdu | Nouveau QR code, puis réactivation |
| Clé de sécurité | Clé perdue ou volée | Retirez-la avec une autre clé ou un code |
| Identité du Nœud | Machine compromise | Nouveau Nœud, migration des utilisateurs |

Aucune rotation régulière n'est utile : tournez une clé sur **événement**, pas par calendrier.

---

<a id="annexe-e"></a>

## E. Diagnostic, monitoring, dépannage

### E.1 La routine de l'administrateur

| Rythme | À regarder | Bon signe |
|---|---|---|
| En continu | Webhook ou courriel | Silence, et une alerte d'essai reçue ce mois-ci |
| Hebdomadaire | Santé du Nœud | Tout au vert, 12 partenaires ou plus |
| Hebdomadaire | Protection | Redondance proche de 300 %, 0 fraude |
| Mensuel | Équilibre du stockage | 3 ou plus |
| Mensuel | Planification, anomalies seulement | Liste vide |
| Mensuel | Processeur, mémoire, disques : écran [Monitoring](#annexe-a) | Pas de disque au-dessus de 90 % |
| Semestriel | Restauration sur une machine de test | **Nœud d'origine éteint** pendant l'essai |

---

### E.2 Dépannage : le Nœud

| Symptôme | Cause probable | Geste |
|---|---|---|
| Joignabilité rouge | NAT, UPnP absent | Rediriger 4001 TCP **et** UDP, renseigner l'IP publique |
| « Non joignable en IPv6 » | Pare-feu IPv6 de la box | Y autoriser 4001 TCP **et** UDP vers le Nœud. Nouvel essai toutes les 10 minutes |
| Aucun partenaire | Amorçage injoignable, heure fausse | Vérifier les Nœuds d'amorçage, l'horloge (NTP) |
| Partenaires qui partent | Coupures, upload saturé | Limiter les coupures, regarder Flux et espace |
| Redondance sous 300 % | Moins de 12 partenaires | Attendre la réparation, élargir la recherche |
| Équilibre sous 3 | Trop de quotas promis | Ajouter un disque ou baisser les quotas |
| Nœud muet après une coupure | Phrase de passe attendue | Le déverrouiller, localement ou à distance |
| Identité dupliquée | Dossier du Nœud copié | Arrêter l'un des deux, tout de suite |

---

### E.3 Dépannage : le Connecteur

| Symptôme | Cause probable | Geste |
|---|---|---|
| Icône orange | Nœud injoignable | Rien d'urgent ; vérifier le Nœud |
| Icône rouge | Conflit, quota, accès aux fichiers | Ouvrir le tableau de bord, lire l'accueil |
| Lecteur absent | WinFsp ou `fuse3` manquant, lettre prise, dossier non vide | Installer WinFsp ou `fuse3`, changer de lettre ou de dossier |
| « Connexion en attente de votre preuve d'identité » | Calcul en cours | Attendre 1 à 2 min |
| « Rattachement refusé par votre Nœud » | Inscription fermée ou complète | Donner son identifiant à l'opérateur |
| Dossier « déjà utilisé » | Autre identité S3m, ou autre service de synchronisation | Choisir un autre dossier dans Accès aux fichiers |
| Synchronisation bloquée | Modification massive | Accepter ou refuser, après vérification |
| Quota dépassé | Historique, petits fichiers | Nettoyer les blocs, purger, demander plus |
| « Mise à jour de S3m nécessaire » | Version trop ancienne pour votre Nœud | Installer la nouvelle version ; vos modifications en attente partent ensuite |

---

### E.4 Lire les traces, demander de l'aide

```bash
docker logs --tail 200 s3m-node     # Nœud sous Docker
docker exec s3m-node ls /data       # configuration et données
```

- **Dans l'interface** : Système > Journal, puis « Exporter en CSV ».
- **Sous Windows** : les journaux de S3m sont dans le dossier `logs`, sous `%APPDATA%\S3m\<réseau>`.
- **Avant de publier une trace**, retirez l'URL du dashboard (elle contient le jeton), les adresses IP et les identifiants.
- **Ne transmettez jamais** le dossier de données : il contient des secrets chiffrés, et parfois la phrase du Nœud.

---

<a id="annexe-f"></a>

## F. Threat model et limites

### F.1 Modèle de menace, en bref

| Adversaire | Ce qu'il obtient | Ce qui l'arrête |
|---|---|---|
| Partenaire curieux | Des fragments opaques, un rythme de dépôt | Chiffrement chez vous |
| Partenaire tricheur | Rien, il est exclu | Preuves de stockage, liste noire |
| Opérateur du Nœud | Volumes, horaires, IP | Pas les contenus ; audit de dispersion |
| Observateur de l'annuaire | Nœuds, adresses, fiches signées | Rien : c'est public par conception |
| Attaquant Sybil | Quelques places | Preuve VDF, confiance lente, limite par sous-réseau |
| Futur ordinateur quantique | Le trafic enregistré aujourd'hui : métadonnées | Contenus, clés du Nœud, signatures et invitations de partage déjà protégés ; transport à venir ([G.1](#evolutions)) |
| Page web malveillante | Rien | API locale sur `localhost`, jeton, contrôle d'`Origin` |
| **Malware sur votre PC** | **Tout ce que vous ouvrez** | Rien dans S3M |

---

### F.2 Privacy by design : l'angle critique

- **Les métadonnées parlent.** Votre Nœud sait quand vous travaillez et combien vous stockez. S'il est à vous, tout va bien. S'il est à un tiers, choisissez-le.
- **L'adresse IP d'un Nœud est publique.** Un Nœud à domicile annonce une ligne à domicile.
- **L'API locale est en HTTP**, pas en HTTPS : elle ne quitte pas la machine, mais un programme de votre session peut l'atteindre s'il trouve le jeton.
- **Confiance dans le code.** Le chiffrement ne vaut que si l'exécutable est sain. Compilez-le vous-même si vous le pouvez.
- **Jeune projet.** Ce document ne s'appuie sur aucun audit de sécurité externe.

---

### F.3 Démarrage à froid et période de chauffe

| Moment | Confiance d'un nouveau partenaire | Avec 16 partenaires |
|---|---|---|
| Jour 0 | 16 Mio | 256 Mio |
| Semaine 2 | 64 Mio | 1 Gio |
| Semaine 4 | 256 Mio | 4 Gio |
| Semaine 6 | 1 Gio | 16 Gio |
| Semaine 8 | 4 Gio | 64 Gio |

Plafond théorique, sans manquement et en comptant la **parité** : divisez par 3 pour vos données utiles. Soit environ 21 Gio au bout de deux mois.

Le reste attend sur votre Nœud, sans copie distante. **Ne supprimez pas vos anciennes sauvegardes pendant la chauffe.**

---

### F.4 Ce que la souveraineté coûte

| Vous gagnez | Vous payez |
|---|---|
| Aucun mot de passe à confier | Aucune réinitialisation possible |
| Aucun hébergeur | NAT, pairs, disques, alertes : c'est vous |
| Pas de facture au Go | 4 fois le volume en disque, 3 fois en upload |
| Résistance à la panne d'un site | Des semaines de chauffe |
| Écriture hors ligne | 4 Gio de tampon et des conflits à arbitrer |

**Prenez plutôt S3** s'il vous faut une API, un engagement de service, du débit garanti ou un support à appeler.

---

### F.5 Sous le capot, pour les curieux

| Brique | Choix |
|---|---|
| Réseau | libp2p : TCP et QUIC, Noise, annuaire Kademlia |
| Redondance | Reed-Solomon, k = 4, 12 parités |
| Format | FlatBuffers ; en-tête de bloc avec numéro de version |
| État local | SQLite en mode WAL |
| Stockage | Conteneurs de 4 Gio, blocs de 64 Kio |
| Anti-Sybil | VDF de Wesolowski |
| Identité | Phrase BIP-39 de 24 mots, signatures hybrides Ed25519 et ML-DSA-65 |
| Clé partagée avec le Nœud | Hybride X25519 et ML-KEM-768 |

L'en-tête versionné permet de changer d'algorithme sans rendre illisibles les anciens blocs. Pour aller plus loin : la [spécification](index.md).

---

<a id="annexe-g"></a>

## G. Prochaines évolutions et conclusion

<a id="evolutions"></a>

<!-- _class: dense -->

### G.1 Arrivé récemment

| Nouveauté | Ce qu'elle apporte |
|---|---|
| **[IPv6](01-network-dht/traversee-nat.md#ipv6)** | Connexions directes en IPv6, même derrière une IPv4 partagée. L'adresse n'est publiée qu'une fois vérifiée par un autre Nœud. |
| **Cryptographie post-quantique** | Clé partagée avec le Nœud, signatures et invitations de partage : l'algorithme classique **et** son successeur. Il faut casser les deux. |
| **Changement d'identité complet** | Les appareils cochés suivent seuls, les partages et les contacts continuent, les anciennes clés s'effacent quand elles ne servent plus. |
| **Contacts sur tous vos appareils** | Un contact ajouté sur le PC est aussi sur le portable. |
| **Réparation automatique** | Un bloc abîmé chez le Nœud est reconstruit et remplacé. La page Santé montre les réparations. |
| **Nœud de remplacement annoncé** | Vos utilisateurs voient l'empreinte du nouveau Nœud et décident. |
| **S3m sous Linux** | Application de bureau, lecteur FUSE, et image Docker du Nœud prête pour un NAS. |
| **Secrets du Nœud chiffrés** | Alertes (SMTP, webhook) et secrets de la 2FA chiffrés sur le disque. Configuration sauvegardée, chiffrée, dans l'annuaire et retrouvée avec les 24 mots. |
| **[Monitoring](#annexe-a)** | La machine du Nœud sur 24 h, avec des seuils d'alerte. |
| **[Clés de sécurité](#cles-securite)** | Clé USB FIDO2, Windows Hello ou Touch ID, en plus du code ou à sa place. |
| **Code 2FA du Nœud indépendant des 24 mots** | Tiré au hasard, jamais publié : voler la phrase ne donne plus le code. Nouveau QR code à scanner après une restauration. |

**Depuis la 0.1.0-beta.7, réinstallez à neuf** Nœuds et Connecteurs : les formats d'avant le post-quantique sont refusés, sans conversion. Copiez d'abord vos fichiers hors de S3M.

Règles détaillées : [post-quantique](08-agilite-crypto/tag-hybride.md), [changement d'identité](05-securite/incidents-compromissions.md), [monitoring](07-deploiement/monitoring.md), [MFA](05-securite/mfa.md).

---

### G.1 Encore à venir

Le chiffrement de **transport** (Noise, QUIC) passera au post-quantique quand `libp2p` le permettra. Les clés partagées avec le Nœud, les signatures, les invitations de partage et la remise d'une nouvelle phrase à vos autres appareils sont déjà protégées.

**Et si un algorithme doit être remplacé ?** Le changement est [prévu](08-agilite-crypto/migration-vehicule.md) :

- Vous mettez S3m à jour, **rien d'autre** : même phrase, mêmes fichiers, mêmes partenaires.
- Une date de bascule est annoncée au moins 6 mois avant. Votre Nœud vous prévient.
- Un partenaire en retard n'est pas exclu : ses fragments sont gardés 6 mois, et recopiés ailleurs avant la bascule.
- Un logiciel trop ancien affiche « Mise à jour de S3m nécessaire » et garde vos modifications.

Les versions d'aujourd'hui savent déjà reconnaître cette annonce. La bascule elle-même sera écrite avec le premier algorithme de remplacement.

---

### G.2 Conclusion

- S3M remplace un **contrat** par du **troc** et un support client par **vous**.
- Le contenu est protégé par conception. Les métadonnées et votre poste, non.
- La résilience est réelle : 8 partenaires sur 12 peuvent disparaître. Elle s'installe en semaines, pas en minutes.
- Commencez par des données dont vous avez **déjà** une copie.

**La règle d'or** : deux phrases, deux papiers, deux endroits.

---

### Checklist : dix essais avant de lui faire confiance

- [ ] 1. Copier un dossier, attendre une redondance de 300 %
- [ ] 2. Recevoir l'alerte d'essai du Nœud
- [ ] 3. Lire un fichier depuis un second appareil
- [ ] 4. Éteindre le Nœud, écrire un fichier, le rallumer, vérifier l'envoi
- [ ] 5. Modifier un même fichier sur deux postes, retrouver la copie de conflit
- [ ] 6. Supprimer un fichier, le restaurer depuis l'historique
- [ ] 7. Modifier plus de 100 fichiers, constater le blocage
- [ ] 8. Demander un changement d'identité sans code, puis l'annuler
- [ ] 9. Reprendre l'identité avec les 24 mots sur un poste vierge
- [ ] 10. Nœud d'origine éteint, le restaurer sur une autre machine

Les dix passent ? Vous avez une copie de plus, et vous savez vous en servir.
