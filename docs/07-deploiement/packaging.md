---
id: deploiement.packaging
kind: narrative
title: "Packaging & Interface (Dashboards)"
section: "§7.3"
status: draft
verified_by: []
---

# Packaging & Interface

Deux applications Web locales distinctes (`http://localhost:<port>`) — l'une
pour le **Nœud**, l'autre pour le **Connecteur**. Chacune est un ensemble de
fichiers web statiques **servis par le binaire lui-même**, qui dialogue avec
le moteur par l'[API locale](#api-locale) ci-dessous.

## Dashboard Nœud

Au premier lancement, le dashboard propose **nouvelle identité** ou
**identité existante**, sous identité temporaire, et affiche le code
d'appairage ([`deploiement.appairage-admin`](appairage-admin.md)) ; il passe
ensuite au dashboard ci-dessous sans changer d'adresse ni de jeton. La
section « 2FA du nœud » affiche à la demande le QR code 2FA et, une fois le
2FA activé, permet de le régénérer.

**Ports du Nœud** : `listen` (par défaut `/ip4/0.0.0.0/tcp/4001`) porte toute
la pile réseau — DHT, échange de blocs, traversée de NAT — en TCP, et QUIC
sur le même numéro en UDP ; `admin_listen` (4003, TCP) porte le canal
d'administration. Les deux sont doublés en IPv6
([`network.traversee-nat`](../01-network-dht/traversee-nat.md#ipv6)). Les anciens réglages `dht_listen` / `blocks_listen`
restent lus s'ils figurent dans la configuration.

Volumes et quotas ([`node.NodeConfig`](../02-schemas/node/NodeConfig.md)),
utilisateurs rattachés
([`node.AttachedUser`](../02-schemas/node/AttachedUser.md)), état des
partenaires ([`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md),
dernière PoS réussie, purge à venir), liste noire
([`securite.blacklist-fraude`](../05-securite/blacklist-fraude.md)), taux
de republication DHT
([`network.dht-directory`](../01-network-dht/dht-directory.md)), alertes de
scrubbing/auto-réparation
([`securite.integrite-autoreparation`](../05-securite/integrite-autoreparation.md)),
espace de secours occupé/réservé pour tiers en détresse
([`protocols.espace-secours`](../04-protocols/espace-secours.md)).

### Liste des partenaires et carte {: #carte }

Ajout du 2026-11-20 ([`protocols.partenariat-automatique`](../04-protocols/partenariat-automatique.md)) :

- liste des partenaires triable : score et composantes, état (actif, en
  retrait, terminé), fragments confiés et reçus, dernier
  challenge réussi, latence, pays ;
- **carte du monde** plein écran : partenaires, Nœuds non partenaires
  (candidats découverts), Nœuds en liste noire, Utilisateurs rattachés —
  chaque type affichable ou masquable ; points proches regroupés en bulles
  portant leur nombre, dégroupées au zoom ; détail au clic ;
- fond de carte embarqué (Natural Earth, domaine public) : aucune tuile ni
  service en ligne ;
- localisation par adresse IP avec une base locale au format MMDB (DB-IP
  « City Lite », CC BY 4.0, attribution affichée), téléchargée à la demande
  de l'opérateur (`s3m-node geoip-update`, ou bouton du dashboard :
  téléchargement en arrière-plan et rechargement sans redémarrage) ; si cette
  base n'est pas téléchargeable, **repli automatique sur le pays** d'après
  les données publiques des cinq registres Internet régionaux (fichier
  local `rir-country.bin`, point au centre approximatif du pays, source
  affichée) ; adresse publiée dans
  l'entrée DHT pour les Nœuds, adresse de la dernière connexion pour les
  Utilisateurs (enregistrement désactivable) ; une adresse privée (réseau
  local) est localisée par l'adresse publique de ce Nœud (`public_ip`,
  adresse externe confirmée, adresse de la box lue par UPnP même si
  l'ouverture de port est refusée, ou adresse vue par un pair distant) et marquée « réseau local » ;
  adresses inconnues, ou privées sans adresse publique connue, comptées
  « non localisées ».

Pendant un cycle de recherche de partenaires ou de contrôles (ajout du
2026-12-04), la liste des partenaires, la carte, les contrôles, le snapshot
et le journal affichent le dernier état lu avant le cycle. Ils ne se vident
pas et n'affichent pas « en ligne : ? » ; ils se mettent à jour à la fin du
cycle. Le cycle en cours y est signalé : « cycle en cours depuis » (heure de
début) et, pour la dispersion, les groupes de blocs déjà dispersés pendant
le cycle.

### Configuration depuis le dashboard {: #configuration }

Ajout du 2026-11-20, révisé le 2026-12-13 : les réglages de `node.json`
s'affichent et se modifient dans la section qu'ils concernent
([réglages sur place](#reglages-sur-place)), avec leurs valeurs
effectives. Seuls les champs modifiés sont
réécrits ; la configuration complète est validée avant une écriture
atomique. La politique d'acceptation des partenaires et l'enregistrement
des adresses des Utilisateurs s'appliquent immédiatement ; les autres
réglages au prochain redémarrage : la ligne concernée porte la mention
« au prochain redémarrage », et l'Accueil en donne la liste à côté de
« Redémarrer le Nœud ». Identité,
répertoires, volumes et paramètres d'effacement (k, coef) ne sont pas
modifiables ainsi (risque de perte de données).

### Garde-fou d'horloge {: #horloge }

Ajout du 2026-11-25. À chaque cycle (30 s), le Nœud compare l'heure système
au temps réellement écoulé ; un écart de plus d'un jour (heure avancée ou
reculée), une heure antérieure au dernier arrêt ou un arrêt de plus de
7 jours **gèlent les suppressions liées au temps** : Utilisateurs
inactifs ([`protocols.partenariat-automatique#inactivite`](../04-protocols/partenariat-automatique.md#inactivite)),
versions expirées ([`protocols.historique-versions`](../04-protocols/historique-versions.md)),
blocs libérés, partenaires silencieux et analyse de leur disponibilité
([`protocols.volatilite-reparation`](../04-protocols/volatilite-reparation.md)),
dépôts de secours. Le gel survit à un redémarrage ; le tableau de bord
l'affiche (bandeau, carte « Horloge », section de la vue d'ensemble) et
l'opérateur le lève après avoir vérifié l'heure (« L'heure est juste :
reprendre »).

### Alertes hors tableau de bord {: #alertes }

Ajout du 2026-11-25. Les alertes critiques du Nœud — défaillance d'un
disque ([`securite.integrite-autoreparation#defaillance`](../05-securite/integrite-autoreparation.md#defaillance)),
maintenance, horloge à vérifier (§ précédent), sauvegarde de l'état
impossible et base du stockage corrompue
([`protocols.stockage-physique`](../04-protocols/stockage-physique.md#surveillance-base),
ajout du 2026-12-05) — sont envoyées à leur
apparition, et de nouveau si elles disparaissent puis reviennent, sur les
canaux de l'écran « Alertes » (Système) : fenêtre sur le bureau
de la machine du Nœud (Windows, activée par défaut), appel HTTP POST
`{"node", "alert", "detail"}` (webhook), courriel (serveur SMTP, STARTTLS
ou TLS, destinataires séparés par des virgules). Un envoi en échec est
noté au journal ; « Envoyer une alerte d'essai » vérifie les canaux. Un
serveur de courriel muet est abandonné après 8 s, et le message dit quoi
corriger : serveur introuvable ou muet, utilisateur ou mot de passe refusé
(Gmail : mot de passe d'application) (2026-12-24).
Dans la fenêtre et le courriel, titre et texte, alerte d'essai comprise, sont
dans la langue du Nœud ([`--lang`](#langue-console), anglais par défaut), et
non dans celle choisie dans un navigateur. Le JSON du webhook est
**toujours en anglais**, clés (`node`, `alert`, `detail`) et valeurs, quelle
que soit la langue du Nœud, pour rester stable et exploitable par des
logiciels tiers ; seul le nom du Nœud reste tel quel (précisé le 2026-12-23).

Ajouts du 2026-12-23 : les réglages d'alerte sont
[chiffrés sur le disque](configuration-noeud.md#disque), et les mêmes canaux
portent les [seuils d'alerte](monitoring.md#seuils) du processeur, de la
mémoire et des disques.

## Dashboards : écrans et menu {: #ecrans }

### Saisies et présentation {: #durees }

Ajout du 2026-11-26. Toute durée se saisit sous la forme « 10s », « 10min »,
« 2h » ou « 7d » (« 7j » accepté ; un nombre seul est dans l'unité du
champ) ; la valeur saisie est expliquée au survol (« 7 jours ») et le
libellé du champ rappelle les formats. Les durées affichées dans les
tableaux sont écrites en clair. L'espace offert aux partenaires se règle en
Mio. Les cases à cocher sont des interrupteurs ; le logo a un fond blanc
(thème foncé). Une saisie en cours garde le focus malgré le rafraîchissement
périodique.
Le rafraîchissement est chirurgical (ajout du 2026-12-04) : seuls les blocs
(bandeau, cartes, section, formulaires) dont les données changent sont
reconstruits, sur place. Les autres ne sont pas touchés : la position de
défilement et les sections repliées restent telles quelles. Un
bloc en cours d'utilisation (champ en saisie, liste déroulante ouverte) est
mis à jour quand on en sort. Un panneau ouvert reste ouvert : son contenu
n'est pas redessiné pendant une saisie, et s'il disparaît un instant (cycle du
Nœud), il n'est fermé qu'après 30 s d'absence.
Une durée qui n'est pas un nombre entier de l'unité du champ (« 2s » pour
un champ en jours) est refusée avec un message, jamais arrondie. Les
messages de retour restent 15 s à l'écran et se ferment d'un clic.

### Journal {: #journal }

Ajout du 2026-11-26. L'écran Journal (Système) filtre les événements
par période (« Du … au … », date et heure) en plus du filtre texte. Le
journal est gardé sur disque — `journal.log` du Nœud, `logs/s3m.log` de
S3m — et purgé chaque jour au-delà de sa conservation (90 jours par
défaut) : la conservation se règle dans la section Journal de cet écran,
sur le Nœud comme sur le Connecteur (`logs/conservation-jours`, commun à
toutes les identités du poste).

**Toujours en anglais** (ajout du 2026-12-04) : les lignes du journal —
fichiers sur disque, écran Journal, « Événements récents » des contrôles,
journal des volumes — sont écrites en anglais, quelle que soit la langue
du tableau de bord ou de S3m (seule la sortie console des exécutables
suit `--lang`, [langues](#langue-console)) (fichiers sans caractères accentués, lisibles par tout
support). Un texte français du catalogue repris dans une ligne (erreur,
état, notification) y est mis en anglais
(`s3m_protocol::i18n::english`). Le tableau de bord ne traduit pas ces
colonnes (`translate="no"`) ; la colonne « source » du Nœud vaut `node`,
`checks`, `partners`, `volumes` ou `stderr`.

**Lenteurs du Nœud** (ajout du 2026-12-04) : les requêtes des Connecteurs
et des partenaires sont servies hors de la boucle réseau du Nœud, qui
reste joignable pendant qu'une tâche travaille sur son état. Le journal
du Nœud signale toute tâche qui garde cet état au moins 1 s (« verrou du
Nœud gardé … s », avec l'endroit du code) et toute requête servie en 2 s
ou plus (« requête lente », avec son type et l'attente du verrou) : de
quoi trouver la cause d'un « Timeout » ou d'un « Nœud injoignable » côté
Connecteur.

### Clé d'alerte du Nœud {: #cle-alerte }

Une demande de remplacement de la clé d'alerte
([`protocols.canal-noeud`](../04-protocols/canal-noeud.md)) s'affiche en
tête de l'accueil, même en mode simple, avec une explication pour un
public non averti ; la décision (accepter, refuser, chacune confirmée) se
prend dans la fenêtre du message. « J'ai lu l'alerte » est dans la fenêtre
de l'alerte, et sur l'accueil tant qu'elle n'est pas acquittée.

### Favoris, éléments récents et versions {: #favoris }

- **Favoris** : étoile de chaque ligne de l'Explorateur (un clic) ; liste
  repliable en tête de l'accueil, renommable, ouvrant l'Explorateur au bon
  dossier.
- **Récents** : les 10 derniers éléments envoyés ou téléchargés depuis
  l'Explorateur, repliables, sur l'accueil.
- **Versions** (« Historique des versions ») : regroupées par jour (dépliable) ;
  pour un dossier, chaque version indique ses ajouts, suppressions et
  modifications par rapport à la précédente (sous-arbres identiques
  sautés), la version actuelle en tête.
- **Partager / Contacts** : partager se fait uniquement depuis l'Explorateur ;
  « Ajouter un contact » et « Ajouter un partage reçu » ouvrent une
  fenêtre sous leur liste ; le pseudo se règle dans la section Utilisateur.


### Mode simple et mode expert {: #modes }

Ajout du 2026-11-25. Chaque tableau de bord a deux jeux d'écrans : `pages`
(mode expert, tous les écrans, réglages et détails techniques) et
`pages simples` (mode simple, **par défaut**). L'interrupteur « Mode
expert » de l'en-tête bascule de l'un à l'autre ; le choix est mémorisé
dans le navigateur. En mode simple, seules les sections citées par chaque
écran s'affichent ; les sections propres au mode simple ne s'affichent
jamais en mode expert.

**Nœud** (révision du 2026-12-14) : le mode simple est le mode expert moins
quelques écrans (marqués `expert`) : Protection, Connexion, Monitoring (ajout du
2026-12-23), Planification (ajout du 2026-12-22), Journal et Diagnostic. Les écrans
communs ont le même contenu et le même ordre dans les deux modes. Sur
l'accueil, une carte qui mène à un écran masqué l'est aussi.

Les écrans de chaque mode sont listés dans [Organisation des
écrans](#organisation). Propres au mode simple : « En un coup d'œil »
(Connecteur : état en une phrase avec voyant, que faire, espace, envois en
attente).


Ajout du 2026-11-20. Chaque dashboard est découpé en écrans reliés par un
menu (latéral, en haut sur petit écran). Le moteur décrit les écrans
(`pages` : sections et actions de chacun) et les indicateurs de la vue
d'ensemble (`résumé` : libellé, valeur, état ok / attention / problème,
écran de détail au clic) ; ce qu'aucun écran ne cite tombe dans le
dernier. La liste des écrans est dans [Organisation des
écrans](#organisation).

Tant qu'une identité nouvelle n'est pas rattachée (autorisation de secours
encore jamais reçue) ou que l'accès à ses fichiers n'est pas ouvert,
l'Accueil du Connecteur affiche la **mise en route** : identité créée,
preuve d'identité (VDF, 1 à 2 min une seule fois), rattachement au Nœud,
accès aux fichiers, protection continue — chaque étape avec son état et son
explication.

**Preuve en cours de calcul** (ajout du 2026-12-24) : le Nœud a besoin de cette
preuve pour authentifier l'identité ; il ne peut pas lui répondre avant.
L'étape « Rattachement à votre Nœud » est donc « en attente », avec cette
explication. L'en-tête, l'icône et les autres écrans annoncent une connexion en
attente, jamais un Nœud hors ligne ou injoignable. Cette attente ne compte pas
comme une indisponibilité du Nœud : ni notification, ni écriture d'urgence.
La preuve n'est calculée qu'une fois, même si l'annuaire et le rattachement la
demandent en même temps.

Les tailles s'affichent en unités lisibles, les instants en date locale ;
chaque tableau se trie par colonne, se pagine au-delà de 25 lignes et
s'exporte en CSV ; une action peut exiger une fenêtre de confirmation
(`confirmer`). L'écran Connexion du Nœud affiche le **taux de
republication DHT** : part des entrées qu'il gère (entrée Node,
DispersalManifest de chaque Utilisateur) republiées dans la période de
[`network.dht-directory`](../01-network-dht/dht-directory.md#expiration-et-republication)
(30 jours, tolérance d'un jour) ;
l'écran courant est conservé au rechargement, et `#token=…&page=<id>`
ouvre directement un écran.

## Dashboards : retours d'action {: #retours }

Le résultat de chaque action s'affiche dans un message éphémère (succès ou
erreur), le bouton étant désactivé pendant l'envoi ; les actions propres à
un élément d'un tableau (par exemple « Choisir » un Nœud trouvé)
sont des boutons sur sa ligne. Ajout du 2026-11-22 : une ligne modifiable (utilisateur,
volume du Nœud) porte un seul bouton « Éditer », qui ouvre un **panneau**
modal regroupant ses modifications préremplies (quota et étiquette d'un
utilisateur ; chemin, capacité, retrait, perte et effacement d'un volume) ;
la page ne répète pas ces formulaires. Un secret remis une seule fois
(phrase d'annonce de
[`protocols.canal-noeud`](../04-protocols/canal-noeud.md)) s'affiche dans
un panneau qui ne se ferme qu'après confirmation, en grille de 6 × 4 mots,
avec la démarche à suivre — jamais dans un message éphémère.

Ergonomie commune (ajout du 2026-11-22) : les deux dashboards partagent
le même moteur d'affichage (celui du Connecteur sert aussi le Nœud
administré à distance). Tableaux : filtre, tri, 10 / 50 / 100 lignes par
page ou un nombre saisi, export CSV ; une ligne de message s'ouvre dans un
panneau au clic (texte complet, réponse en zone de texte multiligne,
suppression), et porte aussi ses boutons (Répondre, Supprimer, Écrire,
Éditer). Les longs textes se saisissent en zone multiligne. Un chemin
(volume du Nœud, dossier synchronisé) se saisit ou se choisit avec un
explorateur (disques sous Windows, `/`, dossier personnel et points de
montage `/media`, `/run/media`, `/mnt` ou `/Volumes` ailleurs ; création
d'un dossier) qui affiche l'espace total, disponible et le pourcentage
restant du disque. L'assistant du Connecteur propose l'accès « Dossier » (chemin),
« Périphérique » (lettre libre sous Windows, point de montage ailleurs) ou
« Web » (tableau de bord seul, [accès web](#acces-web)).

## Dashboard Connecteur

Nœud rattaché et son état de joignabilité, espace disponible / total et
pourcentage utilisé (quota et occupation communiqués par le Nœud dans
`RootState`, [`protocols.echange-blocs`](../04-protocols/echange-blocs.md) —
c'est aussi la taille du lecteur monté), palier d'alerte de migration en
cours (ancienneté de `inactivity_detected_at`), état de la
[`protocols.write-queue`](../04-protocols/write-queue.md) (mutations en
attente, taille, dernière synchronisation, entrées rejetées pour
dépassement de quota — [`protocols.quota-sync`](../04-protocols/quota-sync.md)),
état de l'écriture d'urgence
([`protocols.espace-secours`](../04-protocols/espace-secours.md) —
partenaires utilisés, estimation du quota consommé par les autres
Connecteurs), page « Messages du Nœud » : alerte en tête de la vue
d'ensemble jusqu'à son acquittement, messages reçus, écriture au Nœud
([`protocols.canal-noeud`](../04-protocols/canal-noeud.md) ; côté Nœud,
page « Messages » : messages reçus et envoyés, création de la clé
d'annonce, envoi d'une alerte avec la phrase d'annonce), historique des incidents d'intégrité
([`protocols.integrite-lecture`](../04-protocols/integrite-lecture.md)),
configuration de `Q_max` (4 GiO par défaut) et de l'intervalle de
surveillance (5 minutes par défaut), lettre du lecteur monté (lettre libre
autre que `C:` ; le lecteur est démonté puis remonté sans redémarrer S3m,
l'ancienne lettre est rétablie en cas d'échec, les modifications en attente
sont conservées ; sous Linux, dossier de montage, avec les mêmes règles),
accès aux fichiers (lecteur ou dossier, et emplacement du dossier). Dans les deux dashboards, chaque libellé est explicite et
porte une infobulle (marque ⓘ) qui l'explique. État de l'**espace de travail** de
l'[écriture différée](../04-protocols/ecriture-differee.md) (occupation,
réserve `workspace_reserve_bytes`), paramètres du délai de synchronisation
différée, indicateur des synchronisations en attente et action
« synchroniser maintenant ».

### Espace : unité d'allocation {: #unite-allocation }

Ajout du 2026-12-10. La section « Espace » (Mon Nœud en mode expert, Mon
compte en mode simple) explique que l'espace se compte en **blocs de
64 Kio** ([`overview.architecture`](../00-overview/architecture.md)) :
chaque fichier occupe un nombre entier de blocs, le dernier étant compté en
entier même s'il n'est rempli qu'en partie. Les petits fichiers consomment
donc plus que leur taille réelle : un fichier de 1 Kio occupe 64 Kio
(1 bloc), et 1 000 fichiers de 2 Kio occupent 62,5 Mio (1 000 blocs) au
lieu d'environ 2 Mio. L'espace utilisé et disponible y est donné aussi en
blocs, par exemple « 320 Mio (5 120 blocs) ».

## Déploiement

- **Nœud** : image conteneurisée officielle Docker (et binaire autonome),
  NAS/serveurs domestiques/Raspberry Pi.
  Tous les exécutables prennent `--net <mainnet|testnet>` (mainnet par
  défaut, [`network.reseaux`](../01-network-dht/reseaux.md#executables)),
  ainsi que `--lang <fr|en|ko>` ([langues](#langue-console)).
  Pour des essais, `s3m-node init <répertoire> --identite` crée un Nœud
  avec une identité neuve, sans assistant ; les scripts `impl/essais/`
  (`creer-noeuds.ps1`, `lancer-noeuds.ps1`, `arreter-noeuds.ps1`) créent,
  lancent et arrêtent des dizaines de Nœuds sur une même machine, chacun
  avec ses ports, sans UPnP, rattachement automatique des utilisateurs
  activé. Sans adresse publique paramétrée ni UPnP, ces Nœuds ne publient
  aucune adresse directe dans l'annuaire
  ([`network.traversee-nat`](../01-network-dht/traversee-nat.md#annonce)) :
  ils ne se joignent que par leurs adresses d'amorçage et via relais
  publics. L'image est décrite dans [Image Docker](#image-docker).
- **Connecteur** : **binaire Rust natif**, indépendant du Nœud (peut
  tourner sur une machine distincte). Le moteur (cryptographie, système de
  fichiers, DHT) est entièrement en Rust. **HTML et JavaScript ne
  concernent que l'interface**, sans étape de build (arbitrage du
  2026-11-20, `impl/SPEC_GAPS.md` « Assemblage des exécutables ») : le
  dashboard est un ensemble de fichiers statiques servis par le binaire ; aucun runtime JavaScript n'est requis à l'exécution. Le
  lecteur monté ([`protocols.acces-applicatif`](../04-protocols/acces-applicatif.md))
  nécessite WinFsp ou FUSE ; sans eux, le [mode dossier](../04-protocols/acces-applicatif.md#mode-dossier)
  ne demande rien à installer. Sous Windows, l'assistant propose le mode
  dossier par défaut, même si WinFsp est installé (2026-11-23). Sous Linux,
  le [lecteur FUSE](../04-protocols/acces-applicatif.md#lecteur-fuse) est
  proposé si le paquet `fuse3` est installé, sinon l'accès web
  (2026-12-25).

### Image Docker du Nœud {: #image-docker }

Ajout du 2026-12-25. Pour un NAS ou un serveur Linux, x86 ou ARM 64 bits.

- **Livrée avec chaque version**, comme les autres fichiers (empreintes et
  attestations comprises) : `S3m-<version>-docker-<x64|arm64>.tar.gz`, à importer
  (`docker load` ou l'interface du NAS), et `S3m-<version>-compose.yaml`. Elle
  contient les mêmes exécutables que les archives Linux. Elle n'est pas publiée
  dans un registre d'images.
- **Premier lancement** : la configuration est créée dans `/data`. Le journal
  affiche le code d'[appairage](appairage-admin.md) ; le Nœud se configure depuis
  S3m, sur un ordinateur du même réseau.
- **Compte** : `PUID` et `PGID` donnent le propriétaire du dossier sur le NAS.
  Le Nœud n'est jamais root et n'a aucun privilège. Le dossier d'un autre compte
  est refusé avec une explication, jamais modifié.
- **Réseau** : celui de l'hôte, nécessaire à la découverte locale et à l'UPnP. Le
  tableau de bord reste réservé à la machine elle-même.
- **Réglages** : `S3M_NET` (`testnet`), `S3M_LANG`. Des arguments remplacent la
  commande : `s3m-node <arguments>`.
- **État** : le contrôle de santé vérifie que le tableau de bord répond.
- **Mise à jour** : importer la nouvelle image et changer sa version dans
  `compose.yaml` ; `/data` porte tout le Nœud.
- **Connecteur** : pas d'image. Il s'installe sur les ordinateurs, et son tableau
  de bord n'est ouvert que localement.

### Version et date de build {: #version }

Ajout du 2026-12-24. Chaque exécutable (`s3m-node`, `s3m-connector`,
`S3m`) porte son numéro de version (celui du paquet Cargo) et la date de sa
compilation, en UTC à la minute.

- **Date** : celle de la dernière compilation où les sources ont changé ;
  relancer la compilation sans changement la garde. `SOURCE_DATE_EPOCH`
  (secondes depuis 1970) l'impose, pour une compilation reproductible.
- **Console** : première ligne au démarrage de `s3m-node` et de
  `s3m-connector`, par exemple `s3m-node 0.1.0 (build 2026-12-24 15:30 UTC)`.
  Avec `--version` ou `-V`, ils n'affichent que cette ligne et s'arrêtent.
- **Journal** : version notée à chaque démarrage (Nœud et `S3m`).
- **Windows** : propriétés du fichier, onglet Détails (version du fichier,
  version du produit avec la date).
- **Tableaux de bord** : en bas du menu, sur chaque écran et dans les deux
  modes, « S3m 0.1.0 · 24/12/2026 » (heure locale au survol) ; en détail
  dans Système > Diagnostic (Nœud) et Système > État de santé
  (Connecteur), section « Processus », avec la date de démarrage. Le
  tableau de bord d'un Nœud administré à distance montre la version de ce
  Nœud. La date de build n'est donnée qu'à une session ouverte ; sur le
  réseau, un Nœud n'annonce que son numéro de version, comme avant.

### Application de la barre des tâches (Connecteur, Windows) {: #barre-des-taches }

Ajout du 2026-11-20. Le Connecteur s'utilise comme les applications de
synchronisation courantes :

- **Application de session** `S3m.exe` (pas un service Windows : un
  service tourne hors de la session et ne pourrait ni afficher d'icône ni
  présenter le lecteur monté à l'utilisateur). Sans fenêtre de console, une
  seule instance par utilisateur, lancée à l'ouverture de session si
  l'option « Démarrer avec Windows » est cochée (clé `Run` du profil).
  `s3m-connector.exe` reste disponible en ligne de commande.
- **Emplacement** : `%APPDATA%\S3m` — configuration, phrase de
  récupération, journaux (`logs\`) et données de travail.
- **Icône** dont la couleur suit l'état : à jour, synchronisation en cours,
  synchronisation suspendue, Nœud injoignable, erreur. Infobulle avec l'état
  en clair.
- **Menu** : état ; ouvrir le lecteur ; ouvrir le tableau de bord ;
  synchroniser maintenant ; suspendre / reprendre la synchronisation (les
  modifications restent journalisées localement) ; démarrer avec Windows ;
  langue (sous-menu, [langue de S3m](#langue-application)) ; ouvrir les
  journaux ; quitter (démonte le lecteur).
- **Notifications Windows** pour les événements importants : conflit de
  synchronisation, Nœud injoignable depuis plus de 10 minutes puis de
  nouveau joignable, rattachement automatique accepté ou refusé, erreur de
  synchronisation persistante. Menu, notifications et boîtes de dialogue
  sont dans la [langue de S3m](#langue-application).
- **Assistant de premier lancement** (aucune configuration), dans la
  langue de S3m avec le sélecteur de langue affiché
  ([langues](#langue-tableau-de-bord)) : création de
  la [phrase de récupération](../03-crypto/identity-derivation.md#phrase-seule)
  (24 mots), ou reprise d'une identité existante par
  [ses 24 mots](#saisie-phrase), recherche des
  Nœuds du réseau local
  ([`network.bootstrap`](../01-network-dht/bootstrap.md#reseau-local)).
  Les Nœuds proposés (réseau local, même box, Nœuds proches) suivent
  [`network.decouverte-noeuds`](../01-network-dht/decouverte-noeuds.md) ;
  un Nœud peut aussi se désigner par son adresse ou son identifiant.
  Ceux qui n'acceptent pas de nouveaux utilisateurs portent le badge
  « Fermé au rattachement automatique » (ajout du 2026-11-28) :
  `ProbeReply.accepting_users` est vrai si le rattachement automatique est
  ouvert et qu'il reste de la place (nombre maxi d'utilisateurs, budget,
  part des utilisateurs des volumes,
  [`node.PartnerAccount#dimensionnement`](../02-schemas/node/PartnerAccount.md#dimensionnement)).
  Un texte explique quel Nœud choisir et rappelle le rattachement sur
  invitation (identifiant à transmettre à l'opérateur) ;
  bouton « Choisir » sur chaque Nœud trouvé (qui ne fait que le mettre en
  évidence) ou saisie manuelle de son adresse ; un bouton unique « Démarrer
  sous cette identité », en bas de page, prend en compte tout ce qui est
  saisi (Nœud, accès aux fichiers), puis démarrage normal et ouverture du tableau de bord ; le
  rattachement est demandé automatiquement
  ([`protocols.partenariat-automatique`](../04-protocols/partenariat-automatique.md)).
  Un Nœud « à configurer » trouvé se configure depuis sa ligne de la liste
  (saisie du code d'appairage, bouton « Ouvrir son assistant ») ; la phrase
  de 24 mots, [masquée d'office](#sauvegarde-phrase), s'affiche en grille numérotée
  de 6 lignes × 4 colonnes ;
  l'accès aux fichiers (lecteur ou [dossier](../04-protocols/acces-applicatif.md#mode-dossier))
  se choisit dès l'assistant, le dossier seul si WinFsp est absent ; le dashboard du Connecteur permet ensuite
  d'administrer son Nœud à distance avec le code 2FA
  ([`deploiement.appairage-admin`](appairage-admin.md)).
- **Changer de Nœud** (menu de l'icône, ou tableau de bord) : ouvre la
  page [Changer de Nœud](#changer-de-noeud). Remplace, depuis le
  2026-12-09, l'ancien passage par l'assistant (identité arrêtée,
  `connector.json` et données locales renommés avec un suffixe horodaté),
  qui laissait l'utilisateur bloqué dans l'assistant.

### Premier lancement en ligne de commande {: #ligne-de-commande }

Ajout du 2026-12-25. `s3m-connector` **sans argument** remplace la saisie à
la main de `connector.json`, sous Linux et macOS :

- **Première fois** : il sert l'[assistant de premier
  lancement](#barre-des-taches), le même que `S3m.exe`. « Démarrer sous cette
  identité » démarre le Connecteur dans le même programme.
- **Fois suivantes** : il démarre directement. Un assistant abandonné reprend
  avec la même phrase.
- **Rangement** : `$XDG_DATA_HOME/S3m/<réseau>` (à défaut
  `~/.local/share/S3m/<réseau>`), `~/Library/Application Support/S3m/<réseau>`
  sous macOS, organisé [comme sous Windows](#plusieurs-identites) :
  `identites/<n>`. S'il y a plusieurs identités montées, il ne choisit pas : il
  affiche la commande de chacune et s'arrête.
- **Adresse** : port 8766, ou un port libre s'il est pris. Le tableau de bord
  garde l'adresse et le jeton de l'assistant : la page ouverte passe d'elle-même
  de l'un à l'autre, y compris à travers un tunnel SSH.
- **Navigateur** : ouvert si la session a un écran. Sinon, ou sous SSH, la
  console affiche l'adresse et la commande `ssh -L` à lancer depuis son
  ordinateur.
- **Une seule instance** par compte et par réseau, commune avec
  l'[application de bureau](#application-linux) : un verrou refuse la seconde.
- **Phrase de récupération** : jamais écrite dans la console. Elle reste en
  clair sur le disque, lisible par le seul compte
  ([coffre local](#coffre-local)), sauf [trousseau du bureau](#trousseau-linux) ;
  l'assistant le dit.
- **Premier rattachement** : la preuve à calculer
  ([`network.vdf-identity`](../01-network-dht/vdf-identity.md)) prend une à deux
  minutes, plus sur un petit ordinateur, et recommence si le programme est
  arrêté. L'assistant et la console le disent.
- **Sous Windows**, `s3m-connector.exe` sans argument renvoie vers `S3m.exe`.
- `init <répertoire>` et `<config.json>` ne changent pas.

**Fichiers réservés au compte** (Nœud et Connecteur, Linux et macOS) : le
dossier de l'application et les répertoires de données sont créés ou remis en
0700, et `dashboard.json`, qui porte le jeton du tableau de bord, en 0600. Sans
cela, un autre compte du même ordinateur pourrait lire le jeton et se connecter.

### Application de bureau (Linux) {: #application-linux }

Ajout du 2026-12-25. `S3m` donne sous Linux les fonctions de `S3m.exe` : une
instance par compte, [plusieurs identités](#plusieurs-identites) à la fois,
ajout, archivage, réactivation, [montage et
démontage](#identites-montees). `s3m-connector` reste le programme des serveurs.

- **Icône** de la zone de notification (protocole `StatusNotifierItem`), mêmes
  couleurs, même menu et même langue que sous Windows. Elle ne demande aucune
  bibliothèque graphique.
- **Page « Mes identités »** : page web locale avec les mêmes commandes que le
  menu, sous les protections de l'[API locale](#api-locale). GNOME n'affiche
  pas ces icônes sans extension : c'est alors le seul accès. Elle s'ouvre au
  lancement s'il n'y a pas d'icône, et quand on relance `S3m` alors qu'il
  tourne déjà. Lancé avec la session (`--session`), S3m n'ouvre rien de
  lui-même.
- **Second lancement** : il demande l'adresse de la page à l'instance qui
  tourne, par une prise (`s3m.sock`) du dossier de l'application, réservé au
  compte. L'adresse est à usage unique, sans jeton.
- **Assistant** : un seul ouvert à la fois. Sa langue devient celle de S3m si
  aucune n'a encore été choisie.
- **Identité** : archivée ou réactivée sans redémarrer S3m ni arrêter les
  autres. Chacune est réservée au programme qui la sert.
- **Pas d'écran** : `S3m` renvoie vers `s3m-connector`.
- **Accès aux fichiers** : `~/S3m`, puis `~/S3m <n>`, en
  [lecteur FUSE](../04-protocols/acces-applicatif.md#lecteur-fuse), ou l'accès
  web.
- **Notifications** du bureau, pour les mêmes événements que sous Windows.
- **Langue** : anglais au premier lancement, modifiable dans le menu, la page et
  l'assistant ; pas de boîte de dialogue.
- **Suppression définitive** d'une identité archivée : seulement depuis la page,
  après avoir coché « je confirme ». Le menu y renvoie.
- **Démarrer avec la session** : décoché au départ ; fichier
  `~/.config/autostart/s3m.desktop` (`s3m-testnet.desktop` pour ce réseau).
- **Arrêt** (« Quitter », `SIGTERM`, `SIGINT`) : dossiers démontés, puis
  dernières modifications envoyées, dans la limite de quelques secondes.
- **Menu des applications** : `installer.sh`, facultatif et sans droit
  d'administration, copie les programmes dans `~/.local/bin` et crée l'entrée
  S3m ; `installer.sh --retirer` les enlève sans toucher aux identités.

### Changer de Nœud {: #changer-de-noeud }

Ajout du 2026-12-09 (`impl/SPEC_GAPS.md`, entrée `protocols.migration-noeud`).
Page du tableau de bord du Connecteur, propre à l'identité affichée ; le
déroulé et ses garanties sont ceux de
[`protocols.migration-noeud`](../04-protocols/migration-noeud.md).
L'identité **reste en service** sur le Nœud actuel jusqu'à la bascule :
lecteur, dossier synchronisé, Explorateur et écritures fonctionnent
pendant toute la migration.

1. **Choix** : Nœud actuel rappelé en tête ; Nœuds proposés comme dans
   l'assistant de premier lancement
   ([`network.decouverte-noeuds`](../01-network-dht/decouverte-noeuds.md)),
   ou saisie d'une adresse ou d'un identifiant. **« Annuler »** ramène au
   tableau de bord sans rien changer. « Changer pour ce Nœud » demande
   confirmation.
2. **Transfert** : avancement (blocs reçus du Nœud actuel, reconstruits
   depuis la parité, restants), débit et estimation de durée. Le texte
   explique que les fichiers restent utilisables et que la migration se
   met en pause si l'appareil s'éteint plus de 24 h, puis reprend. Si le
   Nœud actuel est injoignable, la page l'indique et explique qu'une clé
   d'accès au catalogue de dispersion va être confiée au nouveau Nœud.
   **« Annuler la migration »** reste proposé jusqu'à la bascule ; sa
   fenêtre de confirmation explique ce que garde le nouveau Nœud
   ([`protocols.migration-noeud#annulation`](../04-protocols/migration-noeud.md#annulation)) :
   copies chiffrées illisibles seulement, ou, si la clé du catalogue lui
   a été confiée, lecture de la structure du catalogue jusqu'à la
   [rotation du sel d'attachement](../05-securite/rotation-attachement.md),
   lancée automatiquement par l'annulation.
3. **Bascule** : vérification, puis « Vous êtes maintenant sur <Nœud> » ;
   l'ancienne copie est libérée automatiquement. Un échec de vérification
   (blocs introuvables partout) laisse l'identité sur le Nœud actuel et
   liste les fichiers concernés.

Les autres appareils de l'identité suivent seuls : refus `Migrated` du
Nœud actuel, rattachement au nouveau, modifications en attente rejouées.

**Fichiers introuvables chez le Nœud** (Nœud recréé sans restauration) :
le message ne conseille plus de créer une nouvelle identité. Il propose de
restaurer le Nœud depuis sa phrase secrète
([`deploiement.disaster-recovery`](disaster-recovery.md)) ou de changer de
Nœud : la page « Changer de Nœud » reconstruit alors les fichiers depuis
la parité.

### Renouveler la clé d'attachement {: #renouveler-attachement }

Ajout du 2026-12-09 : bouton « Renouveler la clé d'attachement » de la
section « Clé d'attachement » (écran « Mon compte » du Connecteur ; les
actions de cet écran, « Changer d'identité », sont sous le titre « Identité
compromise »)
([`securite.rotation-attachement`](../05-securite/rotation-attachement.md)).
Sa fenêtre de confirmation explique : rien ne change pour les fichiers, les
partages, les contacts ni les autres appareils, qui suivent seuls ; une clé
confiée à un autre Nœud est périmée, sans effacer ce qu'il a déjà lu. Le
bouton est grisé, avec l'explication, tant que l'espace de secours contient
un dépôt. Les autres appareils affichent le message du Nœud « Clé
d'attachement renouvelée ».

### Explorateur {: #explorateur }

Ergonomie (ajout du 2026-11-27) :

- **Ouvrir** : double-clic (ou Entrée) ouvre un dossier ou affiche un
  fichier ([ci-dessous](#affichage-fichier)), sinon le télécharge ; une ligne
  fixe « Dossier parent » est en tête, sauf à la racine.
- **Pagination** : 10, 50 ou 100 lignes par page, ou un autre nombre
  (mémorisé), avec numéro de page.
- **Sélection** : clic (un élément), Ctrl+clic (ajout unitaire), Maj+clic
  (intervalle), case d'en-tête (page affichée), « Tout sélectionner » ou
  Ctrl+A (toutes pages). Une barre fixée en bas de l'écran (la liste ne se
  décale pas) indique le nombre d'éléments et leur volume, et agit sur toute
  la sélection : télécharger (fichiers un par un), déplacer, rendre
  disponible hors connexion, libérer l'espace, supprimer.
- **Renommer** : nouveau nom, ou chemin relatif ou absolu. Une destination
  sous un dossier inexistant est refusée et signalée dans la fenêtre.
- **Organiser** (sous-menu) : « Déplacer… » (fenêtre de navigation dans les
  dossiers de l'espace), favoris, « Couleur de dossier… » (8 couleurs
  prédéfinies, couleurs récentes, couleur libre). Les couleurs sont gardées
  sur l'appareil (`couleurs.json`) et suivent les déplacements.
- **Actions rapides** sur la ligne survolée ou sélectionnée : partager,
  télécharger (fichiers), renommer, favori.
- **Élément partagé** : icône devant le nom. Un clic ouvre ses partages
  actifs : afficher le lien ou l'invitation, retirer, nouveau partage.
- **Fenêtres** : confirmations et saisies dans des fenêtres stylées, et non
  plus celles du navigateur. Entrée valide (Échap annule) ; une erreur
  s'affiche dans la fenêtre. Les boutons et une croix de fermeture sont dans
  une barre fixe en bas, la croix dans le coin inférieur droit : visibles
  même quand le contenu défile. Pas de croix si la fenêtre a un bouton
  « Annuler ». Même règle dans les tableaux de bord ; une
  fenêtre qui montre un secret une seule fois n'a pas de croix.
- **Page** : son titre porte le pseudo de l'identité.

#### Affichage d'un fichier {: #affichage-fichier }

Ajout du 2026-12-14. Le fichier s'affiche dans l'Explorateur sans être
enregistré sur le disque : lu par morceaux comme un téléchargement, gardé en
mémoire, oublié à la fermeture. Valable aussi pour une version passée
(« Afficher » dans son historique) et pour un partage reçu.

| Type | Affichage |
|---|---|
| images (JPEG, PNG, GIF, WebP, AVIF, BMP, ICO) | zoom, image précédente et suivante du dossier (flèches) |
| PDF | lecteur du navigateur |
| texte, code, CSV, JSON, journaux, fichiers sans extension | texte brut en lecture seule, 2 Mio au plus (début du fichier) ; UTF-8, UTF-16, sinon Windows-1252 |
| son et vidéo | lecteur du navigateur, une fois le fichier entier lu |
| autres, ou format refusé par le navigateur | téléchargement |

- **Plus de 100 Mio** (hors texte) : confirmation, le fichier entier passant
  par la mémoire du navigateur.
- **Contenu jamais exécuté** : le type vient de l'extension, jamais du
  fichier ; HTML et SVG sont montrés en texte. Un fichier reçu par un partage
  ne peut donc pas agir sur le tableau de bord. La politique de contenu
  (CSP) de l'Explorateur n'admet les données en mémoire (`blob:`) que comme
  image, son, vidéo ou cadre PDF, jamais comme script.

Nœud injoignable (ajout du 2026-11-26) : avec des partenaires en ligne, les
fichiers absents de l'appareil sont reconstruits depuis la parité
(lecture de secours) ; sans partenaire joignable, ou après un échec récent,
ils sont marqués « indisponible hors ligne » et leur téléchargement est
refusé aussitôt, avec une explication ; le lecteur et le dossier synchronisé
répondent de même « fichier hors ligne » à l'Explorateur Windows au lieu de
le bloquer. La reconstruction d'un bloc depuis les partenaires est bornée à
20 s, et suspendue 60 s après un échec. Chaque fichier ou dossier propose
« Rendre disponible hors connexion » (copie complète sur l'appareil, jamais
libérée, nouveautés copiées à chaque contact avec le Nœud) et « Libérer
l'espace » (copies locales retirées, éléments gardés et modifications non
envoyées exceptés), en mode lecteur comme en mode dossier.

Ajout du 2026-11-23 : page « Explorateur » du dashboard Connecteur
(`explorer.html`, servie comme la carte du Nœud). Navigation dans l'espace,
création de dossiers, envoi de fichiers et d'arborescences (bouton ou
glisser-déposer), téléchargement, renommage et déplacement (y compris par
glisser-déposer sur un dossier), suppression (dossier avec son contenu),
partage ([`protocols.partage`](../04-protocols/partage.md)) et, en mode
dossier, « garder sur cet appareil ». Les contenus transitent par morceaux
de 512 Kio sur l'API locale ; chaque modification est synchronisée avec le
Nœud. `.shared` y est en lecture seule, et une infobulle sur son nom
indique qu'il contient les partages reçus. Les actions d'un
élément sont regroupées dans un menu « ⋯ » en bout de ligne, ouvert aussi
par un clic droit sur la ligne (ajout du 2026-11-24) ; en mode dossier, il
propose aussi « Libérer l'espace » (fichier ou dossier non gardé : contenu
déjà envoyé au Nœud retiré du disque, comme « Libérer de l'espace »).

**Import de fichiers et d'arborescences** (ajout du 2026-12-04) : pendant
un import, chaque fichier est seulement noté ; une seule synchronisation
part à la fin (pas une par fichier). Un fichier que le navigateur ne peut
pas lire (souvent « en ligne uniquement » dans OneDrive ou Google Drive)
est ignoré et l'import continue ; la fin de l'import les liste avec la
marche à suivre (« Toujours conserver sur cet appareil »). Un fichier
n'apparaît dans l'espace qu'une fois reçu **en entier**, d'un coup (révisé le
2026-12-31) : ses morceaux attendent à part, une synchronisation qui passe
pendant la copie n'envoie rien d'incomplet, et un fichier remplacé garde son
contenu si la copie échoue. Copie abandonnée après 1 h sans nouveau morceau, ou
à l'arrêt du Connecteur. L'import continue pendant la visite d'une autre
page du dashboard (rappel « Import en cours » en tête, un clic pour
revenir) ; fermer l'onglet demande confirmation.
La synchronisation envoie d'abord le contenu des fichiers, un fichier à la
fois, sans bloquer l'espace pendant l'envoi : l'Explorateur et le lecteur
restent utilisables. Seuls la construction des répertoires et le changement
de racine bloquent l'espace, brièvement. Un fichier modifié pendant son
envoi est renvoyé ; ce qui avait été envoyé pour lui est libéré chez le
Nœud après la synchronisation.

### Contacts {: #contacts }

Ajout du 2026-11-23 : page « Contacts » du dashboard Connecteur. Un contact
= identifiant S3m (`user_id`) et pseudo facultatif choisi par l'utilisateur,
uniques ; copie locale dans `contacts.json` (données de l'identité),
synchronisée entre appareils, chiffrée, par l'entrée User
([`deploiement.contacts`](contacts.md)). Édition par ligne (pseudo, identifiant, suppression). Le
destinataire d'un partage accepte le pseudo d'un contact ou un
[code de contact](../04-protocols/partage.md#code-de-contact) ;
les écrans affichent le pseudo d'un contact à la place de l'empreinte
(destinataire d'un partage donné, propriétaire d'un partage reçu, lu dans
son autorisation signée). Fiche d'un contact : partages faits avec lui
et reçus de lui, « Partager avec… ». Partage reçu d'un inconnu : « Ajouter
aux contacts » (identifiant lu dans l'autorisation). « Mon identifiant » :
identifiant, empreinte et code de contact à communiquer (« Copier mon code de
contact », QR code, ou [image GIF](../04-protocols/partage.md#qr-image) à envoyer ;
révisé le 2027-01-01). Chaque fiche dit si le code du
contact est reçu. « Exporter » (à côté de
« Ajouter un contact ») télécharge `contacts-s3m.json` ; « Importer »
ouvre le choix d'un fichier JSON (contacts déjà présents gardés, pseudo
déjà pris abandonné). **Son propre identifiant est refusé** (ajout du
2026-12-11) : à l'ajout manuel et à l'édition (« c'est votre propre
identifiant »), par « Ajouter aux contacts », et à l'import, où il compte
parmi les contacts ignorés. Ceux déjà enregistrés sont retirés à la
fusion ([`deploiement.contacts`](contacts.md#fusion)). Même panneau en mode simple et en mode expert ; la
fiche d'un contact ne propose plus de partager (c'est l'Explorateur qui
partage). Ajout du 2026-11-26 : la fenêtre
« Ajouter un contact » propose « Scanner un QR code » (caméra du PC ou du
téléphone, décodeur jsQR embarqué, aucun envoi d'image) qui remplit
le code de contact ; le bouton est grisé, avec une explication au survol, sans
caméra ou hors contexte sûr (tableau de bord ouvert en http distant). Un code
de contact donne un [QR code animé](../04-protocols/partage.md#qr-anime)
(révisé le 2027-01-01) : la fenêtre de lecture indique combien de morceaux sont
lus, et se ferme seule quand il est complet, en quelques secondes.

### Partages {: #partages }

Ajout du 2026-11-22 : page « Partages » du dashboard Connecteur et
dossier `.shared` du lecteur — voir
[`protocols.partage`](../04-protocols/partage.md#connecteur).

### Plusieurs identités {: #plusieurs-identites }

Ajout du 2026-11-22 (étape 2 de l'usage de plusieurs identités, après les
[pseudos](pseudos.md)). `S3m.exe` fait tourner en même temps plusieurs
identités Utilisateur, chacune comme un Connecteur complet et indépendant.

- **Rangement** : chaque identité a son dossier
  `%APPDATA%\S3m\identites\<n>` (n = 1, 2…) avec sa configuration, sa
  phrase de récupération, ses données et sa clé d'appareil ; le dossier de
  l'application ne garde que les journaux (`logs`), le verrou (`s3m.lock`),
  `setup.url`, la [langue de S3m](#langue-application) (`langue`) et, sous
  Linux, l'adresse de la page « Mes identités » (`dashboard.json`) et sa prise
  (`s3m.sock`). Rien ne relie deux identités vues de l'extérieur.
  Depuis le 2026-12-02, l'identité d'origine y est rangée comme les
  autres (`identites\1`) : au démarrage, S3m y déplace les fichiers
  d'identité restés à la racine (rien n'est déplacé si l'un d'eux est
  verrouillé ; nouvel essai au démarrage suivant).
- **Ajout** : menu « Ajouter une identité… » : assistant de premier
  lancement dans ce dossier (nouvelle phrase de 24 mots, ou phrase
  existante). Une identité n'est jamais dérivée d'une autre phrase.
- **Accès aux fichiers** : une lettre de lecteur libre par identité, ou un
  [dossier synchronisé](../04-protocols/acces-applicatif.md#mode-dossier) :
  `%USERPROFILE%\S3m` pour l'identité d'origine, `%USERPROFILE%\S3m <n>`
  pour les autres (Windows refuse un dossier synchronisé dans un autre) ;
  ou l'[accès web](#acces-web), qui n'occupe ni l'un ni l'autre.
  Un dossier déjà pris par une autre identité du poste, même démontée, ou
  imbriqué avec le sien, est refusé dès la saisie (assistant et tableau de
  bord), en nommant ce dossier. Un changement d'accès redémarre l'identité
  seule : son serveur local ferme les pages ouvertes, qui se rebranchent
  sur la nouvelle instance et affichent l'accès enregistré (2026-12-24).
- **Une icône** : sa couleur suit l'identité dans le pire état ; le menu a
  un sous-menu par identité, nommé `pseudo · empreinte` (ouvrir les
  fichiers, le tableau de bord — un par identité, sur son propre port —,
  synchroniser, suspendre, changer de Nœud, archiver l'identité).
- **Archivage** (« Archiver cette identité », sans confirmation dans le menu ;
  la page « Mes identités » de Linux en demande une ; l'identité
  d'origine seulement s'il en reste une autre) : S3m redémarre sans elle ; son dossier est
  renommé `<n>.retiree-<horodatage>`, jamais effacé d'office (voir ci-dessous), et
  son dossier synchronisé déconnecté. Le nom du sous-menu suit le pseudo
  de l'identité.
- **Identités archivées** (menu de l'icône, grisé s'il n'y en a pas) : une
  entrée par identité archivée, `pseudo — archivée le JJ/MM/AAAA`, avec
  *Réactiver* (relancée aussitôt sous le premier numéro libre, à partir
  de 1) et *Supprimer définitivement* (fenêtre de confirmation, « Non » par
  défaut, rappelant que seule la phrase de récupération notée permet
  ensuite de retrouver les données et que, sans appareil connecté, les
  entrées de l'identité dans l'annuaire expirent au bout de 6 mois ; son
  dossier est effacé de ce poste, phrase de récupération comprise).
- Deux identités peuvent être rattachées au même Nœud (deux Utilisateurs
  distincts pour lui) ou à des Nœuds différents.

### Identités montées et démontées {: #identites-montees }

Ajout du 2026-11-28. Chaque identité de S3m.exe propose « Démonter cette
identité » / « Monter cette identité », sans l'archiver. C'est utile pour des
données confidentielles (santé, comptabilité, juridique, pièces
d'identité, accès bancaires) qu'on ne veut pas laisser accessibles en
permanence.

- **Démonter** :
  - le contenu local déjà reçu par le Nœud est libéré, comme « Libérer
    l'espace » sur tout l'espace ;
  - le Connecteur de l'identité s'arrête : le lecteur est démonté, ou le
    dossier synchronisé n'est plus servi ;
  - un marqueur `demontee` est écrit dans son dossier ;
  - les autres identités continuent.
- **Au démarrage de S3m**, seules les identités montées sont lancées. Une
  identité démontée reste dans le menu, avec seulement « Monter » et
  « Archiver ».
- **Restent sur l'appareil** : les éléments gardés hors connexion, et les
  modifications pas encore envoyées (signalées, elles partent au prochain
  montage). En mode dossier synchronisé, les noms des fichiers restent
  visibles dans l'Explorateur Windows, sans leur contenu. Le mode lecteur
  n'en laisse rien voir.

### Cache local du Connecteur {: #cache-local }

Ajout du 2026-12-02. Le Connecteur garde les **blocs bruts** reçus du Nœud
(chiffrés, tels qu'émis, nommés par leur hash) dans un cache par identité,
et non plus des fichiers déchiffrés : rien de lisible n'est écrit sur le
disque par une lecture. Un bloc est déchiffré à chaque lecture, et seuls
les blocs de la plage demandée le sont (la chaîne des blocs d'un fichier
ouvert est gardée en mémoire) : lire le début d'un gros fichier ne le
charge pas en entier. L'ancien cache de fichiers déchiffrés est effacé à
la mise à jour ; les blocs de répertoire déjà gardés (`workspace\dirs`)
sont repris dans le cache. Le cache ne touche jamais qu'à ses propres
fichiers (nommés par un hash) : le dossier choisi peut contenir autre
chose.

- **Réglages** (section « Stockage local », par identité) : chemin du cache (défaut
  `data\workspace\cache` de l'identité) et taille maximale (défaut
  2 Gio). Un nouveau chemin reçoit les blocs gardés ; le reste du cache
  est vidé. Une taille réduite s'applique aussitôt.
- **Éviction** : au-delà de la taille maximale, les blocs les moins
  récemment lus sont retirés en premier. Ne sont jamais retirés : les
  blocs des éléments « gardés hors connexion » et les blocs de répertoire
  de l'arborescence courante (relus hors ligne par l'[écriture
  d'urgence](../04-protocols/espace-secours.md)). Si ces blocs dépassent
  à eux seuls la taille maximale, un avertissement le signale ; rien
  n'est retiré.
- « Libérer l'espace » et « toujours libérer l'espace » retirent du cache
  les blocs de contenu concernés, comme avant.

### Stockage local {: #stockage-local }

Ajout du 2026-12-02. Écran « Stockage local » (Mon compte) du
Connecteur : place occupée sur l'appareil par identité et par catégorie
(cache, modifications pas encore envoyées, écriture d'urgence, anciennes
configurations, identités archivées), avec « Vider le cache » (blocs
gardés exceptés) et, pour chaque identité archivée, « Supprimer
définitivement » (même confirmation que dans le menu de l'icône).

L'ancienne configuration mise de côté par un changement de Nœud
(`data.<horodatage>`, `connector.<horodatage>.json`) est effacée dès que
le nouveau rattachement réussit, sauf si elle contient des modifications
pas encore envoyées : elle est alors gardée et signalée dans cette
section.

### Coffre local des phrases secrètes {: #coffre-local }

Ajout du 2026-11-26. Sous Windows et macOS, les phrases de récupération
(`user.seed` du Connecteur, `node.seed` du Nœud) ne restent plus en clair sur le
disque. Sous Linux, celle du Connecteur y reste, lisible par le seul compte,
sauf si l'utilisateur choisit le [trousseau de son bureau](#trousseau-linux) ;
celle du Nœud aussi, sauf sous une phrase de passe.

- **Coffre du système** (Windows : Gestionnaire d'identification ;
  macOS : Trousseau) : la phrase d'une identité créée, reprise ou ressaisie y
  va **directement**, sans passer par un fichier en clair (révisé le
  2026-12-25). Si le coffre refuse, elle est écrite dans un fichier réservé au
  compte ; au démarrage, les exécutables rangent au coffre une phrase encore en
  clair. En ligne de commande, `init` (et `init --identite` du Nœud) l'écrit
  dans un fichier, seul moyen de la lire. Le fichier `<phrase>.coffre` ne garde que la référence.
  Le programme démarre seul, sous le compte qui l'a rangée. Chaque phrase y a
  un **nom tiré au hasard**, renouvelé quand la phrase change ; l'ancienne
  entrée n'est effacée qu'une fois la nouvelle relue, et seulement si aucune
  autre identité ne s'en sert (révisé le 2026-12-25 : le nom venait du dossier,
  et une identité ajoutée à la place d'une identité archivée remplaçait sa
  phrase).
- **Phrase de passe** (Nœud seulement) : la phrase
  est chiffrée dans `<phrase>.coffre` (Argon2id puis ChaCha20-Poly1305,
  [`crypto.symmetric-suite`](../03-crypto/symmetric-suite.md)). Le Nœud
  démarre **verrouillé** : son tableau de bord ne propose que le
  déverrouillage. À distance, le canal d'administration
  ([`deploiement.appairage-admin`](appairage-admin.md)) écoute sous une
  **clé de déverrouillage** distincte (en clair dans le coffre, sans
  autre pouvoir) et n'accepte que `Unlock { passphrase }`, essais limités
  comme le 2FA. Le Nœud ouvert annonce cet identifiant (`Hello.unlock`) ;
  le Connecteur le retient à chaque connexion d'administration et s'y
  adresse (« Administrer mon Nœud à distance », champ « phrase de
  passe »). « Redémarrer le Nœud » transmet la phrase au nouveau
  processus (entrée standard) sans la redemander.
  Le formulaire explique à quoi elle sert (disque ou sauvegarde volés), ce
  qu'elle coûte (plus de démarrage seul) et quand le coffre du système suffit.
- **En clair** : sur demande explicite (« Remettre en clair », tableau de
  bord local seulement) ; plus de migration automatique ensuite. Le
  tableau de bord le signale (⚠).

Après un changement d'identité, l'ancienne phrase est remplacée, pas gardée. La
nouvelle est rangée comme elle avant de prévenir le Nœud, y compris pendant les
72 h d'attente sans 2FA ; aucun fichier d'attente ou d'affichage ne la porte en
clair (révisé le 2026-12-25). De même,
supprimer une identité archivée retire la sienne du coffre. Limite :
le coffre protège contre la lecture du disque, pas contre un programme
malveillant qui s'exécute sous le compte de l'utilisateur.

#### Trousseau du bureau (Linux) {: #trousseau-linux }

Ajout du 2026-12-25. Dans une session graphique qui a un trousseau (interface
`org.freedesktop.secrets` : GNOME Keyring, KWallet), la section « Trousseau du
bureau » de « Mon compte » range la phrase de l'identité dans ce trousseau, ou la
remet dans un fichier.

- **Au choix**, identité par identité, jamais d'office : hors de la session
  graphique (SSH, serveur, démarrage de l'ordinateur), le trousseau est absent ou
  verrouillé, et S3m ne démarrerait plus seul. Le Nœud n'est pas concerné.
- **Avant** : S3m demande de confirmer que les 24 mots sont notés. Le fichier
  n'est effacé qu'une fois la phrase relue dans le trousseau.
- **Trousseau verrouillé** : le bureau demande son mot de passe, que S3m ne voit
  pas. En cas de refus ou sans réponse au bout de 2 minutes, l'identité montre la
  page [« Phrase à ressaisir »](#phrase-a-ressaisir), où « Réessayer » repose la
  question. Les autres identités continuent.
- **Hors de la session graphique** : la même page dit où est la phrase. Ressaisie
  là, elle est gardée dans un fichier.
- **Limites** : le trousseau protège contre le vol du disque ou d'une
  sauvegarde, pas contre un programme lancé sous le même compte. La phrase passe
  d'abord par un fichier, dont des traces peuvent rester sur le disque.

#### Phrase à ressaisir {: #phrase-a-ressaisir }

Ajout du 2026-12-25. Une phrase qui existe n'est **jamais remplacée d'office** :
une nouvelle n'est créée que pour une identité qui n'a encore rien. Au
démarrage, le Connecteur vérifie que la phrase se lit et qu'elle est bien celle
de l'identité, grâce à la [preuve d'identité](../01-network-dht/vdf-identity.md)
déjà calculée dans ce dossier (sans preuve, rien ne permet d'en juger).

Sinon, l'identité ne démarre pas. À la place du tableau de bord, une page dit ce
qui se passe et propose de [**ressaisir les 24 mots**](#saisie-phrase), ou de réessayer si le
coffre du système était verrouillé. Les mots d'une autre identité sont refusés.
Ensuite, l'identité démarre avec sa configuration et ses données. La page
n'affiche aucune phrase. Avec `s3m-connector <config.json>`, le programme
s'arrête avec un message.

Un Nœud dont le coffre est illisible ne propose pas une nouvelle identité : il
s'arrête avec l'erreur, affichée dans son tableau de bord.

Sur le Nœud, ce rangement se règle dans la section « Phrase secrète du
Nœud » de la page Sécurité (depuis le 2026-12-24 ; auparavant sur
« Administration à distance »).

### Saisir une phrase notée {: #saisie-phrase }

Ajout du 2027-01-01. Reprendre une identité (assistants du Connecteur et du Nœud)
ou [ressaisir sa phrase](#phrase-a-ressaisir) passe par un bouton « Saisir les
24 mots ». Il ouvre la grille de la
[preuve de la phrase](../05-securite/incidents-compromissions.md#preuve-phrase),
toutes cases ouvertes, avec la même complétion.

- **Coller** : la phrase entière, collée dans n'importe quelle case, remplit
  toute la grille. Les numéros, la ponctuation et les retours à la ligne sont
  ignorés. Une partie de la phrase remplit les cases à partir de celle où elle
  est collée. S'il y a plus de mots que de cases, rien n'est rempli. Un mot hors
  de la liste BIP-39 est signalé en rouge.
- **Case oubliée** : rien n'est envoyé, le curseur va à cette case. Une phrase de
  12 mots remplit les 12 premières.
- La [vérification des 24 mots](#sauvegarde-phrase) accepte aussi ce collage,
  avec la phrase entière. Elle demande pourtant de partir du papier : une copie
  collée ne prouve pas que le papier est juste.

### Sauvegarde de la phrase de récupération {: #sauvegarde-phrase }

Ajout du 2027-01-01. Sans la phrase, une identité dont tous les appareils sont
perdus l'est aussi. S3m aide à la noter, vérifie qu'elle l'est, puis ne la montre
plus. Les règles sont les mêmes pour la phrase de l'Utilisateur (« Mon compte »)
et celle du Nœud (page Sécurité) ; chacune a sa vérification et son historique.

- **Masquée d'office.** « Afficher ma phrase » la montre dans une fenêtre qui se
  ferme seule au bout de **2 minutes**. Chaque demande ajoute une ligne à
  l'[historique](#historique-phrase). L'état de la page ne contient jamais les
  mots.
- **Demande du système.** Sous Windows, S3m demande d'abord le code, l'empreinte
  ou le mot de passe de la session. Un refus n'affiche rien. Si Windows ne peut
  rien demander (compte sans mot de passe, service sans écran), la phrase
  s'affiche et l'historique en garde la trace. Les autres systèmes n'ont que
  l'historique. L'assistant d'un Nœud neuf ne demande rien non plus : il peut être
  ouvert depuis un autre ordinateur.
- **Vérifier**, au choix :
    - **4 mots** tirés au hasard, par la grille de la
      [preuve de la phrase](../05-securite/incidents-compromissions.md#preuve-phrase)
      et avec son blocage ;
    - **les 24 mots**, dans la même grille, toutes cases ouvertes, ce qui repère
      aussi une faute de copie. Jusqu'à **3 mots faux**, la phrase est reconnue
      et S3m donne les mots justes à corriger sur le papier : qui a déjà les
      21 autres pourrait les retrouver. Au-delà, c'est un échec, compté avec ceux
      des 4 mots.
- **Une fois vérifiée**, la phrase n'est plus jamais affichée. Il en va de même
  d'une phrase saisie sur l'appareil (reprise, [phrase
  ressaisie](#phrase-a-ressaisir)) : elle est déjà notée. Papier perdu ou volé : il
  faut [changer d'identité](../05-securite/incidents-compromissions.md#rotation-user).
- **Plus tard.** L'assistant de premier lancement propose la vérification sans
  l'imposer : sans papier sous la main, l'exiger ferait tricher. L'accueil la
  rappelle tant qu'elle n'est pas faite.
- **Rappel.** Un an après la dernière vérification, l'accueil demande si la phrase
  est toujours là et propose de la vérifier. Il se désactive.
- **Fiche à imprimer.** Elle porte 24 cases vides, l'identité, le Nœud, la date et
  la marche à suivre pour tout retrouver. Les mots n'y sont **jamais** : ils se
  recopient à la main, et ne passent ni par l'imprimante ni par un fichier.
- **Changement d'identité.** La nouvelle phrase est à vérifier, avec un historique
  neuf.
- **Phrase d'annonce du Nœud** ([`protocols.canal-noeud`](../04-protocols/canal-noeud.md)).
  Le Nœud ne la garde pas : la page en demande 4 mots avant de fermer la fenêtre,
  ou une confirmation pour s'en passer.
- **Nœud à distance.** L'affichage est réservé au tableau de bord local. Seule
  exception, l'assistant d'un Nœud neuf ouvert par son code d'appairage. Un Nœud
  dont les [alertes](#alertes) sont réglées en envoie une à chaque
  affichage.

Conseils donnés par la page et par la fiche : deux exemplaires sur papier, dans
deux lieux différents ; jamais en photo, par courriel, dans un espace en ligne, ni
dans S3m lui-même (il faudrait la phrase pour la relire) ; une fiche par phrase ;
une enveloppe fermée si un proche doit pouvoir s'en servir. Couper la phrase en
deux est déconseillé : perdre une moitié suffit à tout perdre.

#### Historique des affichages {: #historique-phrase }

Une ligne par événement, avec sa date et l'appareil : phrase enregistrée (créée ou
reçue par S3m), affichée, vérifiée, saisie, affichage non reconnu, historique
perdu. Il reste affiché après
la vérification et n'est pas soumis à la conservation du [journal](#journal).

- **Question.** Vérifier la phrase demande aussi si l'utilisateur reconnaît tous
  les affichages. « Non » l'inscrit, bloque l'affichage, et l'accueil conseille de
  changer d'identité jusqu'à ce que ce soit fait ou que la phrase soit vérifiée de
  nouveau.
- **Sceaux.** Le fichier (`<phrase>.historique`, à côté de la phrase) porte sur
  chaque ligne un sceau enchaîné au précédent, et un sceau final sur leur nombre,
  sous une clé tirée de l'identité
  ([`crypto.symmetric-suite`](../03-crypto/symmetric-suite.md)). Une ligne
  modifiée, retirée ou ajoutée se voit.
- **Absent ou altéré.** Une identité a toujours la ligne de sa création : un
  historique absent n'est jamais normal. S3m garde les lignes encore valables,
  inscrit « historique perdu », **n'affiche plus la phrase** et demande de la
  vérifier. Effacer le fichier ne rend donc pas la phrase visible.
- **Copie hors de l'ordinateur.** Pour l'Utilisateur, les lignes sont publiées
  dans sa fiche chiffrée
  ([`network.PhraseEvent`](../02-schemas/network/PhraseEvent.md)), lisible de ses
  seuls appareils, et réunies entre eux. Une ligne effacée ici revient donc, et une
  phrase vérifiée sur un appareil l'est sur tous. Le Nœud a pour trace extérieure
  ses alertes.
- **Taille.** 64 lignes au plus : les affichages les plus anciens partent d'abord,
  jamais le premier ni les autres événements.
- **Limites.** L'historique ne voit que les affichages faits par S3m. Un programme
  malveillant lancé sous le même compte peut lire la phrase là où elle est rangée,
  et refaire les sceaux. Un affichage fait hors connexion peut être effacé avant sa
  publication. L'historique vaut contre une personne qui passe devant
  l'ordinateur, pas contre un ordinateur compromis.

### Accès web {: #acces-web }

Ajout du 2026-12-10. Accès aux fichiers « Web » : ni lecteur ni dossier
synchronisé, seulement l'[Explorateur](#explorateur) du tableau de bord
([mode web](../04-protocols/acces-applicatif.md#mode-web)). Il se choisit
dans l'assistant et dans la section « Accès aux fichiers », comme les
deux autres accès ; il ne demande pas WinFsp.

- **Suffixe** : le nom de l'identité est suivi de « (accès web
  uniquement) », traduit dans la langue de l'interface
  ([langues](#langues)), dans le sous-menu de l'icône de la barre des
  tâches et dans le titre de la page du tableau de bord. Ni le bandeau
  Identité ni le pseudo publié ne le portent.
- **Menu de l'icône** : « Ouvrir les fichiers » ouvre l'Explorateur du
  tableau de bord.
- **« Toujours libérer l'espace »** : cochée et grisée
  ([affichage](#affichage)).

### Espace de secours : écrans {: #espace-de-secours-ecrans }

Ajout du 2026-12-10 ([dimensionnement](../04-protocols/espace-secours.md#dimensionnement)).

- **Nœud** (section Espace de secours) : « Utilisateurs accueillis au
  plus » est retiré ; « Taux de réserve » (en %, de 0 à 10 par pas de
  0,1 ; 1 par défaut) est suivi du volume qu'il représente, en Mio sous
  1 Gio, en Gio au-delà. « Espace par utilisateur » reste réglable
  (1 Gio par défaut). Sont affichés l'espace déjà occupé par les dépôts,
  la place libre sur les volumes et les utilisateurs accueillis. Un taux
  dont le volume est inférieur à l'espace déjà occupé est accepté avec un
  avertissement :
  aucun nouveau dépôt n'est accepté tant que l'espace occupé le dépasse.
- **Connecteur** (section Écriture d'urgence) : « N Nœuds de secours
  détiennent M blocs pas encore repris par votre Nœud » (« Aucun » à
  zéro), d'après le [suivi](../04-protocols/espace-secours.md#suivi-connecteur).
  « Détails » ouvre une fenêtre qui liste ces Nœuds de secours (empreinte
  du Nœud, adresse) avec, pour chacun, le volume et le nombre de blocs,
  par exemple « 128 Kio (2 blocs) ». Une taille inconnue (dépôt antérieur)
  n'est comptée que dans le nombre de blocs.

### Flux et espace : écrans {: #flux }

Ajout du 2026-12-10 ([`protocols.mesures-flux`](../04-protocols/mesures-flux.md)).
L'écran « Flux et espace » est dans les deux modes sur le Nœud (Réseau,
depuis le 2026-12-14). Sur le Connecteur (Mon Nœud), il n'existe qu'en
**mode expert** : en mode simple, il n'apparaît ni dans le menu ni par
`#page=`.

- **Schéma** (disposition du 2026-12-14) : aucun flux n'en croise un autre ni
  ne passe sous une carte. La même partout (Connecteur, Nœud pour tous les
  utilisateurs ou pour un seul), de gauche à droite :
  - les appareils : une carte chacun, ou une seule carte « Connecteurs » pour
    « Tous les utilisateurs » ;
  - les partenaires, une ligne chacun, et les Nœuds de secours dans une carte
    à part ;
  - le Nœud hôte.

  La liaison entre un appareil et le Nœud hôte passe au-dessus des
  partenaires. Pendant une migration, il y a deux Nœuds hôtes, chacun avec ses
  partenaires en face (un partenaire commun a donc deux lignes) :
  « Déménagement » pour l'ancien, « Emménagement » pour le nouveau. La liaison
  avec le second passe en dessous.

  Les dépôts vont du Connecteur vers les Nœuds de secours, la récupération de
  ceux-ci vers le Nœud hôte. Quand le Nœud hôte est injoignable, la carte
  montre aussi les Nœuds de secours prévus, sans dépôt pour l'instant.
- **Motif de fond** (ajout du 2026-12-14) : chaque type de boîte a le sien,
  répété et d'une seule couleur, celle du texte, très atténuée : ordinateurs
  et téléphones (Connecteur), chevrons dans les deux sens (étiquette de la
  liaison Connecteur ↔ Nœud), réseau d'hexagones (partenaires), bouées (Nœuds
  de secours), serveurs (Nœud hôte). Plus pâle pour un acteur injoignable ;
  absent si le système demande un contraste élevé.
- **Ligne d'un partenaire** : nom, empreinte si la place le permet, pays, état,
  latence et volumes sur 24 h. Nœud hôte injoignable : latence et volumes du
  lien direct avec l'appareil. Le reste est dans l'infobulle et le détail.
- **Liens** :
  - un trait par lien, d'épaisseur proportionnelle au débit actuel ;
  - le montant en bleu, le descendant en orange ;
  - latence, débit et volume sur 24 h écrits sur la liaison entre un
    appareil et le Nœud hôte (3 appareils au plus), en infobulle sur les
    autres ;
  - un lien n'est pas tracé si l'un de ses bouts est injoignable. Seule
    exception : un Nœud hôte injoignable garde ses liens vers ses
    partenaires, en pointillés, et le Connecteur reçoit un lien direct vers
    chacun d'eux
    ([joignabilité](../04-protocols/mesures-flux.md#joignabilite)).
- **Acteur injoignable** : grisé, bord en pointillés, dernières valeurs
  connues avec leur date. Une valeur inconnue n'est pas affichée.
- **Langue** : celle du tableau de bord (choix du navigateur, sinon
  langue de S3m).
- **Partenaires nombreux** : les 8 au plus gros volume sur 24 h sont
  affichés, les autres regroupés dans une carte « + n autres », qui se
  déplie au clic.
- **Capacités** : toujours en taille et en blocs, par exemple « 320 Mio
  (5 120 blocs) ». La capacité dispersée rappelle sa cible (3 × utilisée)
  et le pourcentage atteint.
- **Détail** : un clic sur un acteur ou un lien ouvre son panneau, à droite
  du schéma sur un écran large (1 400 px), sinon en dessous. Schéma et détail
  défilent séparément : le détail reste visible quel que soit le nombre de
  partenaires. Une poignée règle sa taille, retenue par le navigateur. Les
  flèches haut et bas passent d'un partenaire à l'autre. On y
  trouve ses valeurs, puis un graphique de 288 barres par mesure : une
  barre par tranche de 5 min, de −24 h à maintenant.
  - Capacité : valeur en fin de tranche.
  - Volumes : montant au-dessus de l'axe, descendant en dessous.
  - Le survol d'une barre donne l'heure de la tranche et sa valeur.
- **Connecteur** :
  - **carte Connecteur** : pseudo et empreinte, adresse IP et pays (vus
    par le Nœud), état (en ligne ou hors ligne), et la zone d'urgence de
    cet appareil (utilisée, disponible ; mention « déposée chez les Nœuds de
    secours » une fois le dépôt fait) ;
  - **détail d'un partenaire** : sa latence nœud et sa latence connecteur
    (avec la date de la mesure), et les fragments de l'Utilisateur.
- **Nœud** :
  - **sélecteur « Afficher pour »** : « Tous les utilisateurs » (sommes,
    par défaut) ou un Utilisateur. Un Utilisateur choisi donne le même
    schéma que son Connecteur, avec une carte par appareil. Un clic sur
    une ligne du tableau des liens le choisit aussi ;
  - **en total**, le détail d'un partenaire montre sa capacité négociée,
    utilisée et disponible (remplissage). Dans la vue d'un Utilisateur,
    il montre ses fragments, et ces trois valeurs pour le Nœud entier,
    marquées comme telles ;
  - **tableau « Liens Connecteurs »** sous le schéma : une ligne par
    appareil, regroupée par Utilisateur (Pseudo / Empreinte, adresse IP /
    pays, latence, débit actuel, volumes montant et descendant sur 24 h).
    L'Utilisateur est nommé `pseudo · empreinte`
    ([pseudos](pseudos.md)) et l'appareil par son empreinte, celle de la
    liste « Mes appareils » du Connecteur ; l'identifiant complet est dans
    l'infobulle. Même règle pour le sélecteur et les cartes d'appareil.

### Planification : écran {: #planification }

Ajout du 2026-12-22. L'écran « Planification » (Nœud, Système, **mode expert
seulement**) montre les traitements que le Nœud lance de lui-même. Il sert à
**diagnostiquer** (qu'est-ce qui a échoué, pourquoi ce traitement
attend-il ?) et à **comprendre ou montrer** le fonctionnement du Nœud. Il est
en lecture seule : il ne lance rien et ne change aucun rythme.

**Tour** : la plupart des traitements passent l'un après l'autre dans une même
boucle, qui attend 30 s entre la fin d'un tour et le début du suivant. À
chaque tour, chaque traitement vérifie s'il est dû. Une échéance est donc
toujours une estimation **au plus tôt**, affichée comme telle.

**Traitements montrés** (les règles et les durées restent dans les pages
citées ; l'écran affiche les valeurs de la configuration en cours) :

| Étape du tour | Lignes de l'historique | Règles |
|---|---|---|
| Restauration | Restauration, reprise du catalogue | [`protocols.dispersion-transactionnelle`](../04-protocols/dispersion-transactionnelle.md#reprise-catalogue) |
| Partenaires | Recherche, sondes, propositions et retraits | [`protocols.partenariat-automatique`](../04-protocols/partenariat-automatique.md) |
| Contrôles | Challenges, réconciliation, analyse de volatilité, réparation, vérification de la copie locale | [`securite.pos-challenges`](../05-securite/pos-challenges.md), [`protocols.volatilite-reparation`](../04-protocols/volatilite-reparation.md), [`securite.integrite-autoreparation`](../05-securite/integrite-autoreparation.md) |
| Entretien | Opérations différées, suppressions arrivées à échéance | [2FA du Nœud](#2fa-noeud), [`protocols.partenariat-automatique`](../04-protocols/partenariat-automatique.md#inactivite) |
| Dispersion | Placement des blocs, publication du catalogue | [`protocols.dispersion-transactionnelle`](../04-protocols/dispersion-transactionnelle.md#orchestration) |
| Sauvegarde du Nœud | Snapshot | [`deploiement.disaster-recovery`](disaster-recovery.md) |
| Fin de tour | Nœuds successeurs, partenaires silencieux, espace de secours | [`protocols.echange-blocs`](../04-protocols/echange-blocs.md), [`protocols.espace-secours`](../04-protocols/espace-secours.md#integration-physique-au-retour-du-noeud) |
| *Hors du tour* | Entrée d'annuaire, volumes, migrations entrantes, mesures, contrôle quotidien de la base du stockage | [`network.dht-directory`](../01-network-dht/dht-directory.md), [`protocols.migration-noeud`](../04-protocols/migration-noeud.md), [`protocols.stockage-physique`](../04-protocols/stockage-physique.md#surveillance-base) |

**En direct** (haut de l'écran) :

- les étapes du tour dans leur ordre d'exécution : faite, en cours, à venir ou
  sautée. L'étape en cours porte une phrase simple sur son rôle et, si elle
  est mesurable, son avancement (« 9 challenges sur 16 ») ;
- entre deux tours, le temps restant avant le prochain et le dernier tour
  terminé, avec la durée de chaque étape : un tour trop bref pour être vu
  reste lisible ;
- les traitements hors du tour, avec leur prochain passage ;
- un clic sur une étape mène à ses lignes de l'historique.

**Historique** (sous « En direct ») : une frise, une ligne par traitement,
sur 1 h, 6 h, 24 h ou 7 jours.

- À gauche de « maintenant », les passages : fait, partiel ou en échec,
  distingués par la forme autant que par la couleur. À droite, la prochaine
  échéance au plus tôt. Un traitement sans échéance (placement, réparation)
  affiche ce qui attend et pourquoi.
- Un passage sans travail est compté, pas dessiné. Les traitements de chaque
  tour (challenges, sondes) sont regroupés par intervalle.
- Au clic : début, durée, résultat chiffré, partenaires concernés, erreur et
  raison du passage.
- « Anomalies seulement » ne garde que les passages partiels ou en échec et
  les traitements en retard (échéance dépassée depuis deux tours ; hors du tour, de plus de 2 min, sauf le contrôle de la base, lancé en début de tour).
- Le Nœud arrêté est une zone grisée, jamais une absence d'échec.
- Un tableau sous la frise reprend, par traitement : dernier passage, durée,
  résultat, prochaine échéance, raison de l'attente. Il donne les mêmes
  informations sans la frise (clavier, lecteur d'écran).

**Raison de l'attente**, toujours affichée, l'une de : pas encore dû ; rien à
faire ; regroupement en cours ; pas assez de partenaires (nombre utilisable
et nombre requis) ; nouvel essai au prochain tour (assez de partenaires, mais
certains pleins ou injoignables) ; [horloge douteuse](#horloge) ; restauration en cours ;
désactivé dans la configuration ; tour précédent encore en cours.

**Relevé** : chaque traitement est relevé là où il s'exécute (début, durée,
résultat, raison), jamais déduit du [Journal](#journal).

- Conservation : 24 h en détail, puis 7 jours en résumé par heure (passages,
  partiels, échecs, durée totale et maximale), dans un fichier local du Nœud d'au plus
  10 Mio. Au-delà, les plus anciens passages détaillés sont résumés plus tôt.
- Le relevé survit à un redémarrage. Il est écrit une fois par tour au plus ;
  un arrêt brutal peut perdre le dernier tour.
- Fichier illisible ou disque plein : l'historique est perdu ou incomplet,
  l'écran le dit, et **les traitements continuent**.
- Les durées suivent le temps réellement écoulé, pas l'heure système. Tant que
  l'horloge est douteuse, le relevé n'est pas purgé selon l'âge ; la limite de
  taille reste appliquée.
- Le relevé contient des identifiants abrégés de Nœuds et d'Utilisateurs, des
  nombres et des erreurs ; ni clé, ni nom de fichier, ni contenu. Il n'est
  jamais publié. L'écran est servi par l'[API locale](#api-locale) et, depuis
  le 2026-12-24, par l'[administration à distance](appairage-admin.md#administration),
  session authentifiée seulement, comme le Journal et le Monitoring.

## API locale {: #api-locale }

Chaque dashboard dialogue avec son moteur par une **API locale** (HTTP et
WebSocket). Les mêmes protections s'appliquent au Nœud et au Connecteur
(arbitrage du 2026-11-19) :

- **Adresse** (révisée le 2026-12-23) : `http://localhost:<port>`, et non plus
  `http://127.0.0.1:<port>`. WebAuthn refuse les adresses IP : sans ce nom, pas
  de [clé de sécurité](../05-securite/mfa.md).
- **Liaison** : uniquement les adresses de bouclage `127.0.0.1` **et** `::1`,
  sur le même port. `localhost` peut désigner l'une ou l'autre : en laisser une
  libre permettrait à un autre programme de se faire passer pour le tableau de
  bord. Si le port est pris sur l'une des deux, le moteur le traite comme pris.
  Machine sans IPv6 : `127.0.0.1` seule.
- **Ancienne adresse** : une page demandée sous `127.0.0.1:<port>` est redirigée
  vers `localhost`, fragment compris ; l'API n'y répond pas. Le jeton retenu par
  le navigateur est propre à l'ancienne adresse : il faut rouvrir une fois le
  tableau de bord depuis S3m ou l'URL de la console.
- **Jeton** : un secret aléatoire de **256 bits**, jamais écrit dans l'URL
  de requête, transmis dans l'en-tête `Authorization: Bearer`. Comparaison
  à temps constant. Arbitrage du 2026-11-21 (favoris) : le jeton et le port
  du dashboard du Nœud et du Connecteur sont **conservés** d'un démarrage à
  l'autre dans `dashboard.json` du répertoire de données (port configuré
  prioritaire ; port libre si le port conservé est pris) ; supprimer ce
  fichier renouvelle le jeton. Assistant de premier lancement et
  administration à distance : jeton propre à chaque démarrage, sauf
  l'assistant [en ligne de commande](#ligne-de-commande), dont le tableau de
  bord reprend le jeton.
- **Remise du jeton au dashboard** : à l'ouverture du navigateur, le jeton
  est placé dans le **fragment d'URL** (`#…`), qui n'est jamais envoyé au
  serveur, ni journalisé, ni transmis dans `Referer`. La page le retient
  dans le stockage local du navigateur, propre à cette adresse, et le
  retire de la barre d'adresse : l'adresse nue (`http://localhost:<port>/`)
  peut être mise en favori.
- **`Origin`** : toute requête qui en porte un est rejetée si elle ne
  correspond pas exactement à l'origine du dashboard servi par le binaire.
  Aucun en-tête CORS permissif.
- **`Host`** : exactement `localhost:<port>` (protection contre le rebond
  DNS), sauf pour la redirection ci-dessus.
- **WebSocket** : les navigateurs ne permettent pas d'ajouter un en-tête
  `Authorization` à l'ouverture d'un WebSocket ; le jeton est envoyé dans le
  **premier message**, la connexion étant fermée sans lui. `Origin` et
  `Host` sont vérifiés dès la poignée de main.
- Côté Connecteur, cette API sert aussi les fichiers de l'utilisateur
  (précision du 2026-12-09) : actions `explorer_*` de la page
  [Explorateur](#explorateur) (lister, lire et écrire par morceaux de
  512 Kio, créer, déplacer, supprimer, versions, partages). Elles sont
  soumises aux mêmes protections (adresse de bouclage, jeton, `Origin`,
  `Host`) que le reste de l'API ; le lecteur monté et le dossier
  synchronisé restent les autres accès aux données.

### 2FA du Nœud {: #2fa-noeud }

Ajout du 2026-11-28, même principe que le 2FA des utilisateurs
([`securite.incidents-compromissions#2fa`](../05-securite/incidents-compromissions.md#2fa)).
Depuis le 2026-12-23, l'opérateur peut aussi enregistrer des
[clés de sécurité](../05-securite/mfa.md#noeud), acceptées partout où un code
l'est.

- **Activation** : section « 2FA du nœud », sur la page Sécurité (entre
  Accueil et Utilisateurs, depuis le 2026-12-24 ; auparavant sur l'accueil),
  avec les clés de sécurité, la [phrase secrète du Nœud](#coffre-local) et
  les opérations critiques en attente, et nulle part ailleurs (les
  opérations en attente restent aussi sur l'accueil), dans les deux modes. « Afficher le QR code » demande
  d'abord 4 mots de la phrase secrète du Nœud
  ([preuve de la phrase](../05-securite/incidents-compromissions.md#preuve-phrase),
  aussi avant « régénérer le 2FA »), puis montre
  le secret TOTP de l'administration à distance pendant 2 min ; un code
  à 6 chiffres le confirme. L'état est gardé dans les
  [secrets chiffrés](configuration-noeud.md#disque) du Nœud (révisé le
  2026-12-23). Une fois activé, la même section propose
  « Régénérer le 2FA » (téléphone perdu) et « Désactiver » ; régénérer
  tire un [nouveau secret](appairage-admin.md#administration) : le 2FA est à
  réactiver. Le QR code d'un secret confirmé n'est plus jamais réaffiché
  (révisé le 2026-12-23) : la phrase ne suffit donc pas à le lire. Ces actions n'apparaissent
  nulle part ailleurs (pas de panneau Actions).
- **Bandeau rouge** tant que le 2FA n'est pas activé, avec les risques
  expliqués simplement.
- **Actions critiques** : remplacer la clé d'annonce, envoyer une alerte de
  compromission, appliquer des modifications de volumes (toutes, depuis le 2026-11-28), remettre la phrase secrète en clair,
  régénérer ou désactiver le 2FA. Leur formulaire porte un champ « code
  2FA » :
  - avec un code valide, elles sont exécutées aussitôt (un code ne sert
    qu'une fois) ;
  - **5 codes faux** de suite bloquent les codes **15 min** (ajout du
    2026-12-13) : même un code juste est refusé, le champ laisse place au
    temps restant, et le compteur est gardé sur le disque. L'action
    différée reste possible. Une saisie qui ne peut pas être un code (champ
    vide, autre chose que 6 chiffres) est refusée par la page avant l'envoi,
    et par le Nœud, **sans compter** comme un essai (ajout du 2026-12-14) ;
  - sans code, ou si le 2FA n'est pas activé, elles sont différées de
    72 h : notées au journal, signalées par les alertes de l'opérateur et
    annulables depuis « Opérations critiques en attente » ;
  - à l'échéance, une modification de volumes est abandonnée si la liste a
    changé depuis la demande.

### Organisation des écrans {: #organisation }

Ajout du 2026-11-28, révisé le 2026-12-13 (réglages sur place, menu
regroupé).

- **Menu** : six entrées au plus. Les écrans d'une même entrée sont ses
  onglets (`groupe` dans la description de l'écran) ; l'entrée rouvre le
  dernier onglet consulté. Un écran garde son identifiant (`#page=<id>`)
  quelle que soit l'entrée où il est rangé.

  | Nœud | Onglets (mode expert) | Mode simple |
  |---|---|---|
  | Accueil | — | Accueil |
  | Sécurité | — | Sécurité |
  | Utilisateurs | Utilisateurs, Messages | les mêmes |
  | Stockage | Disques, Espace de secours, Protection | Disques, Espace de secours |
  | Réseau | Partenaires, Flux et espace, Carte du monde, Géolocalisation, Connexion | tous sauf Connexion |
  | Système | Administration à distance, Alertes, [Monitoring](monitoring.md), [Planification](#planification), Journal, Diagnostic | Administration à distance, Alertes |

  | Connecteur | Onglets (mode expert) | Mode simple |
  |---|---|---|
  | Accueil | — | Accueil |
  | Fichiers | Mes fichiers, Synchronisation, Partages, Contacts | les mêmes |
  | Mon Nœud | Mon Nœud, Messages, Changer de Nœud, Écriture d'urgence, Flux et espace | Mon Nœud, Messages, Changer de Nœud |
  | Mon compte | Mon compte, Stockage local | les mêmes |
  | Système | État de santé, Journal | — |

- **Noms** : chaque écran porte le même nom en mode simple et en mode
  expert (Accueil, Disques, Mes fichiers, Partages, Messages, Mon
  compte…).
- **Utilisateurs du Nœud** : « Ajouter un utilisateur » (rattachement
  manuel, en fenêtre) sous la liste.
- **Synchronisation** (Connecteur) : « Libérer de l'espace »
  et « Toujours garder sur cet appareil » ne s'y trouvent plus
  (l'Explorateur le fait). « Nettoyer les blocs inutilisés » (ancien
  « Libérer les anciennes versions ») libère chez le Nœud les blocs que ni
  la version actuelle ni l'historique n'utilisent. Les versions gardées ne
  sont jamais touchées, à la différence de « Purger tout l'historique »,
  protégée par le 2FA. Le Nœud garde de toute façon un bloc libéré aussi
  longtemps que l'historique ([`protocols.echange-blocs#liberation`](../04-protocols/echange-blocs.md#liberation)).
- **Opérations en cours** (ajout du 2026-12-13) : tant qu'une
  synchronisation (demandée ou automatique) ou un nettoyage dure,
  « Synchroniser maintenant » et « Nettoyer les blocs inutilisés » sont
  grisés. Le bouton de l'opération en cours indique la date de son
  lancement et le temps écoulé ; l'autre, qu'il est indisponible pendant
  cette opération. Le nettoyage tourne en tâche de fond ; son résultat s'affiche
  dans « dernier nettoyage » (mode expert). Nœud hors ligne, il est grisé ;
  « Synchroniser maintenant » reste possible (il sonde aussitôt le Nœud).
  Pendant ces opérations, la page affiche son dernier état connu.
- **Connexion** (révisé le 2026-12-13), dans l'en-tête, en vert ou en
  rouge :
  - Connecteur : « ● S3m actif » ou « ● S3m arrêté » (le moteur de cet
    ordinateur, joint par la page), puis « ● Nœud en ligne » ou « ● Nœud
    hors ligne » (le Nœud hôte, sondé toutes les 15 s). S3m arrêté, l'état
    du Nœud est inconnu : il n'est pas affiché. Preuve d'identité en cours de
    calcul : « ● Connexion au Nœud en attente de votre preuve d'identité »,
    sans couleur. Nœud qui répond mais refuse l'identité : « ● Rattachement
    refusé par votre Nœud », en rouge, jamais « hors ligne » ;
  - Nœud : « ● Nœud en ligne » ou « ● Nœud hors ligne ».
- **Explorateur** : recliquer sur la seule ligne sélectionnée la
  désélectionne. Les icônes d'action n'apparaissent qu'au survol.

### Réglages sur place {: #reglages-sur-place }

Ajout du 2026-12-13. Une information modifiable se modifie là où elle
s'affiche : il n'y a plus d'écran de réglages (Configuration, Paramètres),
et chaque réglage n'a qu'une place.

- **Lecture** : la section affiche ses valeurs, réglages compris, avec un
  bouton « Modifier » dans son en-tête si elle en a.
- **Modification** : « Modifier » change les valeurs réglables en champs,
  sur leurs lignes ; les autres lignes restent affichées. « Enregistrer »
  (ou Entrée) n'envoie que ce qui a changé, « Annuler » (ou Échap) rend
  l'affichage. Si l'enregistrement est refusé, la saisie reste et l'erreur
  s'affiche. Le rafraîchissement périodique ne touche pas une section en
  cours de modification.
- **Renvois** : une valeur calculée à partir de réglages d'une autre
  section (« Équilibre du stockage » du Nœud) porte sur sa ligne un lien au
  nom de l'écran à ouvrir, suivi d'une flèche (« Utilisateurs ↗ »), et non
  un bouton « Modifier », réservé à la modification sur place (révisé le
  2026-12-14). L'écran s'ouvre sur cette section, en modification.
- **Mot de passe SMTP** : masqué en lecture.
- **Description par le moteur** : une action de réglage cite sa section
  (`section`), les lignes que ses champs remplacent (`remplace`) et ceux
  qui attendent un redémarrage (`en_attente`) ; une section cite ses
  renvois (`_liens`). Le moteur d'affichage comprend toujours l'ancienne
  description (`configurer`, `onglets`), pour administrer à distance un
  Nœud plus ancien.

### Langues {: #langues }

Ajout du 2026-11-28, révisé le 2026-12-11. Trois langues : Français,
English et 한국어 (codes `fr`, `en`, `ko`). **L'anglais est la langue par
défaut** partout où rien n'a été choisi.

#### Langue de S3m {: #langue-application }

`S3m.exe` a sa propre langue, commune à toutes les identités et
indépendante d'elles. Elle s'applique au menu de l'icône, aux
notifications Windows et aux boîtes de dialogue.

- **Premier lancement** (fichier `langue` absent du dossier de
  l'application) : avant tout le reste, une boîte de dialogue Windows
  demande la langue, English présélectionné. La fermer sans choisir vaut
  English. Le choix est écrit dans `langue` (`fr`, `en` ou `ko`).
- **Changer** : sous-menu « Langue » du menu de l'icône (une coche sur la
  langue courante). Le menu est reconstruit aussitôt, les notifications
  suivantes sortent dans la nouvelle langue. Les tableaux de bord dont la
  langue n'a jamais été choisie la suivent (voir ci-dessous) ; les autres
  gardent la leur.
- Les notifications sont rendues dans cette langue à partir des clés du
  catalogue, et non plus en français.

#### Langue d'un tableau de bord {: #langue-tableau-de-bord }

- **Sélecteur** de l'en-tête (drapeaux), comme avant : le choix est
  mémorisé dans le navigateur (`localStorage`, clé `s3m-lang`), propre à
  l'adresse du tableau de bord, donc à chaque identité (chacune a son
  port, conservé, [API locale](#api-locale)). Il n'est pas synchronisé
  entre appareils. Il est suivi par l'Explorateur.
- **Ordre** : ce choix l'emporte ; à défaut, le tableau de bord du
  Connecteur prend la langue de S3m (donnée par l'état du moteur), et
  celui du Nœud l'anglais. La langue du navigateur n'est plus consultée.
- **Assistant de premier lancement** (premier lancement et « Ajouter une
  identité… ») : s'ouvre dans la langue de S3m, avec le sélecteur affiché.
  Une langue choisie dans l'assistant reste celle du tableau de bord de
  l'identité créée ou reprise. L'assistant n'est pas servi à l'adresse du
  futur tableau de bord : il transmet ce choix avec « Démarrer sous cette
  identité », et le moteur le range dans `langue-tableau-de-bord` du
  dossier de données de l'identité. Il tient lieu de langue de S3m pour
  ce tableau de bord, et le choix du navigateur l'emporte toujours. L'assistant du Nœud s'ouvre en anglais,
  avec le sélecteur affiché.

#### Option `--lang` {: #langue-console }

`s3m-node`, `s3m-connector` et `S3m` prennent `--lang <fr|en|ko>`. Une
autre valeur est refusée au lancement, avec la liste des valeurs
admises.

- `s3m-node` et `s3m-connector` écrivent sur leur sortie standard en
  anglais par défaut ; `--lang` en change la langue, et pour `s3m-node` celle
  des [alertes](#alertes).
- `S3m` : `--lang` fixe la [langue de S3m](#langue-application) comme le
  sous-menu « Langue » (enregistrée dans `langue`) ; au premier lancement,
  la boîte de dialogue n'est alors pas affichée.

Les fichiers du journal restent en anglais (ci-dessous et
[journal](#journal)).

#### Traductions {: #traductions }

- **Catalogue** dans `impl/connector/dashboard/i18n/` : une ligne
  `[clé anglaise, français, anglais, coréen]` par libellé.
  - `part*.json` : libellés fixes (clés `label.…`) ;
  - `templates.json` : modèles paramétrés (`explorer.…`, `volumes.…`,
    `partners.…`…), avec des paramètres nommés `{n}`, `{name}` ou numérotés
    `{0}`, `{1}`, dont l'ordre peut changer d'une langue à l'autre.
- **Dans le code du tableau de bord**, un texte composé s'écrit
  `T("explorer.selected", { n, size })` : il sort dans la langue choisie,
  et en anglais par défaut (en français avant le 2026-12-11).
- **Aucun texte français en transit** (ajout du 2026-11-28) : les moteurs
  convertissent chaque texte au catalogue en clé anglaise avant de
  l'envoyer, sous la forme `⟦clé⟧` ou `⟦clé|{"n":"3"}⟧`. Les paramètres sont
  eux-mêmes à clés, et « le <instant> » devient une date locale.
  - **Où** : la conversion se fait en sortie (`s3m_protocol::i18n::keyify`),
    sur l'état et les réponses du tableau de bord local, sur les erreurs, sur
    le WebSocket et sur l'administration à distance (Nœud → Connecteur).
    Les identifiants (clés de section, noms de champ, valeurs saisies) ne
    sont pas convertis.
  - **Canal Nœud → Utilisateurs** : les messages produits par le Nœud
    (nouvel appareil, maintenance, restauration, avis d'opération différée)
    et le type des opérations différées (`ListPending`) partent en clés. Un
    texte saisi par l'opérateur part tel quel.
  - **Lecture** : le Connecteur relit ces clés en français pour sa logique
    locale (`render_fr`), et dans la [langue de S3m](#langue-application)
    pour ses notifications Windows. Le tableau de bord
    les décode dans la langue choisie, y compris en français.
- **Contrôles** : les tests du Nœud et du Connecteur vérifient qu'aucun
  texte français ne reste dans l'état converti (`assert_no_french`).
  `python impl/connector/dashboard/i18n/coverage.py` liste les textes du
  code Rust qui n'ont pas encore d'entrée au catalogue. `keys_coverage.py`
  liste les titres de section ou de colonne et les infobulles sans
  traduction (ajout du 2026-11-30).
- **Unités et nombres** (ajout du 2026-11-30, révisé le 2026-12-10) : les
  tailles s'affichent en **unités binaires** (multiples de 1 024), avec
  l'unité de la langue : `o`, `Kio`, `Mio`, `Gio`, `Tio` en français ; `B`,
  `KiB`, `MiB`, `GiB`, `TiB` en anglais ; `바이트`, `KiB`, `MiB`, `GiB`,
  `TiB` en coréen. Les débits suivent la même règle (« 2,4 Mio/s »). Les
  nombres prennent le séparateur décimal de la langue. Les tailles des
  moteurs (« 1,5 Gio ») sont converties au décodage.
  Les durées utilisent `unit.second(s)`, `unit.minute(s)`, `unit.hour(s)`,
  `unit.day(s)`, au singulier ou au pluriel.
- **Modèles courts** : un modèle à plusieurs paramètres et à moins de
  12 caractères fixes (« {0} sur {1} ») n'accepte que des paramètres de
  40 caractères au plus, sans quoi il avalerait une phrase entière. La
  règle est la même côté moteur et côté tableau de bord.
- **Infobulles de plusieurs lignes** : traduites ligne par ligne.
- **Règles de reconnaissance** (ajout du 2026-12-04), les mêmes côté moteur
  et côté tableau de bord quand elles s'appliquent aux deux :
  - un paramètre de modèle est lui-même traduit s'il est au catalogue (aide
    d'un champ suivie de « (appliqué immédiatement) ») ;
  - un modèle d'unité (« {n} jour ») n'accepte que des nombres : « À jour »
    n'est pas une durée ;
  - un modèle écrit en minuscule reconnaît aussi le texte affiché avec une
    majuscule (« Inconnu (…) ») ;
  - un pictogramme ou une flèche autour d'un libellé (« 📷 Scanner… »,
    « ‹ Précédent ») ne l'empêche pas d'être traduit ;
  - un événement daté (« <instant> réparation : … ») garde son instant en
    tête et son texte est converti ;
  - une taille seule (« 100.0 Gio ») prend l'unité de la langue ;
  - un texte déjà traduit n'est jamais retraduit (« au » → « to », qu'on
    aurait pris pour « To », téraoctet).
  - **Non convertis** : la catégorie d'un point de la carte (`kind`), que
    la carte compare.
- **Carte du monde** : traduite comme le reste (`i18n.js`), dates comprises.
- **Dates saisies** : les filtres de période des journaux se saisissent au
  format jj/mm/aaaa hh:mm en français et dd/mm/yyyy hh:mm dans les autres
  langues, avec un bouton qui ouvre le calendrier du navigateur.
- **Police** : une pile de polices Unicode (Segoe UI, Noto Sans, Noto Sans
  KR, Malgun Gothic, puis Cascadia Mono, Consolas pour les chemins). En
  coréen, la barre oblique inverse `\` s'affiche donc bien, et non `₩`.
- **Génération et contrôle** : `python impl/connector/dashboard/i18n/build.py`
  produit `i18n.js` pour les deux tableaux de bord, et refuse une clé en
  double. `node impl/connector/dashboard/i18n/test.js` vérifie les
  traductions et que chaque modèle a les mêmes paramètres dans les trois
  langues.
- **Ajouter un libellé** : une ligne dans le catalogue, puis relancer la
  génération.

### Affichage commun des tableaux de bord {: #affichage }

Ajout du 2026-11-27, Nœud et Connecteur :

- **Thème** : sélecteur clair / foncé / système dans la barre du haut.
  Le choix est mémorisé dans le navigateur et suivi par l'Explorateur.
- **Copier** : bouton presse-papiers, avec infobulle, à côté de chaque
  identifiant, clé, sel, empreinte ou racine.
- **Bandeau persistant** (`bandeau`) en haut de l'écran. Le Connecteur
  l'affiche en rouge tant que le 2FA n'est pas activé, avec les risques
  expliqués simplement et un bouton « Activer le 2FA maintenant ». S3m.exe
  le rappelle aussi par une notification au lancement. Messages du Nœud non
  lus (ajout du 2026-12-14) : bandeau sur tous les écrans sauf Messages, qui
  a déjà « Tout marquer comme lu » ; il mène à cet onglet (Mon Nœud,
  Messages). Il n'est pas rouge et passe après les bandeaux de sécurité.
- **Liens entre écrans** (bandeaux, « ↗ », cartes ; ajout du 2026-12-14) :
  la zone indiquée est amenée à l'écran et surlignée 4 secondes. Elle y
  reste si des données changent au-dessus d'elle ou si elle n'arrive qu'à la
  mise à jour suivante, jusqu'à ce que l'utilisateur défile, clique ou tape.
  Un lien vers un écran entier montre son titre, sous les bandeaux.
- **Utilisateurs rattachés** (Nœud) : colonne « Pseudo / Empreinte ». La
  clé publique (avec « Copier ») et la racine sont dans la fenêtre
  « Éditer », où « Étiquette » devient « Pseudo ».
- **Boutons** : les formulaires réduits à un bouton (Ajouter un contact,
  Exporter, Importer…) sont côte à côte. Les tableaux clé / valeur ont des
  libellés de largeur fixe : les valeurs, y compris dans les sous-tableaux,
  sont alignées d'une section à l'autre.
- **Hors connexion** : « Ne plus garder hors connexion » sur un élément d'un
  dossier gardé est refusé, avec une explication. Tout le sous-arbre est
  gardé : il faut retirer la marque sur le dossier.
- **Volumes** (Nœud) : le seul volume actif ne propose ni « Retirer » ni
  « Déclarer perdu ». La fenêtre explique pourquoi et dit d'ajouter d'abord
  un nouveau volume.
- **Mes appareils** : badge « Cet appareil » à droite du nom ; colonnes
  « Dernière connexion » : adresse IP (« IP (Pays) » avec la carte de
  géolocalisation du Nœud) et date et heure
  ([dernière connexion](../05-securite/incidents-compromissions.md#nouvel-appareil)).
- **« Toujours libérer l'espace »** (Connecteur, mode expert, Accès aux
  fichiers) : chaque fichier est libéré dès qu'il existe en
  [deux copies](#deux-copies), que l'option correspondante soit cochée ou
  non, sauf les éléments gardés hors connexion (révision du 2026-12-14 :
  auparavant, seulement quand plus rien n'attendait d'être dispersé). Quand
  S3m ne tourne pas, ne restent lisibles sur l'appareil que les éléments
  gardés hors connexion et les modifications pas encore envoyées ; le reste
  n'est plus que des blocs chiffrés. Révision du 2026-12-10 : l'option n'a d'effet qu'en accès
  « Dossier synchronisé », décochée par défaut quand cet accès est choisi.
  En accès « Périphérique » ou « Web », elle est cochée, grisée et
  désactivée, avec une infobulle : seul un dossier synchronisé garde des
  données écrites physiquement sur le disque local (accès et dépôts plus
  rapides) ; ailleurs, le cache ne garde que des blocs chiffrés et seules
  les modifications pas encore envoyées (copie de travail,
  [`protocols.ecriture-differee`](../04-protocols/ecriture-differee.md))
  restent lisibles (correction du 2026-12-16).
  - **À la fermeture de S3m** (ajout du 2026-12-11) : « Quitter S3m »
    libère d'abord le contenu local des identités qui ont l'option,
    comme « Libérer l'espace » sur tout le dossier : les fichiers déjà
    reçus par le Nœud sont libérés même s'ils ne sont pas encore
    dispersés (sauf avec l'option suivante), ceux gardés hors connexion
    restent. Pendant ce temps, le
    menu affiche « Libération de l'espace… » ; au-delà de 30 s, S3m
    quitte quand même et le signale.
  - Les fichiers dont les modifications ne sont pas encore envoyées au
    Nœud, ni [déposées chez les Nœuds de secours](../04-protocols/espace-secours.md#liberation),
    ne peuvent pas être libérés sans perte : ils restent, et une
    notification dit combien restent lisibles jusqu'à leur envoi.
  - **Fin de session ou arrêt de Windows** : même libération, limitée
    à 4 s (Windows ne laisse que quelques secondes).
  - **Fermeture brutale** (plantage, coupure de courant) : la libération
    est faite dès le démarrage suivant de l'identité.
- <a id="deux-copies"></a>**« Libérer l'espace seulement si le fichier
  existe en deux copies »** (ajout du 2026-12-11 sous le nom « uniquement
  après dispersion totale », révisé le 2026-12-14 ; Connecteur, mode expert,
  Accès aux fichiers, tout accès ; décochée par défaut) : un fichier ne
  quitte l'appareil que si chacun de ses blocs est dans l'un de ces cas :
  - dispersé chez les partenaires du Nœud, d'après l'état des blocs que le
    Nœud rend ;
  - reçu par le Nœud, pas encore dispersé, et gardé chiffré sur l'appareil
    ([copie locale](../04-protocols/dispersion-transactionnelle.md#copie-locale)).
    Nœud injoignable : seuls ces blocs-là comptent ;
  - déposé chez un Nœud de secours et gardé chiffré dans la zone d'urgence
    ([libération d'un fichier déposé](../04-protocols/espace-secours.md#liberation)).

  Ce qui quitte l'appareil est la copie lisible ; la copie chiffrée reste
  jusqu'à la dispersion, la place n'est donc entièrement rendue qu'alors. Au-delà de
  `Q_max`, les plus anciennes copies chiffrées sont abandonnées : un fichier
  libéré avant n'existe alors que chez le Nœud jusqu'à sa dispersion. La
  règle vaut pour toute libération : « Libérer l'espace » (Synchronisation,
  Explorateur), libération automatique et fermeture de S3m.
  - Le bilan d'une libération ajoute « N fichier(s) gardé(s) en attente
    d'une deuxième copie ».
  - À la fermeture de S3m, une notification dit combien de fichiers sans
    deuxième copie restent lisibles ; ils sont libérés au lancement
    suivant (même règle).
  - Une infobulle explique l'option : plus sûr, mais un fichier qui vient
    d'être modifié reste lisible jusqu'à son envoi ou son dépôt.
- **Barre des tâches** : quand l'icône est dans la moitié droite de
  l'écran, le menu s'ouvre à gauche du curseur.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
