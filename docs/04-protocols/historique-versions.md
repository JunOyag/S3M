---
id: protocols.historique-versions
kind: narrative
title: "Historique des Versions et Retour Arrière"
section: "§5.2"
status: draft
verified_by: []
---

# Historique des Versions et Retour Arrière

Ajout du 2026-11-25. Protège contre un rançongiciel ou une suppression
accidentelle chez l'Utilisateur : les versions passées de son espace restent
lisibles et restaurables pendant une **durée de conservation** (30 jours par
défaut, réglage `history_days` du Nœud ; 0 : aucun historique), comptées dans
son quota.

## Côté Nœud

À chaque `CommitRoot` qui change la racine
([`protocols.echange-blocs`](echange-blocs.md)), la racine remplacée est
gardée avec son descripteur scellé
([`crypto.k-self#k-root`](../03-crypto/k-self.md#k-root)), sa date de
validation et sa date de remplacement ; elle est oubliée au-delà de la
conservation. Le Nœud ne voit que des hash : il ne sait pas quels blocs
appartiennent à quelle version. Un espace garde au plus 20 000 versions ;
au-delà, celle qui a duré le moins longtemps est oubliée (ajout du
2027-01-01).

| Requête (`UserCredential`) | Réponse |
|---|---|
| `ListRoots` | `RootList` : versions, la plus récente d'abord, et `retention_s` |
| `PurgeRoots { before }` | `Ack` : versions remplacées avant `before` oubliées (0 : toutes) |

L'historique est gardé dans l'état du Nœud, pas dans son snapshot.

## Côté Connecteur

- **Blocs gardés** : les blocs qu'une nouvelle racine remplace ne sont plus
  libérés aussitôt mais gardés avec leur date de remplacement, et libérés
  (`ReleaseBlocks`) après la conservation annoncée par le Nœud — sauf ceux
  encore atteints par la racine courante ou une version gardée (un même
  bloc peut revenir). La vérification a lieu au plus une fois par heure.
- **Nœud hors ligne** : la dernière liste relevée (après chaque
  synchronisation qui change la racine, et à chaque consultation) est gardée
  sur l'appareil, descripteurs scellés compris tels que le Nœud les rend :
  aucune clé en clair. Elle reste affichée avec sa date, versions expirées
  retirées ; parcours, téléchargement et restauration marchent pour les
  blocs présents sur l'appareil ou reconstruits chez les partenaires. Purge
  et libération de blocs attendent une réponse du Nœud (2026-12-14).
- **Parcours** : l'Explorateur liste les versions (bouton « Versions »,
  « Versions… » sur un fichier ou un dossier) ; une version passée se
  parcourt en lecture seule, signalée par un bandeau, et se télécharge.
- **Restauration** : un fichier ou un dossier d'une version passée est
  recopié dans l'espace courant comme une nouvelle modification ; la
  version remplacée entre à son tour dans l'historique.
- **Purge** : écran Synchronisation, « Purger celle-ci et les
  plus anciennes » ou « Purger tout l'historique » (confirmation) :
  `PurgeRoots`, puis libération des blocs gardés qui ne sont plus atteints.
  « Libérer les anciennes versions » ne touche jamais l'historique.
- **Garde-fou** : au moins *seuil* éléments existants modifiés ou
  supprimés en 10 minutes suspendent l'envoi et bloquent l'espace
  ([modification massive](#modification-massive)). Rien ne part tant que
  l'Utilisateur n'a pas [décidé](#decision) : ni une nouvelle
  synchronisation, ni « Reprendre la synchronisation » dans le menu de la
  barre des tâches ne valent accord (2026-12-14).

## Retour arrière {: #retour-arriere }

- **Choisi par l'Utilisateur** : en parcourant une version passée,
  « Restaurer tout l'espace à cette version » la valide comme nouvelle
  racine (`CommitRoot` depuis la racine courante, descripteur scellé) ; la
  version remplacée entre dans l'historique. Réponse à un rançongiciel.
- **Imposé par le Nœud** : la racine que sert le Nœud diffère de la
  dernière validée par ce Connecteur, figure dans l'historique du Nœud,
  alors que la dernière validée n'y figure pas (un autre appareil qui écrit
  ou restaure l'y laisse). Le Connecteur refuse de l'adopter, garde ses
  modifications et alerte l'Utilisateur (état et notification). Un Nœud
  qui falsifierait aussi son historique n'est pas détecté : risque assumé
  (§3.12).

## Modification massive : blocage et alerte {: #modification-massive }

Ajout du 2026-12-11. Un bug ou une erreur humaine qui modifie ou supprime
beaucoup de fichiers d'un coup ne doit pas se propager à tous les appareils
de l'Utilisateur. Le garde-fou du Connecteur qui écrit ne suffit pas : c'est
précisément ce poste qui peut être défaillant. Les **autres appareils**
contrôlent donc aussi chaque nouvelle version avant de l'adopter, et le
**Nœud** bloque l'espace pour tous.

### Seuil {: #seuil }

*Seuil* : nombre de fichiers et dossiers existants modifiés ou supprimés
(les ajouts ne comptent pas) à partir duquel une modification est massive.
100 par défaut, réglable par l'Utilisateur (page Fichiers et
synchronisation, 10 au moins). Le réglage est commun à tous ses appareils :
porté par l'entrée User (`mass_change_threshold`, `mass_change_threshold_at`
de [`network.UserEntryPlaintext`](../02-schemas/network/UserEntryPlaintext.md),
chiffrés sous `K_self`), le plus récent l'emporte ; 0 : 100.

Ce qui compte (2026-12-14) :

- **Dossier supprimé** : le dossier et tout son contenu, pas un seul élément.
- **Fenêtre de 10 minutes** : les éléments touchés s'additionnent d'une
  synchronisation (ou d'une version reçue) à l'autre. Une suppression
  fichier par fichier, synchronisée au fur et à mesure, est donc détectée.
  Un même élément touché plusieurs fois compte une fois.
- **Déplacements et renommages** : ne comptent pas, le contenu existe
  toujours dans l'espace. Un élément disparu est excusé par un élément
  apparu de même contenu, un pour un.
- **Décision de l'Utilisateur** (validation ou levée du blocage) : le compte
  repart de zéro.

La fenêtre est propre à chaque appareil et perdue à son redémarrage.

### Détection {: #detection }

- **Sur le poste qui écrit** : le garde-fou ci-dessus suspend l'envoi et
  envoie `FreezeSpace` sans racine : le poste d'origine est le demandeur.
  Le seuil est contrôlé deux fois : dès 3 secondes sans nouvelle
  modification, pour que l'alerte suive de près une suppression, puis au
  moment de l'envoi. Le premier contrôle n'envoie aucun fichier et ne change
  pas l'[échéance de l'envoi](ecriture-differee.md). Il n'a pas lieu quand la
  synchronisation est suspendue.
  Nœud injoignable : l'alerte s'affiche quand même aussitôt, rien n'est déposé
  chez les [Nœuds de secours](espace-secours.md#declenchement), et la demande
  de blocage est répétée jusqu'à ce qu'elle passe ou que l'Utilisateur décide.
  L'accord vaut pour les éléments alors en attente, jusqu'à leur envoi ; les
  suivants sont de nouveau comptés.
  Bandeau et bouton disparaissent dès l'accord, sans attendre l'envoi.
- **Dépôt de secours d'un autre appareil** : contrôlé de la même façon avant
  d'être adopté. Au-delà du seuil, la version est validée chez le Nœud (donc
  restaurable) puis bloquée ; l'alerte nomme alors l'appareil qui a réconcilié
  le dépôt, pas celui qui l'a fait.
- **Sur les autres appareils** : un appareil au repos qui va adopter une
  racine écrite ailleurs ([`protocols.write-queue#appareil-au-repos`](write-queue.md#appareil-au-repos))
  compare d'abord les deux versions (il les déchiffre ; le Nœud ne le peut
  pas). À partir du seuil, versions des 10 dernières minutes comprises, il
  ne l'adopte pas et envoie
  `FreezeSpace { suspect_root }` avec le nombre d'éléments touchés. Il
  l'adopte sans contrôle si elle est `RootState.approved_root`, ou si
  l'espace est bloqué et qu'elle n'est pas la racine suspecte (retour
  arrière décidé par l'Utilisateur).

### Blocage par le Nœud {: #blocage }

Requêtes Connecteur → son Nœud (`UserCredential`), réponse `RootState` :

| Requête | Règle |
|---|---|
| `FreezeSpace { suspect_root, changed }` | sans effet si l'espace est déjà bloqué, si `suspect_root` n'est pas la racine courante, ou si elle est `approved_root` ; sinon bloque. Poste d'origine : celui qui a validé `suspect_root`, ou le demandeur si `suspect_root` est vide |
| `UnfreezeSpace { approve }` | lève le blocage ; avec `approve`, la racine suspecte devient `approved_root` (racine vide : la prochaine racine validée par le poste d'origine le devient, et `RootState.held_approved` l'annonce à ce poste jusque-là) |

- Le Nœud retient pour chaque racine validée le `PeerId` de l'appareil qui
  l'a validée (`RootVersion.committed_by`) et le blocage (`MassChangeAlert` :
  racine suspecte, poste d'origine, demandeur, date, nombre d'éléments),
  le blocage écrit sur disque avant la réponse (`space_guards.json`),
  l'appareil de chaque validation dans son journal de validations : un
  redémarrage ne lève rien.
- Espace bloqué : `RootState.alert` le décrit à chaque réponse ; tout
  `CommitRoot` qui changerait la racine est refusé (`Failure`
  `SpaceFrozen`, avec l'alerte), **sauf un retour arrière** vers une
  version de l'historique, accepté quelle que soit la base. Le blocage
  reste en place après un retour arrière, le temps de nettoyer le poste
  d'origine.
- Le Nœud envoie aussi un `Info` adressé à l'Utilisateur
  ([`protocols.canal-noeud`](canal-noeud.md#messages)) avec l'empreinte du
  poste d'origine ([`deploiement.pseudos`](../07-deploiement/pseudos.md)),
  que chaque Connecteur remplace par le nom de l'appareil
  ([`network.DeviceRecord`](../02-schemas/network/DeviceRecord.md)).

### Alerte et décision {: #decision }

Chaque appareil relève la racine toutes les 30 s (appareil au repos) ou à
chaque synchronisation (refus `SpaceFrozen`) : tous affichent l'alerte —
bandeau en tête de toutes les pages du tableau de bord, dont le lien amène
au bouton de décision et le surligne, notification de la
barre des tâches — en nommant le poste
d'origine, en moins de 30 s environ quand ils sont en ligne. Sur
n'importe quel appareil, **poste d'origine compris** :

- **« C'est normal : valider »** : `UnfreezeSpace { approve: true }` ; les
  autres appareils adoptent la version sans nouveau contrôle. Modification
  encore retenue sur le poste d'origine : il l'envoie quand il lit
  `RootState.held_approved`.
- **« Annuler ces changements »**, seulement sur l'appareil qui retient la
  modification : le blocage est levé (`approve: false`), puis les fichiers
  modifiés, supprimés ou déplacés et pas encore envoyés reviennent à la
  dernière version synchronisée. Les nouveaux fichiers restent et partent.
  Confirmation demandée : les modifications annulées sont perdues.
- **« Garder le blocage »**, puis **« Restaurer à la date… »** : retour
  arrière ci-dessus, aussitôt effectif sur l'appareil qui restaure ; les
  autres l'adoptent à leur relève suivante (~30 s). **« Lever le blocage »**
  (`approve: false`) une fois le poste d'origine nettoyé : une modification
  encore retenue sur ce poste n'est **pas** envoyée, elle y attend une
  validation ou une annulation.

Les choix sont réunis dans un seul bloc, sous un seul message, chacun avec
son effet.

Le passage par le Nœud, et non par l'annuaire, assure la convergence : la
racine et l'historique ne sont gardés que par lui.

### Limites {: #limites-blocage }

- Sans historique (`history_days` = 0, purgé ou expiré), le retour arrière
  n'est pas possible : seul le blocage protège les autres appareils.
- Un appareil qui a des modifications en attente ne peut pas restaurer
  pendant le blocage : la restauration se fait depuis un autre appareil, ou
  après avoir annulé ces modifications (« Annuler ces changements »).
- « Annuler ces changements » demande que le Nœud réponde si l'espace est
  bloqué : le blocage est levé d'abord.
- Un Nœud qui n'annonce pas encore `held_approved` : la modification retenue
  se valide sur le poste d'origine.
- Un appareil unique n'a que le garde-fou local.
- Le poste d'origine peut valider : la protection vise les bugs et les
  erreurs, pas un attaquant qui contrôle ce poste.

## Références

- `protocols.echange-blocs` — Protocole d'Échange de Blocs
- `crypto.k-self` — K_self — Récupération depuis la Seed
- `protocols.write-queue` — Écriture Hors-Ligne — WriteQueue
- `protocols.acces-applicatif` — Accès Applicatif — Lecteur Monté natif
- `protocols.canal-noeud` — Canal Nœud ↔ Utilisateurs
- `network.DeviceRecord` — DeviceRecord
- `network.UserEntryPlaintext` — UserEntryPlaintext
