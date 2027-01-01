---
id: securite.incidents-compromissions
kind: narrative
title: "Gestion des Incidents & Compromissions"
section: "§5.2"
status: draft
verified_by: []
---

# Gestion des Incidents & Compromissions

- **Absence/Échec PoS (timeout)** : purge après 6 mois hors-ligne — voir
  [`protocols.volatilite-reparation`](../04-protocols/volatilite-reparation.md).
- **Compromission clé User** : nouvelle identité User. La règle générale
  ([`crypto.identity-derivation`](../03-crypto/identity-derivation.md)) admet
  l'index suivant si seule une clé dérivée a fuité ; le Connecteur crée
  toujours une nouvelle phrase, qui couvre les deux cas
  ([rotation](#rotation-user)) ;
  re-wrap de la chaîne de clés maîtresses ([`crypto.master-key-chain`](../03-crypto/master-key-chain.md))
  et réémission de l'entrée DHT. Les blocs existants ne sont **pas**
  rechiffrés.

## Rotation d'identité Utilisateur {: #rotation-user }

Ajout du 2026-11-25, mise en œuvre du point ci-dessus pour une phrase de
récupération compromise (écran « Mon compte » du Connecteur,
confirmation) :

1. Nouvelle phrase de 24 mots, nouvelle identité (index 0), nouveau sel
   d'attachement ; nouvelle clé maîtresse de version suivante ; anciennes
   clés chiffrées sous elle ([`crypto.master-key-chain`](../03-crypto/master-key-chain.md)).
2. Le trousseau des anciennes clés est écrit sur l'appareil et dans
   l'espace de l'Utilisateur (`/.s3m/cles-anciennes.json`,
   [masqué](#trousseau)), tant que l'ancienne identité lit encore
   l'arborescence.
3. `RotateUser { new_user_id, new_salt }`, sous l'identifiant de
   l'**ancienne** identité ([`protocols.echange-blocs`](../04-protocols/echange-blocs.md)) :
   le Nœud transfère le compte (quota, racine, blocs, historique,
   catalogue de dispersion republié sous le nouvel attachement) et
   **révoque** l'ancienne identité, qui ne peut plus ni se connecter ni se
   rattacher. Le descripteur de la racine courante est gardé tel quel :
   un autre appareil a pu la valider juste avant, seule l'ancienne identité
   sait l'ouvrir. Le Connecteur, avant d'oublier l'ancienne clé, l'ouvre et le
   remplace par un descripteur scellé par la nouvelle identité (correction du
   2026-12-28).
4. Le Connecteur affiche la nouvelle phrase à noter et redémarre
   l'identité. L'ancienne phrase n'est pas conservée (depuis le
   2026-12-02) : compromise, elle n'apporte rien que le trousseau n'ait
   déjà.

Les fichiers restent lisibles (anciennes clés du trousseau). L'Explorateur
marque « 🔓 ancienne clé » chaque élément encore chiffré avec une clé
antérieure (un dossier : lui-même ou son contenu), signale leur nombre dans
le dossier courant (« Tout rechiffrer ici ») et ne propose « Rechiffrer
avec la nouvelle clé » que pour eux ; un élément déjà rechiffré est laissé
tel quel. La nouvelle phrase reste affichée sur la vue d'ensemble jusqu'à
« Je l'ai notée » ; la preuve d'identité, propre à chaque identité, est
recalculée (1 à 2 minutes), pendant lesquelles le tableau de bord explique
le redémarrage. Un appareil neuf, avec la seule nouvelle
phrase, dérive la clé de la version de la racine
([`crypto.k-self#k-root`](../03-crypto/k-self.md#k-root)) puis lit le
trousseau dans l'espace.

Limites assumées : la personne qui détient l'ancienne phrase a pu lire les
fichiers avant la rotation, et peut la déclencher la première ; les
autorisations de secours déjà émises pour l'ancienne identité restent
valables jusqu'à leur expiration.

### Trousseau des anciennes clés {: #trousseau }

Ajout du 2026-12-28 (validé par l'utilisateur). Sans ce fichier, un appareil
neuf ne peut pas lire les éléments encore à l'ancienne clé : il ne doit ni être
supprimé par erreur, ni rester une fois inutile.

- **Masqué et réservé** : `/.s3m` n'apparaît ni dans l'Explorateur, ni dans le
  lecteur (Windows, Linux), ni dans le dossier synchronisé, ni dans le choix
  d'un élément à partager. Ce nom, sans tenir compte de la casse, y est refusé
  à la création et au renommage.
- **Recréé** par tout appareil qui le détient s'il manque dans l'espace alors
  que des éléments en dépendent, seulement quand la racine locale est celle du
  Nœud (pas de copie de conflit).
- **Compté** : « Mon compte » indique combien d'éléments, dossiers compris, ne
  sont pas encore rechiffrés. « Tout rechiffrer ici » traite aussi les fichiers
  et dossiers vides.
- **Supprimé seul** quand plus rien n'en dépend : aucun élément de la racine
  courante, vérifié en relisant tous les répertoires avec la seule clé
  courante, et aucune version de l'historique d'avant le rechiffrement complet
  (marge d'un jour), d'après le Nœud. Un doute (Nœud injoignable, modification en
  attente, répertoire illisible) le conserve. Il est d'abord retiré de l'espace ;
  une fois ce retrait validé et les éléments recomptés, l'appareil oublie sa
  copie et l'annonce dans « Mon compte ». Chaque appareil fait sa propre
  vérification.

### Autres appareils de l'identité {: #autres-appareils }

Ajout du 2026-12-09 (`impl/SPEC_GAPS.md`, décision de l'orchestrateur sur
délégation de l'utilisateur : l'usage le plus simple possible). Les autres
appareils passent à la nouvelle identité **sans ressaisir la phrase** :

1. **Choix, en un clic** : la fenêtre de confirmation de la rotation liste
   les appareils de l'identité (nom, dernière connexion). Sont cochés
   d'office les appareils nommés, connus avant la rotation et jamais
   signalés ; un appareil inconnu ou signalé par une alerte
   [« nouvel appareil »](#nouvel-appareil) est décoché, avec son
   empreinte. L'utilisateur n'a qu'à confirmer.
2. **Enveloppes** : pour chaque appareil coché, le Connecteur chiffre
   l'entropie de la nouvelle phrase, le nouveau sel et son propre
   identifiant d'appareil pour la clé publique
   de l'identité réseau de cet appareil auprès du Nœud (conversion
   Ed25519 → X25519 de [`crypto.k-attach`](../03-crypto/k-attach.md)) **et**
   avec un secret tiré de l'ancienne phrase ([clé](#cle-enveloppe)) :
   `RotationEnvelope`, jointe à `RotateUser`. L'enveloppe contient aussi une
   signature de l'**ancienne** identité (`priv_user`, étiquette
   `s3m/sig/rotation-envelope/v1`) sur l'ancien et le nouvel identifiant,
   l'appareil destinataire, la clé éphémère, l'entropie, le sel et
   l'appareil d'origine (`device_id`, pour afficher son nom) : sans
   elle, un Nœud malveillant, qui connaît la clé publique de l'appareil,
   pourrait lui faire adopter une phrase de son choix et lire ses futurs
   fichiers (ajout du 2026-12-28)
   ([`protocols.echange-blocs`](../04-protocols/echange-blocs.md)). Le
   Nœud les garde **30 jours** sans pouvoir les lire.
3. **Réception** : refusé sous l'ancienne identité, l'appareil envoie
   `FetchRotation`, seule requête encore acceptée pour elle ; le Nœud ne
   remet l'enveloppe qu'au `PeerId` destinataire, authentifié par Noise,
   puis l'efface. L'appareil la garde (chiffrée) jusqu'à la fin de
   l'opération, l'ouvre avec sa clé locale, vérifie la signature de
   l'ancienne identité (sinon l'enveloppe est ignorée) et applique la
   rotation sur place, comme une rotation différée : même espace local,
   modifications en attente envoyées ensuite sous la nouvelle identité.
   Il affiche « Identité renouvelée depuis <appareil> », sans phrase à
   noter.
4. **Sans enveloppe** (appareil décoché, ou éteint plus de 30 jours) :
   « Identité remplacée sur un autre appareil : saisissez la nouvelle
   phrase ». Une fois la phrase saisie, ses modifications en attente sont
   reprises de la même façon.

**Clé de l'enveloppe**{: #cle-enveloppe } (révisée le 2026-12-29) :

```
secret = KDF(priv_user de l'ancienne identité, "rotation-envelope-secret", —, pub éphémère)
clé    = KDF(X25519(éph, clé de l'appareil) ‖ secret, "rotation-envelope-mixed", —, pub éphémère)
```

Le Nœud garde l'enveloppe et pourrait en conserver une copie. Avec X25519
seul, un futur ordinateur quantique l'ouvrirait, donc obtiendrait la nouvelle
phrase et les fichiers. Le secret l'en empêche : ni le Nœud, ni qui observe le
réseau n'a l'ancienne phrase, et casser Ed25519 donne le scalaire de
l'identité, pas la graine `priv_user`. **Limite** : qui aurait à la fois
l'ancienne phrase, une copie de l'enveloppe et un ordinateur quantique
l'ouvrirait. Une clé ML-KEM par appareil écarterait ce cas pour un voleur
passif seulement : celui qui a la phrase peut publier de fausses clés.

Le tiers qui ne détient que l'ancienne phrase ne reçoit rien : les
enveloppes demandent aussi la clé locale de chaque appareil, qui ne dérive
pas de la phrase. Un appareil qu'il aurait connecté a été signalé et
n'est pas coché d'office.

Les partages continuent sans interruption
([`protocols.partage#apres-rotation`](../04-protocols/partage.md#apres-rotation)) :
le Nœud joint à sa réponse (`Ack.user_succession`) une succession
d'identité qu'il signe. Il la remet aussi à `FetchRotation` quand il n'a pas,
ou plus, d'enveloppe pour l'appareil.

## 2FA de l'Utilisateur et opérations différées {: #2fa }

Ajout du 2026-11-26 : une phrase volée ne doit pas suffire à couper
l'accès à la victime. Le Nœud de rattachement conserve, par Utilisateur,
un secret TOTP (RFC 6238, 6 chiffres, pas de 30 s, ±1 pas, pas déjà
accepté refusé) et les empreintes SHA-256 de 10 codes de secours à usage
unique (`Set2fa`, premier code exigé ; remplacement : code courant
exigé).

Depuis le 2026-12-23, une **clé de sécurité** est acceptée partout où un code
TOTP l'est, en plus de lui ou à sa place :
[`securite.mfa`](mfa.md). « 2FA actif » se lit alors « au moins un facteur
enregistré ».

Opérations protégées : `RotateUser`, `PurgeRoots` et le retrait du 2FA
(`Remove2fa`).

- **2FA actif** : un code valide (TOTP ou de secours, consommé) est exigé ;
  sinon refus (`Unauthorized`).
- **Essais limités** (ajout du 2026-12-13) : 5 codes faux de suite bloquent
  les codes TOTP de l'Utilisateur **15 min** (`RateLimited`), même justes.
  Une saisie qui ne peut pas être un code à 6 chiffres (vide, faute de
  frappe, code de secours mal recopié) ne compte pas : les tableaux de bord
  la refusent avant l'envoi (révisé le 2026-12-14). Un **code de secours** reste accepté
  pendant le blocage et y met fin : trop long pour être deviné, il évite
  qu'un voleur de la phrase empêche la victime d'agir.
- **Sans 2FA** : l'opération est **différée de 72 h** (`Deferred`), un
  message adressé prévient tous les appareils de l'identité, et toute
  connexion de l'identité peut l'annuler (`ListPending`,
  `CancelPending`). Le Connecteur conserve la nouvelle phrase d'une
  rotation différée et l'applique quand le Nœud l'a exécutée.
- **Une seule purge programmée** : sans 2FA, une nouvelle demande rend
  la purge déjà programmée (sa date est affichée, avec « Annuler » dans
  l'historique et dans la fenêtre du message de sécurité) ; avec un code
  valide, la purge est immédiate et la purge programmée retirée.
- **Retrait du 2FA sans code** (téléphone et codes perdus) : différé de
  **7 jours**, annulable.

Les opérations différées suivent le compte (persistance du Nœud) et
disparaissent avec lui (inactivité, rotation).

Seul le Nœud de rattachement vérifie les codes ; le Connecteur ne garde
aucun secret (il retient seulement que le 2FA a été actif). Le 2FA et les
opérations différées font partie du snapshot du Nœud (`AttachedUser`,
[`node.NodeManifest`](../02-schemas/node/NodeManifest.md)) : un Nœud
restauré depuis sa seed ou migré les conserve. Un Utilisateur rattaché à
un autre Nœud doit réactiver le 2FA : son Connecteur le lui rappelle en
tête de l'accueil dès que le Nœud répond « 2FA non activé ». Un 2FA ne
protège ni l'annuaire DHT ni un rattachement ailleurs (aucun
vérificateur) : la parade y reste le délai de 72 h, l'alerte de nouvel
appareil et le changement d'identité.

### Preuve de la phrase avant l'activation {: #preuve-phrase }

Ajout du 2026-12-02 : sans 2FA, toute personne qui ouvre le tableau de
bord pourrait l'activer avec son propre téléphone et priver la victime
des opérations immédiates. Avant d'afficher le QR code (activation par le
Connecteur, activation et régénération du [2FA du Nœud](../07-deploiement/packaging.md#2fa-noeud)),
le tableau de bord demande donc **4 mots de la phrase** de 24 mots :

- les 4 positions sont tirées au hasard par le moteur, de nouveau **à chaque
  ouverture de la grille** (révisé le 2026-12-24) : une grille abandonnée,
  peut-être vue par quelqu'un, ne ressert pas, et ses réponses sont refusées ;
  la grille 6 × 4 de la phrase est affichée avec ces 4 cases à remplir et
  les 20 autres fermées (une phrase reprise de 12 mots : grille 3 × 4) ;
- la vérification est faite par le moteur qui détient la phrase (le
  Connecteur, ou le Nœud qui la garde en mémoire pendant qu'il tourne) ;
  un échec ne dit pas quel mot est faux ;
- **5 échecs**, ou **10 ouvertures** en 15 min sans réussite, bloquent
  l'activation **15 min** : sans la seconde limite, il suffirait de rouvrir la
  grille jusqu'à ce qu'elle ne demande que des mots connus. Une réponse
  incomplète ne compte pas comme un échec ; les compteurs sont gardés sur
  le disque (un redémarrage ne les remet pas à zéro). Pendant le blocage,
  le bouton est grisé et indique le temps restant ; aucun essai n'est
  accepté, même avec les bons mots ;
- la saisie est complétée d'après la liste BIP-39 anglaise : à partir de
  la 2ᵉ lettre, une liste propose les mots possibles ; 4 lettres
  désignent un seul mot, qui se complète dans sa case, la fin surlignée (le
  moteur accepte aussi ces 4 lettres seules). Le curseur ne change **jamais de
  case tout seul** : espace, Entrée ou Tab passe à la suivante. La fin d'un mot
  est souvent le début d'un autre (« aban-don », « don-ate ») : changer de case
  au 4ᵉ caractère ferait déborder un mot tapé en entier. La même saisie sert à
  la [reprise d'une identité](../07-deploiement/packaging.md#saisie-phrase) par
  sa phrase et à la phrase d'annonce du Nœud.

La même grille sert à vérifier que la phrase est notée
([`deploiement.packaging`](../07-deploiement/packaging.md#sauvegarde-phrase)).

Le remplacement d'un 2FA déjà actif reste protégé par le code courant.
Une personne qui détient à la fois la phrase et le tableau de bord n'est
pas arrêtée par cette preuve : la parade reste le délai de 72 h, l'alerte
de nouvel appareil et le changement d'identité.

## Nouvel appareil connecté {: #nouvel-appareil }

Le Nœud retient, par Utilisateur, les appareils (`PeerId` du Connecteur,
32 au plus) qui se sont authentifiés. Le premier est enregistré sans
bruit ; chaque nouveau est annoncé par un message adressé à l'Utilisateur
(lu par tous ses appareils) avec son empreinte et la conduite à tenir
(activer le 2FA, changer d'identité). Une personne qui utiliserait une
phrase volée se signale donc dès sa première connexion.

L'identité réseau d'un appareil est stable et propre à chaque Nœud
(dérivée de la clé locale de l'appareil et de `pub_node`) : deux Nœuds ne
peuvent pas relier les appareils d'un même Utilisateur. Chaque appareil
porte un nom saisi par l'utilisateur (par défaut, celui de l'ordinateur),
publié avec son empreinte dans la partie chiffrée de l'entrée User
(`DeviceRecord`, [`network.UserEntryPlaintext`](../02-schemas/network/UserEntryPlaintext.md)),
lisible des seuls appareils de l'Utilisateur : fusion par appareil (la
modification la plus récente l'emporte), 32 au plus, oubli possible
(un appareil oublié qui se reconnecte se réinscrit). Les messages « nouvel
appareil » affichent le nom d'un appareil connu, et signalent un appareil
inconnu de tous.

**Dernière connexion** (ajout du 2026-11-27). Le Nœud retient pour chaque
appareil l'instant de sa dernière requête acceptée. Il retient aussi son
adresse IP, seulement si l'enregistrement des adresses des utilisateurs est
activé (`record_user_ips`). Le Connecteur les lit par `ListDevices` (réponse
`DeviceList`, [`network.BlockRequest`](../02-schemas/network/BlockRequest.md)).
« Mes appareils » affiche alors l'adresse IP (avec le pays si la carte de
géolocalisation est installée sur le Nœud) et la date et l'heure. Ces
données sont propres à chaque Nœud et suivent l'Utilisateur : changement
d'identité, suppression pour inactivité.

## Compromission Clé Node

Contrairement au User, ce cas implique **tous les Utilisateurs rattachés** —
`K_attach` dépendant de `pub_node` pour chacun, changer d'identité Node
invalide leur attachement simultanément, nécessitant une réattache complète.

### Mécanisme — clé de secours et pointeur de migration

1. **Clé de secours pré-provisionnée** : dès sa création, le Nœud dérive
   `priv_node_recovery`/`pub_node_recovery` sur le chemin dédié
   `m/0x703270'/2'/<index>'` — en miroir de l'identité `…/1'/<index>'` de la
   même seed (schéma complet :
   [`crypto.identity-derivation`](../03-crypto/identity-derivation.md)) —
   « un chemin de dérivation distinct » au sens du §5.2.
   `pub_node_recovery` est publiée dès l'origine, en clair, dans
   l'entrée DHT Node ([`network.dht-directory`](../01-network-dht/dht-directory.md))
   — un champ immuable.
2. **Publication du pointeur.** En cas de compromission de `priv_node`
   (mais pas de la seed), l'opérateur signe avec `priv_node_recovery` une
   [`network.SignedMigrationPointer`](../02-schemas/network/SignedMigrationPointer.md)
   portant `{old_node_id, new_node_id, seq, timestamp}` et la publie dans
   le champ `migration_pointer` de l'entrée DHT **de l'ancien** `node_id`.
    - **Signature** : hybride par `priv_node_recovery` sur
      `L("s3m/sig/migration-pointer/v1") ‖ payload` — règle de
      séparation de contexte commune à toutes les signatures DHT
      ([`network.dht-directory`](../01-network-dht/dht-directory.md)).
    - **Vérification** : par tout pair, via le `pub_node_recovery` déjà
      publié dans l'entrée Node, sans dépendre de la clé compromise.
      `old_node_id` doit être celui de l'entrée qui porte le pointeur.
    - **Séquence et rejeu** : `seq` est monotone (premier pointeur : 1).
      Les pairs rejettent un pointeur dont `seq` est inférieur ou égal à
      celui déjà publié, ce qui empêche le rejeu d'un ancien pointeur et
      départage deux pointeurs concurrents.
3. **Côté Connecteur.** Lors de la résolution périodique de son Nœud (ou
   dès l'échec d'une opération), le Connecteur vérifie la présence d'un
   `migration_pointer` valide sur l'entrée de son `node_id` connu. Avant de
   le suivre, il vérifie que **l'entrée Node de `new_node_id` existe et est
   valide** (preuve VDF et signature vérifiées) : un pointeur vers une
   identité inexistante ou non vérifiable est ignoré. Depuis le
   2026-11-26, le pointeur n'est **jamais suivi sans l'accord de
   l'utilisateur** : la clé de secours dérive de la même seed que le Nœud,
   un voleur de cette seed pourrait donc publier un pointeur valide. Le
   Connecteur (vérification horaire) affiche en tête de l'accueil
   l'empreinte du Nœud proposé, explique de la faire confirmer par
   l'opérateur, signale une chaîne (le Nœud proposé porte lui-même un
   pointeur) et permet d'ignorer l'annonce ; l'utilisateur qui accepte
   suit « Changer de Nœud », selon le même flux que
   [`protocols.migration-noeud`](../04-protocols/migration-noeud.md). Une
   alerte signée par la clé d'annonce l'emporte sur le pointeur.
4. **Continuité réseau** : si la même machine/IP/port est conservée, le
   nouveau Nœud peut être joignable à la même adresse sous sa nouvelle
   identité.

### Annonce par l'opérateur {: #annonce-remplacement }

Ajout du 2026-12-28 (`impl/SPEC_GAPS.md`) : la page Sécurité du tableau de
bord du Nœud porte « Annoncer le remplacement ». L'opérateur installe
d'abord le nouveau Nœud (autre dossier de données, identité à l'index
suivant ou nouvelle phrase), puis saisit son identifiant sur l'ancien. Le
Nœud signe le pointeur avec `priv_node_recovery`, dérivée de la phrase
qu'il détient, et republie son entrée dans la minute.

- **Action critique** du [2FA du Nœud](../07-deploiement/packaging.md#2fa-noeud) :
  code ou clé de sécurité, sinon différée de 72 h et annulable.
- **L'ancien Nœud continue de servir** : la migration de chaque Utilisateur
  lit ses blocs chez lui.
- **Retrait** : l'entrée est republiée sans pointeur ; `seq` est conservé et
  la prochaine annonce prend le suivant.

### Limite fondamentale {: #limite-fondamentale }

Si c'est la **seed elle-même** qui est exfiltrée, `priv_node_recovery` est
également compromise — aucun mécanisme cryptographique ne peut garantir
l'authenticité d'un pointeur de migration. L'avertissement des
Utilisateurs passe alors par l'alerte signée par la clé d'annonce, extérieure
à la seed et épinglée par chaque Connecteur
([`protocols.canal-noeud`](../04-protocols/canal-noeud.md)) ; si cette clé a
fuité elle aussi, seule une communication hors du protocole reste possible. La limite
de l'accord de l'utilisateur, après vérification de l'empreinte auprès de
l'opérateur, réduit toutefois l'impact d'une redirection par un attaquant
qui aurait obtenu la seed.

### Variante — perte sans compromission (panne matérielle) {: #variante-perte-sans-compromission }

Même mécanisme lorsque l'opérateur a perdu l'accès opérationnel (disque
détruit) tout en conservant la seed. Il dérive un nouveau `node_id` à
l'index suivant `…/1'/<index+1>'` — avec sa clé de secours miroir
`…/2'/<index+1>'` (voir
[`crypto.identity-derivation`](../03-crypto/identity-derivation.md)) — depuis
cette même seed et suit
[`protocols.migration-noeud`](../04-protocols/migration-noeud.md), avec deux
différences :

- **Conservation des partenaires d'origine** : redispersion vers les
  **mêmes partenaires**, soldes
  [`node.PartnerAccount`](../02-schemas/node/PartnerAccount.md) transférés
  tels quels.
- **Continuité d'écriture** : les Connecteurs peuvent utiliser
  [`protocols.espace-secours`](../04-protocols/espace-secours.md) pendant
  toute la fenêtre de transition (partenaires joignables par définition),
  avec repli sur la [`protocols.write-queue`](../04-protocols/write-queue.md)
  si le réseau venait lui aussi à manquer.

## Identité dupliquée {: #identite-dupliquee }

Ajout du 2026-11-22. Deux Nœuds lancés avec la même phrase (dossier d'un
Nœud copié, même phrase saisie deux fois) se présentent sous la même clé :
requêtes servies tantôt par l'un, tantôt par l'autre, entrées Node qui se
remplacent, challenges PoS perdus chez les partenaires (liste noire pour
fraude), incidents chez les Utilisateurs.

- **Au démarrage**, si l'annonce mDNS est activée (`mdns`, par défaut,
  [`network.bootstrap`](../01-network-dht/bootstrap.md#reseau-local)), avant
  de rejoindre le réseau, le Nœud écoute 3 s les annonces mDNS du réseau
  local, sous une identité réseau éphémère. Si sa propre identité y est déjà
  annoncée, il **ne démarre pas sa pile réseau** et son tableau de bord
  affiche l'alerte et la marche à suivre. Le second lancé s'arrête donc
  toujours, le premier continue. Avec `mdns: false`, seule la relecture de
  l'annuaire ci-dessous détecte un double.
- **En marche**, s'il relit dans l'annuaire, deux fois de suite, une entrée
  Node sous sa clé qu'il n'a pas publiée et dont les adresses diffèrent des
  siennes, il l'**avertit** dans son tableau de bord sans s'arrêter : une
  ancienne entrée peut subsister après un changement d'adresse.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
