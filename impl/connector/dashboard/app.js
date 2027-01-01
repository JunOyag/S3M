// Dashboard local S3m (Nœud et Connecteur, même fichier).
// Libellé du catalogue (i18n.js), en français par défaut.
const T = window.T || ((k) => k);
const NUM = (n, digits) => Number(n).toLocaleString(window.s3mLang || "fr", { maximumFractionDigits: digits || 0 });
// Jeton remis par le fragment d'URL (#token=…), retenu par le navigateur
// pour cette adresse et retiré de la barre d'adresse : l'adresse nue peut
// être mise en favori (docs/07-deploiement/packaging.md § API locale).
//
// Le serveur décrit tout en JSON : sections (objets, listes, tableaux),
// actions (formulaires) et, dans les tableaux, boutons par ligne (`_actions`).
"use strict";

const hashParams = new URLSearchParams(location.hash.slice(1));
// Jeton retenu par le navigateur pour cette adresse (favoris) ; celui du
// fragment, s'il y en a un, le remplace.
const token = rememberToken(hashParams.get("token"));
function rememberToken(t) {
  try {
    if (t) localStorage.setItem("s3m-token", t);
    return t || localStorage.getItem("s3m-token") || "";
  } catch (_) {
    return t || "";
  }
}
// `#token=…&page=<id>` ouvre directement un écran.
const linkedPage = hashParams.get("page");
history.replaceState(null, "", location.pathname);

const main = document.getElementById("main");
const live = document.getElementById("live");

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

// ---------------------------------------------------------------- libellés

// Libellés affichés et infobulles : `clé du moteur` → [texte, explication].
// Sans entrée : première lettre en majuscule, unité « (octets) » retirée
// (les tailles sont affichées en Ko, Mo, Go…).
const LABELS = {
  // Historique des versions (Connecteur) ; le journal a sa propre aide.
  "conservation (jours)": ["Conservation (jours)", "Durée pendant laquelle les versions passées de vos fichiers restent récupérables. Elle est fixée par l'opérateur de votre Nœud, pour tous ses utilisateurs : vous ne pouvez pas la modifier ici."],
  // ---- Généralités
  "node_id": ["Identifiant du Nœud", "Clé publique du Nœud : elle l'identifie sur le réseau S3m."],
  "peer_id": ["Identifiant réseau", "Identité libp2p du Nœud, dérivée de son identifiant."],
  "user_id": ["Identifiant de l'utilisateur", "Clé publique de l'utilisateur, affichée par son application S3m."],
  "salt": ["Sel d'attachement", "Valeur aléatoire propre au rattachement de cet utilisateur à ce Nœud (32 caractères)."],
  "addr": ["Adresse", "Adresse réseau au format /ip4/…/tcp/…/p2p/…"],
  "adresse": ["Adresse", "Adresse réseau au format /ip4/…/tcp/…/p2p/…"],
  "allowance": ["Solde accordé (fragments)", "Nombre de fragments que chaque Nœud accepte d'héberger pour l'autre (troc 1 pour 1)."],
  "enabled": ["Activé", ""],
  "max_users": ["Utilisateurs au plus", "Nombre maximal d'utilisateurs rattachés automatiquement."],
  "erreur": ["Erreur", "Dernière erreur rencontrée ; vide si tout va bien."],
  "erreurs": ["Erreurs", ""],
  "dernière erreur": ["Dernière erreur", ""],
  "important": ["Important", ""],
  "source": ["Source", ""],
  "fichier": ["Fichier", "Fichier de configuration lu au démarrage."],
  "unité": ["Unité", ""],
  "base": ["Base", ""],

  // ---- Nœud rattaché (Connecteur)
  "nœud rattaché": ["Nœud rattaché", "Le Nœud qui stocke vos fichiers."],
  "adresse configurée": ["Adresse configurée", "Adresse du Nœud enregistrée dans la configuration."],
  "adresse utilisée": ["Adresse utilisée", "Adresse par laquelle le Nœud est joint en ce moment (elle peut différer après un changement de réseau)."],
  "joignable": ["Joignable", "Le Nœud répond-il aux requêtes de ce connecteur ?"],
  "dernier contact": ["Dernier contact", "Dernière réponse reçue du Nœud."],
  "indisponible depuis (s)": ["Indisponible depuis (secondes)", "Durée depuis laquelle le Nœud ne répond plus."],
  "espace": ["Espace", "Votre quota chez le Nœud : c'est aussi la taille du lecteur monté."],
  "libre (octets)": ["Libre", "Espace encore disponible."],
  "total (octets)": ["Total", "Quota attribué par le Nœud."],
  "utilisé (octets)": ["Utilisé", "Espace occupé par vos fichiers chez le Nœud."],
  "libre (octets, blocs)": ["Libre", "Espace encore disponible, en taille et en blocs de 64 Kio."],
  "total (octets, blocs)": ["Total", "Quota attribué par le Nœud, en taille et en blocs de 64 Kio."],
  "utilisé (octets, blocs)": ["Utilisé", "Espace occupé par vos fichiers chez le Nœud, en taille et en blocs de 64 Kio."],
  "% utilisé": ["Utilisé (%)", "Part du quota occupée."],
  "utilisé (%)": ["Utilisé (%)", "Part de la capacité occupée."],
  "rattachement automatique": ["Rattachement automatique", "Rattachement d'un utilisateur sans intervention de l'opérateur du Nœud, dans les limites fixées par celui-ci."],
  "en cours": ["En cours", ""],
  "quota attribué (octets)": ["Quota attribué", "Espace accordé par le Nœud lors du rattachement automatique."],
  "dernière tentative": ["Dernière tentative", ""],

  // ---- Lecteur et synchronisation (Connecteur)
  "lecteur": ["Lecteur", "Lecteur réseau où apparaissent vos fichiers S3m."],
  "point de montage": ["Lettre du lecteur", "Lettre sous laquelle vos fichiers apparaissent dans l'Explorateur."],
  "lecteur monté": ["Lettre du lecteur", "Lettre sous laquelle vos fichiers apparaissent dans l'Explorateur."],
  "lettre du lecteur": ["Lettre du lecteur", "Lettre libre autre que C:, par exemple S:."],
  "monté": ["Monté", "Le lecteur est-il visible dans l'Explorateur ?"],
  "noms que Windows ne peut pas afficher": ["Noms que Windows ne peut pas afficher", "Fichiers ou dossiers dont le nom contient un caractère interdit sous Windows, ou ne diffère d'un voisin que par la casse : renommez-les pour les voir sur vos appareils Windows."],
  "erreur de montage": ["Erreur de montage", "Raison pour laquelle le lecteur n'a pas pu être monté."],
  "modifications en attente": ["Modifications en attente", "Fichiers et dossiers modifiés pas encore envoyés au Nœud."],
  "synchronisations planifiées": ["Synchronisations planifiées", "Fichiers dont l'envoi est programmé (après un court délai sans modification)."],
  "dernière synchronisation": ["Dernière synchronisation", "Dernier envoi réussi des modifications au Nœud."],
  "erreur de synchronisation": ["Erreur de synchronisation", "Raison du dernier échec d'envoi ; un nouvel essai est fait automatiquement."],
  "conflit (racine du Nœud)": ["Conflit", "Un autre appareil a modifié vos fichiers en même temps ; rien n'est perdu."],
  "file d'écriture": ["File d'écriture hors ligne", "Modifications gardées sur ce PC pendant une coupure réseau."],
  "mutations en attente": ["Modifications en attente", ""],
  "volume en attente (octets)": ["Taille", "Volume des modifications faites sur cet appareil et pas encore reçues par votre Nœud."],
  "budget hors ligne (octets)": ["Budget hors ligne", "Volume maximal de modifications gardées sur cet appareil pendant une coupure (4 Gio par défaut)."],
  "intervalle de surveillance (s)": ["Intervalle de surveillance", "Fréquence des vérifications de la joignabilité du Nœud."],
  "configuration": ["Configuration", ""],

  // ---- Écriture d'urgence (Connecteur)
  "écriture d'urgence": ["Écriture d'urgence", "Si seul votre Nœud est injoignable, vos modifications sont déposées, chiffrées, chez des Nœuds de secours, puis récupérées à son retour."],
  "partenaires de secours (n_secours)": ["Nœuds de secours", "Nombre de Nœuds distincts entre lesquels les dépôts d'urgence sont répartis."],
  "dernier dépôt": ["Dernier dépôt", ""],
  "partenaires de dispersion du Nœud (stripes de l'Utilisateur)": ["Partenaires de dispersion", "Nombre de partenaires de votre Nœud qui hébergent la parité de vos données (lue dans le catalogue de dispersion)."],
  "partenaires de dispersion en ligne": ["Partenaires de dispersion en ligne", "Nœud hors ligne : partenaires qui répondent, sur le total ; vos fichiers restent lisibles depuis la parité."],
  "dépôts par Nœud de secours": ["Dépôts par Nœud de secours", "Blocs déposés chez chaque Nœud de secours, à libérer au retour de votre Nœud."],
  "séquence publiée": ["Version publiée", "Numéro de la dernière liste des dépôts publiée dans l'annuaire."],
  "blocs déposés à libérer": ["Blocs à libérer", "Blocs déposés chez les Nœuds de secours, libérés une fois revenus sur votre Nœud."],
  "blocs libérés": ["Blocs libérés", ""],
  "dernière réconciliation": ["Dernière réconciliation", "Dernier retour des modifications déposées vers votre Nœud."],
  "partenaire": ["Nœud", ""],
  "blocs": ["Blocs", ""],

  // ---- Identité et sécurité (Connecteur)
  "utilisateur": ["Utilisateur", ""],
  "annuaire (entrée User)": ["Annuaire (entrée utilisateur)", "Votre entrée chiffrée dans l'annuaire distribué : elle permet de retrouver vos fichiers depuis un autre appareil."],
  "connecté à la DHT": ["Connecté à l'annuaire", "L'annuaire distribué (DHT) est-il joignable ?"],
  "preuve VDF": ["Preuve d'identité calculée", "Preuve de travail qui protège le réseau des fausses identités ; calculée une seule fois."],
  "racine publiée": ["Racine publiée", "Dernier état de vos fichiers enregistré dans l'annuaire."],
  "publiée le": ["Publiée le", ""],
  "publié le": ["Publié le", ""],
  "racine restaurée depuis la DHT": ["Restaurée depuis l'annuaire", "Vos fichiers ont été retrouvés grâce à l'annuaire (nouvel appareil)."],
  "autorisation de secours": ["Autorisation de secours", "Permet de lire vos fichiers chez les partenaires si votre Nœud est hors service."],
  "expire le": ["Expire le", "Renouvelée automatiquement à chaque connexion au Nœud."],
  "incidents d'intégrité": ["Incidents d'intégrité", "Blocs reçus abîmés et signalés au Nœud."],
  "code 2FA": ["Code 2FA", "Code à 6 chiffres de votre application d'authentification."],
  "adresse d'administration": ["Adresse d'administration", "IP et port du Nœud, par exemple 192.168.1.20:4003."],
  "adresse à saisir dans S3m": ["Adresse à saisir dans S3m", "Dans S3m : Mon Nœud, « Administrer mon Nœud à distance ». Depuis l'extérieur, remplacez l'IP par l'adresse publique de votre box, port redirigé."],
  "je confirme": ["Je confirme", ""],
  "numéro": ["Numéro", ""],
  "numéro ou adresse": ["Numéro ou adresse", "Numéro du Nœud dans la liste, ou son adresse /ip4/…/p2p/…"],
  "nœuds trouvés sur le réseau local": ["Nœuds trouvés sur le réseau local", "Nœuds S3m annoncés sur votre réseau ; « Se rattacher » choisit le vôtre."],
  "j'ai déjà une identité S3m": ["J'ai déjà une identité S3m", "Reprendre une identité existante avec sa phrase de 24 mots."],
  "dossier synchronisé": ["Dossier synchronisé", "Dossier où vos fichiers apparaissent, comme avec OneDrive ou Google Drive : ils ne sont téléchargés qu'à l'ouverture."],
  "accès aux fichiers": ["Accès aux fichiers", ""],
  "accès": ["Accès", "« lecteur » ou « dossier » ; pris en compte au prochain lancement de S3m."],
  "dossier": ["Dossier", "Emplacement du dossier synchronisé, sur un disque local."],
  "remplacement de la clé d'alerte": ["Remplacement de la clé d'alerte", "Demande de votre Nœud, à accepter seulement après confirmation de son opérateur par un autre moyen."],
  "nouvelle clé": ["Nouvelle clé", "Empreinte de la clé d'alerte proposée."],
  "clé actuelle": ["Clé actuelle", "Empreinte de la clé d'alerte retenue jusqu'ici."],
  "pour": ["Pour", "Message adressé à vous seul, ou à tous les utilisateurs du Nœud."],
  "pour (partage)": ["Pour", "Destinataire du partage : son empreinte, ou « Lien public » (lisible par qui détient le lien)."],

  "accès choisi": ["Accès choisi", "Modifiable ensuite dans le tableau de bord (relance de S3m)."],
  "texte": ["Message", ""],
  "de": ["De", "Utilisateur auteur du message."],
  "non lus": ["Non lus", "Messages pas encore ouverts ; ouvrir la conversation les marque lus."],
  "lu": ["Lu", "Ouvrir le message le marque lu."],
  "partages donnés": ["Partages donnés", "Vos fichiers et dossiers confiés en lecture à un utilisateur S3m ou par un lien."],
  "partages reçus": ["Partages reçus", "Partages ajoutés avec leur lien ou leur invitation ; visibles dans le dossier « .shared »."],
  "élément": ["Élément", "Fichier ou dossier de votre espace S3m."],
  "destinataire": ["Destinataire", "Pseudo d'un contact, ou son code de contact ; vide pour un lien."],
  "expiration (jours)": ["Expiration (jours)", "Vide ou 0 : sans expiration."],
  "lien ou invitation": ["Lien ou invitation", "Lien s3m://partage#… ou invitation S3MS2:…"],
  "ajouté le": ["Ajouté le", ""],
  "expire le": ["Expire le", ""],
  "créé le": ["Créé le", ""],
  "écrire à mon nœud": ["Écrire à mon Nœud", "Message lu par l'opérateur de votre Nœud."],
  "messages restants sur 24 h": ["Messages restants sur 24 h", "Votre Nœud accepte 10 messages par période glissante de 24 h."],
  "quota réinitialisé le": ["Un message de plus possible le", "Date à laquelle le plus ancien de vos messages des dernières 24 h ne compte plus."],
  "dernier reçu le": ["Dernier reçu le", ""],
  "taille (octets)": ["Taille", "Taille du message ; chacun occupe 4 Kio du quota de son auteur."],
  "emplacement": ["Emplacement", "Lettre ou point de montage du lecteur."],
  "réponse": ["Réponse", "Votre réponse, lue par cet utilisateur seul à son prochain contact."],
  "espace": ["Espace", ""],
  "lettre": ["Lettre du lecteur", "Lettre libre sous laquelle vos fichiers apparaîtront dans l'Explorateur."],
  "point de montage": ["Point de montage", "Dossier vide où le lecteur sera monté."],
  "code d'appairage": ["Code d'appairage", "Code affiché par le Nœud à configurer."],
  "phrase de récupération": ["Phrase de récupération", "Les 24 mots d'une identité existante."],
  "ma phrase de récupération": ["Ma phrase de récupération", "Les 24 mots qui redonnent accès à tout si vos appareils sont perdus."],
  "historique de ma phrase": ["Historique de ma phrase", "Chaque fois que la phrase a été enregistrée, affichée ou vérifiée, et sur quel appareil."],
  "phrase de récupération du Nœud": ["Phrase de récupération du Nœud", "Les 24 mots qui permettent de reconstruire ce Nœud sur une autre machine."],
  "historique de la phrase du Nœud": ["Historique de la phrase du Nœud", "Chaque fois que la phrase a été enregistrée, affichée ou vérifiée, et sur quel appareil."],
  "24 mots": ["Phrase de récupération (24 mots)", "À noter et garder en lieu sûr : elle permet de tout restaurer."],
  "QR code": ["QR code", ""],
  "code": ["Code", ""],

  // ---- Nœud : identité, utilisateurs
  "identité": ["Identité", ""],
  "identifiant temporaire": ["Identifiant temporaire", "Identité provisoire, en attendant le choix d'une identité définitive."],
  "configuration depuis un autre ordinateur": ["Configuration depuis un autre ordinateur", ""],
  "adresses d'administration": ["Adresses d'administration", "Adresses où le connecteur peut joindre ce Nœud pour l'administrer."],
  "utilisateurs": ["Utilisateurs", ""],
  "utilisateurs rattachés": ["Utilisateurs rattachés", "Utilisateurs dont ce Nœud stocke les fichiers."],
  "utilisateurs rattachés automatiquement": ["Rattachés automatiquement", ""],
  "rattachement": ["Rattachement", ""],
  "quota (Gio)": ["Quota (Gio)", "Espace accordé à l'utilisateur, en gibioctets."],
  "quota (octets)": ["Quota", "Espace accordé à l'utilisateur."],
  "quota par utilisateur (Gio)": ["Quota par utilisateur (Gio)", "Espace accordé à chaque utilisateur rattaché automatiquement."],
  "quota par utilisateur (octets)": ["Quota par utilisateur", ""],
  "utilisateurs maximum": ["Utilisateurs au plus", ""],
  "budget total (octets)": ["Budget total", "Quota par utilisateur × nombre maximal d'utilisateurs."],
  "budget utilisé (octets)": ["Budget utilisé", "Somme des quotas déjà attribués automatiquement."],
  "pays": ["Pays", "Estimé d'après l'adresse IP."],
  "racine": ["Racine", "Dernier état validé du système de fichiers de l'utilisateur."],
  "occupé (octets)": ["Occupé", ""],
  "alertes d'intégrité signalées": ["Alertes d'intégrité signalées", "Blocs signalés abîmés par les connecteurs ; réparés automatiquement."],

  // ---- Partenaires
  "partenaires": ["Partenaires", "Nœuds qui hébergent la parité de vos données (et dont vous hébergez la parité)."],
  "nœud": ["Nœud", ""],
  "score": ["Score", "Note globale de fiabilité, disponibilité et vitesse (0 à 1)."],
  "fiabilité": ["Fiabilité", "Part des contrôles réussis."],
  "disponibilité": ["Disponibilité", "Part des sondages auxquels le Nœud a répondu."],
  "vitesse": ["Vitesse", "Note de temps de réponse."],
  "latence (ms)": ["Latence (ms)", "Temps de réponse moyen."],
  "fragments confiés": ["Fragments confiés", "Fragments de parité placés chez ce partenaire."],
  "fragments reçus": ["Fragments reçus", "Fragments hébergés pour ce partenaire."],
  "solde accordé": ["Solde accordé", "Nombre de fragments accepté de part et d'autre."],
  "dernier challenge réussi": ["Dernier contrôle réussi", "Dernière preuve que le partenaire détient bien les fragments confiés."],
  "dernier échange": ["Dernier échange", ""],
  "recherche de partenaires": ["Recherche de partenaires", "Découverte et évaluation automatiques de nouveaux partenaires."],
  "candidats connus": ["Candidats connus", ""],
  "découverts": ["Découverts", ""],
  "proposés": ["Proposés", ""],
  "acceptés": ["Acceptés", ""],
  "terminé": ["Terminé", ""],
  "terminés": ["Terminés", ""],
  "mis en retrait": ["Mis en retrait", "Partenaires dont les fragments sont replacés ailleurs (score trop bas)."],
  "partenaires visés": ["Partenaires visés", ""],
  "liste noire": ["Liste noire", "Nœuds exclus après une fraude prouvée."],
  "depuis": ["Depuis", ""],
  "motif": ["Motif", ""],
  "fraudes": ["Fraudes", ""],

  // ---- Volumes
  "volumes": ["Volumes", "Disques ou dossiers où ce Nœud range les blocs."],
  "volume": ["Volume", ""],
  "volume_id": ["Numéro", ""],
  "mount_path": ["Chemin", ""],
  "chemin": ["Chemin", ""],
  "nouveau chemin": ["Nouveau chemin", ""],
  "max_capacity_bytes": ["Capacité", ""],
  "capacité (Go)": ["Capacité (Gio)", ""],
  "nouvelle capacité (Go)": ["Nouvelle capacité (Gio)", ""],
  "capacité (octets)": ["Capacité", ""],
  "slots libres (octets)": ["Libre dans les conteneurs", "Place libre dans les fichiers déjà créés sur le disque (réutilisable sans agrandir)."],
  "% occupé": ["Occupé (%)", ""],
  "action": ["Action", ""],
  "date": ["Date", ""],
  "effacer et réutiliser": ["Effacer et réutiliser", "Supprime les seules données S3m de ce disque (jamais un formatage)."],
  "modification": ["Modification", ""],
  "nº": ["Nº", ""],
  "retenus": ["Retenus", ""],
  "supprimés": ["Supprimés", ""],
  "déjà présents": ["Déjà présents", ""],
  "testés": ["Testés", ""],

  // ---- Stockage et protection
  "dispersion": ["Dispersion", "Calcul de la parité et placement chez les partenaires."],
  "dernier cycle": ["Dernier cycle", ""],
  "blocs en attente": ["Blocs en attente", "Blocs reçus pas encore protégés par de la parité."],
  "stripes": ["Groupes de blocs", ""],
  "stripes dispersés": ["Groupes protégés", "Groupes de blocs dont la parité est placée chez les partenaires."],
  "stripes d'index": ["Groupes d'index", ""],
  "fragments placés": ["Fragments placés", ""],
  "en attente de partenaires": ["En attente de partenaires", "Pas assez de partenaires pour placer la parité."],
  "partenaires requis par stripe": ["Partenaires requis par groupe", ""],
  "coef": ["Coefficient de parité", ""],
  "contrôles et réparation": ["Contrôles et réparation", "Vérification des partenaires et des blocs locaux, réparation automatique."],
  "challenges réussis": ["Contrôles réussis", ""],
  "challenges sans réponse": ["Contrôles sans réponse", ""],
  "challengés": ["Contrôlés", ""],
  "réussis": ["Réussis", ""],
  "sans réponse": ["Sans réponse", ""],
  "dernier scrubbing": ["Dernière vérification des blocs", "Relecture complète des blocs locaux pour détecter la corruption."],
  "blocs locaux réparés": ["Blocs locaux réparés", ""],
  "blocs reconstruits": ["Blocs reconstruits", ""],
  "fragments replacés": ["Fragments replacés", ""],
  "fragments libérés": ["Fragments libérés", ""],
  "fragments à purger": ["Fragments à purger", ""],
  "purge à venir": ["Purge à venir", ""],
  "purge échue": ["Purge échue", ""],
  "dernière analyse de volatilité": ["Dernière analyse de disponibilité", ""],
  "snapshot du nœud": ["Sauvegarde du Nœud", "Sauvegarde chiffrée de l'état du Nœud chez ses partenaires, restaurable avec sa phrase de récupération."],
  "dernier snapshot": ["Dernière sauvegarde", ""],
  "publié dans l'entrée Node": ["Publiée dans l'annuaire", ""],
  "restauration": ["Restauration", ""],
  "en un coup d'œil": ["En un coup d'œil", "L'état de vos fichiers en une phrase, et ce qu'il faut faire s'il y a lieu."],
  "que faire": ["Que faire ?", "Ce que vous pouvez faire pour régler la situation."],
  "mon espace": ["Mon espace", "Place occupée par vos fichiers et leurs versions passées chez votre Nœud."],
  "modifications en attente d'envoi": ["Modifications en attente d'envoi", "Changements faits sur cet appareil, pas encore reçus par votre Nœud."],
  "messages non lus de mon nœud": ["Messages non lus", "Messages de l'opérateur de votre Nœud (écran Messages)."],
  "santé du nœud": ["Santé du Nœud", "Un voyant par domaine : vert, tout va bien ; orange, à surveiller ; rouge, une action est nécessaire."],
  "domaine": ["Domaine", ""],
  "remplacer un disque": ["Remplacer un disque", "Marche à suivre pour changer un disque défaillant sans perdre de données."],
  "réglages essentiels": ["Réglages essentiels", "Les réglages utiles au quotidien ; tous les autres sont en mode expert."],
  "alertes matérielles": ["Alertes matérielles", "Erreurs de disque constatées sur les volumes, avec la conduite à tenir."],
  "maintenance": ["Maintenance", "Reconstruction automatique après la perte de fichiers de stockage."],
  "api s3": ["API S3", "Accès aux fichiers de /S3 pour les logiciels de sauvegarde."],
  "buckets s3": ["Buckets S3", "Les dossiers de /S3, vus par les logiciels comme des buckets."],
  "clés d'accès s3": ["Clés d'accès S3", "Une clé par logiciel, révocable à tout moment."],
  "fin de validité": ["Fin de validité", "Date d'expiration de la clé, ou de sa révocation."],
  "mise en route": ["Mise en route", "Étapes avant de pouvoir utiliser pleinement une nouvelle identité."],
  "restauration au démarrage": ["Restauration au démarrage", ""],

  // ---- Espace de secours (Nœud)
  "espace de secours": ["Espace de secours", "Place réservée à d'autres utilisateurs dont le Nœud est momentanément injoignable."],
  "utilisateurs accueillis": ["Utilisateurs accueillis", "Utilisateurs dont des dépôts sont gardés ici."],
  "taux de réserve (%)": ["Taux de réserve (%)", "Part du volume total réservée aux dépôts d'urgence (1 % par défaut, de 0 à 10 %)."],
  "espace par utilisateur (Gio)": ["Espace par utilisateur (Gio)", ""],
  "espace réservé (octets)": ["Espace réservé", "Taux de réserve × volume total."],
  "place libre sur les volumes (octets)": ["Place libre sur les volumes", "Un dépôt est refusé s'il n'y a plus la place de l'écrire."],
  "blocs non repris par votre Nœud": ["Blocs non repris par votre Nœud", "Blocs déposés chez des Nœuds de secours pendant une absence de votre Nœud et pas encore repris par lui."],
  "volume (octets, blocs)": ["Volume", "Volume et nombre de blocs gardés par ce Nœud de secours."],
  "espace occupé (octets)": ["Espace occupé", ""],
  "plafond par utilisateur (octets)": ["Plafond par utilisateur", ""],
  "déposants": ["Utilisateurs accueillis", ""],
  "déposant": ["Clé de secours", "Identifie l'utilisateur accueilli sans révéler son identité."],
  "dépôts oubliés purgés": ["Dépôts oubliés supprimés", "Dépôts jamais libérés, supprimés au bout de 6 mois."],
  "retour de ce Nœud : dernier contrôle": ["Retour de ce Nœud : dernier contrôle", "Recherche des fichiers déposés ailleurs par vos utilisateurs pendant une absence de ce Nœud."],
  "retour de ce Nœud : bilan": ["Retour de ce Nœud : bilan", ""],
  "entrées à intégrer": ["Dépôts à récupérer", ""],
  "blocs intégrés": ["Blocs récupérés", ""],
  "blocs refusés (quota)": ["Blocs refusés (quota)", ""],
  "blocs introuvables (nouvel essai)": ["Blocs introuvables", "Nouvel essai automatique plus tard."],

  // ---- Réseau
  "traversée de NAT": ["Accès depuis Internet", "Comment les autres Nœuds joignent celui-ci malgré la box."],
  "joignabilité": ["Joignabilité", "Public : joignable directement ; derrière un NAT : via la box ou un relais."],
  "box (UPnP)": ["Box (UPnP)", "Ouverture automatique du port sur la box."],
  "IPv6": ["IPv6", "Accès direct à ce Nœud par son adresse IPv6."],
  "adresse publique de la box": ["Adresse publique de la box", "Adresse Internet de votre box ; sert aussi à placer sur la carte les appareils du réseau local."],
  "adresses externes confirmées": ["Adresses directes", "Adresses Internet où ce Nœud est joignable directement."],
  "adresses via relais": ["Adresses via relais", "Adresses passant par un autre Nœud, quand l'accès direct est impossible."],
  "perçages réussis": ["Connexions directes établies", "Connexions directes obtenues malgré le NAT (perçage)."],
  "perçages échoués": ["Connexions directes échouées", ""],
  "circuits relayés pour d'autres": ["Relais rendus", "Connexions relayées pour d'autres Nœuds."],
  "écoute": ["Écoute", "Adresses locales où le Nœud attend les connexions."],
  "adresse annoncée": ["Adresse annoncée", ""],
  "adresses publiées": ["Adresses publiées", ""],
  "annuaire (entrée Node)": ["Annuaire (entrée du Nœud)", "Entrée de ce Nœud dans l'annuaire distribué : permet aux autres de le trouver."],
  "dernière publication": ["Dernière publication", ""],
  "publications": ["Publications", ""],
  "prochaine republication": ["Prochaine republication", ""],
  "DHT": ["Annuaire (DHT)", ""],
  "échange de blocs": ["Échange de blocs", ""],
  "republication DHT": ["Republication dans l'annuaire", "Les entrées de l'annuaire expirent : elles doivent être republiées au moins tous les 30 jours."],
  "taux de republication (%)": ["Taux de republication (%)", "Part des entrées republiées dans le délai."],
  "entrées gérées": ["Entrées gérées", ""],
  "à jour": ["À jour", ""],
  "à republier": ["À republier", ""],
  "en retard ou jamais publiées": ["En retard ou jamais publiées", ""],
  "entrée": ["Entrée", ""],
  "géolocalisation": ["Géolocalisation", "Base locale qui situe les adresses IP sur la carte (DB-IP, CC BY 4.0)."],
  "dernière mise à jour": ["Dernière mise à jour", ""],
  "active": ["Active", ""],
  "activé": ["Activé", ""],
  "activée": ["Activée", ""],

  // ---- Administration, configuration, diagnostic
  "administration à distance": ["Administration à distance", "Accès au tableau de bord de ce Nœud depuis le connecteur, protégé par un code 2FA ou une clé de sécurité."],
  "clés de sécurité du nœud": ["Clés de sécurité", "Clés USB ou clés intégrées acceptées à la place du code."],
  "mes clés de sécurité": ["Clés de sécurité", "Clés USB ou clés intégrées acceptées à la place du code."],
  "nom de la clé": ["Nom de la clé", "Pour la reconnaître, par exemple « clé USB du bureau »."],
  "application d'authentification": ["Application d'authentification", "Affiche un code à 6 chiffres sur votre téléphone."],
  "clés de sécurité": ["Clés de sécurité"],
  "QR code 2FA": ["QR code 2FA", "À scanner avec votre application d'authentification."],
  "série du 2FA": ["Série du 2FA", "Augmente à chaque régénération du 2FA."],
  "clé": ["Clé", ""],
  "paramètres": ["Paramètres", ""],
  "en attente de redémarrage": ["En attente de redémarrage", "Réglages enregistrés qui s'appliqueront au prochain démarrage."],
  "migration": ["Migration", "Transfert vers un nouveau Nœud après une perte ou une compromission."],
  "anciens node_id couverts": ["Anciens identifiants couverts", ""],
  "délégations reçues": ["Délégations reçues", ""],
  "pointeurs de migration connus": ["Pointeurs de migration connus", ""],
  "événements récents": ["Événements récents", ""],
  "instant": ["Instant", ""],
  "dernière connexion : adresse IP": ["Dernière connexion : adresse IP", "Adresse vue par votre Nœud à la dernière connexion de l'appareil (pays si la carte de géolocalisation est installée sur le Nœud) ; vide si le Nœud n'enregistre pas les adresses."],
  "dernière connexion : date et heure": ["Dernière connexion : date et heure", "Dernière requête de l'appareil acceptée par votre Nœud."],
  "heure de la machine": ["Heure de la machine", "Horloge de l'ordinateur du Nœud : elle doit être à l'heure (contrôles des partenaires, expirations)."],
  "pseudo / empreinte": ["Pseudo / Empreinte", "Pseudo donné par vous, suivi de l'empreinte : seule l'empreinte identifie avec certitude."],
  "racine": ["Racine", "Empreinte de l'état actuel de l'espace de cet utilisateur (change à chaque modification)."],
  // Canal Nœud ↔ Utilisateurs
  "messages des utilisateurs": ["Messages des utilisateurs", "Messages reçus de vos utilisateurs, conservés 30 jours."],
  "messages envoyés": ["Messages envoyés", "Messages et alertes envoyés à vos utilisateurs, conservés 30 jours."],
  "clé d'annonce": ["Clé d'annonce", "Clé séparée de la phrase de récupération : elle seule peut signer une alerte de compromission que vos utilisateurs croiront."],
  "clé publique": ["Clé publique", "Partie publique, publiée dans l'annuaire ; la phrase de 24 mots n'est pas conservée par le Nœud."],
  "alerte dans l'annuaire": ["Alerte dans l'annuaire", "Copie de la dernière alerte, lisible même si ce Nœud est éteint."],
  "sorte": ["Sorte", "Information (signée par le Nœud) ou alerte (signée par la clé d'annonce)."],
  "envoyé le": ["Envoyé le", ""],
  "le": ["Date", ""],
  "reçu le": ["Reçu le", ""],
  "émise le": ["Émise le", ""],
  "message": ["Message", ""],
  "nœud de remplacement": ["Nœud de remplacement", "Identifiant du Nœud vers lequel se rattacher."],
  "phrase d'annonce": ["Phrase d'annonce", "Les 24 mots remis à la création de la clé d'annonce."],
  "alerte du nœud": ["Alerte du Nœud", "Avertissement de compromission signé par la clé d'annonce de votre Nœud."],
  "messages du nœud": ["Messages du Nœud", "Messages de l'opérateur de votre Nœud, vérifiés."],
  "messages envoyés au nœud": ["Messages envoyés au Nœud", ""],
  "clé d'annonce du nœud": ["Clé d'annonce du Nœud", "Retenue au premier contact : une autre clé publiée ensuite est ignorée."],
  "acquittée": ["Acquittée", ""],
  "n°": ["N°", "Numéro du message, à reprendre pour le supprimer."],
  // Pseudos et empreintes
  "nom": ["Nom", "Nom lisible suivi de l'empreinte : seule l'empreinte identifie avec certitude."],
  "empreinte": ["Empreinte", "12 caractères tirés de la clé publique, impossibles à imiter en pratique : comparez-les pour reconnaître une identité."],
  "nom publié par l'opérateur": ["Nom publié par l'opérateur", "Nom choisi par l'opérateur de ce Nœud, lu dans l'annuaire."],
  "pseudo": ["Pseudo", "Nom de cette identité, visible par vous seul."],
  "étiquette": ["Étiquette", "Nom donné à cet utilisateur, visible par vous seul."],
  "conduite à tenir": ["Conduite à tenir", ""],
  "pointeur de migration": ["Pointeur de migration", "Redirection automatique vers un autre Nœud, ignorée après une alerte."],
};

// Texte affiché et infobulle d'une clé.
function lab(k) {
  const e = LABELS[k];
  if (e) return { text: e[0], tip: e[1] || "" };
  const s = String(k).replace(/\s*\(octets\)$/i, "");
  return { text: s.charAt(0).toUpperCase() + s.slice(1), tip: "" };
}

// Élément portant un libellé, avec son infobulle (marquée « ⓘ »).
function labelEl(tag, k, cls, extraTip) {
  const { text, tip } = lab(k);
  const e = el(tag, text, cls);
  const t = extraTip || tip;
  if (t) {
    e.title = t;
    e.appendChild(el("span", " ⓘ", "tip"));
  }
  return e;
}

// ------------------------------------------------------- scanner de QR code

// Une caméra est-elle utilisable ici (contexte sûr, périphérique vidéo) ?
async function cameraAvailable() {
  if (!window.isSecureContext || !navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return false;
  try {
    const devices = await navigator.mediaDevices.enumerateDevices();
    return devices.some((d) => d.kind === "videoinput");
  } catch (_) {
    return false;
  }
}

// Décodeur QR (jsQR, chargé à la première utilisation).
function loadJsQR() {
  if (window.jsQR) return Promise.resolve(window.jsQR);
  return new Promise((ok, ko) => {
    const s = document.createElement("script");
    s.src = "jsqr.js";
    s.onload = () => (window.jsQR ? ok(window.jsQR) : ko(new Error("jsQR")));
    s.onerror = ko;
    document.head.appendChild(s);
  });
}

// QR code animé (`protocols.partage#qr-anime`) : range le morceau lu dans
// `state`, dans n'importe quel ordre. `whole` : texte complet, ou texte d'un QR
// code ordinaire ; `count` sur `max` : morceaux déjà lus.
function collectPart(state, text) {
  const m = /^S3MQ1:(\d+)\/(\d+):([A-Z0-9]+):(.+)$/.exec(text.trim());
  if (!m) return { whole: text.trim() };
  const i = Number(m[1]);
  const max = Number(m[2]);
  // Autre QR code : on recommence.
  const s = state && state.id === m[3] && state.max === max ? state : { id: m[3], max, got: {}, count: 0 };
  if (i < 1 || i > max) return s;
  s.got[i] = m[4];
  s.count = Object.keys(s.got).length;
  if (s.count === max) s.whole = Array.from({ length: max }, (_, k) => s.got[k + 1]).join("");
  return s;
}

// Image de la vidéo réduite à `height` lignes par moitiés successives : chaque
// point est une moyenne (le navigateur, seul, saute des points et garde le bruit).
function shrunk(video, canvas, ctx, height) {
  let w = video.videoWidth;
  let h = video.videoHeight;
  const to = Math.min(h, height);
  const wide = Math.round((w * to) / h);
  if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
  ctx.imageSmoothingQuality = "high";
  ctx.drawImage(video, 0, 0);
  const resize = (x, y) => { ctx.drawImage(canvas, 0, 0, w, h, 0, 0, x, y); w = x; h = y; };
  while (h / 2 >= to) resize(Math.round(w / 2), Math.round(h / 2));
  if (h !== to) resize(wide, to);
  return ctx.getImageData(0, 0, w, h);
}

// Fenêtre de lecture : rend le texte du QR code (ou null si fermée).
function scanQr() {
  return new Promise(async (resolve) => {
    const { d, close, show } = modal("Scanner un QR code");
    const video = el("video");
    video.setAttribute("playsinline", "");
    video.muted = true;
    video.style.width = "100%";
    video.style.borderRadius = "8px";
    const note = el("p", "Présentez le QR code devant la caméra, et gardez-la en place tant qu'il défile.", "muted");
    const bar = el("progress");
    bar.style.width = "100%";
    bar.hidden = true;
    d.append(video, bar, note);
    show();
    let stream = null;
    let done = false;
    const finish = (text) => {
      if (done) return;
      done = true;
      if (stream) stream.getTracks().forEach((t) => t.stop());
      close();
      resolve(text);
    };
    d.addEventListener("close", () => finish(null));
    try {
      const jsQR = await loadJsQR();
      // Caméra arrière d'un téléphone si possible.
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "environment", width: { ideal: 1920 }, height: { ideal: 1080 } },
        audio: false,
      });
      video.srcObject = stream;
      await video.play();
      const canvas = document.createElement("canvas");
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      // Une hauteur d'image par passage. En petit, le bruit de la caméra
      // disparaît et la lecture est rapide ; en grand, un QR code éloigné
      // reste lisible.
      const sizes = [360, 240, 300, 480, 720];
      const good = [];
      let turn = 0;
      let size = sizes[0];
      let parts = null;
      const tick = () => {
        if (done) return;
        if (video.readyState >= 2 && video.videoWidth) {
          const img = shrunk(video, canvas, ctx, size);
          const code = jsQR(img.data, img.width, img.height, { inversionAttempts: "dontInvert" });
          if (code && code.data) {
            if (!good.includes(size)) good.push(size);
            parts = collectPart(parts, code.data);
            if (parts.whole) return finish(parts.whole);
            bar.hidden = false;
            bar.max = parts.max;
            bar.value = parts.count;
            note.textContent = T("label.qr_progress", { n: parts.count, max: parts.max });
          } else {
            // Hauteur suivante, le plus souvent parmi celles qui ont déjà lu.
            turn++;
            size = good.length && turn % 6 ? good[turn % good.length] : sizes[turn % sizes.length];
          }
        }
        requestAnimationFrame(tick);
      };
      tick();
    } catch (e) {
      note.textContent = "Caméra inaccessible : " + (e && e.name === "NotAllowedError" ? "accès refusé (autorisez la caméra pour cette page)" : e && e.message ? e.message : e);
      note.className = "error";
    }
  });
}

// Bouton « Scanner un QR code » d'un formulaire (`scanner` : champ rempli).
function scanButton(input) {
  const b = el("button", "📷 Scanner un QR code", "small secondary");
  b.type = "button";
  b.disabled = true;
  b.title = "Recherche d'une caméra…";
  cameraAvailable().then((ok) => {
    b.disabled = !ok;
    b.title = ok
      ? "Lire le QR code avec la caméra de cet appareil"
      : window.isSecureContext
        ? "Aucune caméra sur cet appareil"
        : "Caméra indisponible : page non sécurisée (ouvrez le tableau de bord en local ou en https)";
  });
  b.addEventListener("click", async () => {
    const text = await scanQr();
    if (text) {
      input.value = text;
      input.dispatchEvent(new Event("change"));
      toast("QR code lu");
    }
  });
  return b;
}

// ---------------------------------------------------------------- messages

function toast(message, kind = "ok", href) {
  let box = document.getElementById("toasts");
  if (!box) {
    box = el("div");
    box.id = "toasts";
    box.setAttribute("role", "status");
    box.setAttribute("aria-live", "polite");
    if (box.showPopover) box.popover = "manual";
    document.body.appendChild(box);
  }
  // Remis au sommet du premier plan, au-dessus des fenêtres déjà ouvertes.
  if (box.showPopover) {
    try {
      if (box.matches(":popover-open")) box.hidePopover();
      box.showPopover();
    } catch (_) {}
  }
  const t = el("div", message, "toast " + kind);
  if (href) {
    const a = el("a", " Ouvrir");
    a.href = href;
    a.target = "_blank";
    a.rel = "noopener";
    t.appendChild(a);
  }
  box.appendChild(t);
  requestAnimationFrame(() => t.classList.add("show"));
  // 15 s à l'écran ; un clic le ferme (sauf sur le lien « Ouvrir »).
  const close = () => {
    t.classList.remove("show");
    setTimeout(() => t.remove(), 300);
  };
  t.title = "Cliquer pour fermer";
  t.style.cursor = "pointer";
  t.addEventListener("click", (e) => {
    if (e.target.tagName !== "A") close();
  });
  setTimeout(close, 15000);
  return close;
}

// ---------------------------------------------------------------- actions

// Appel sans message : rend la réponse JSON, ou lève l'erreur du moteur.
async function callAction(nom, body) {
  const r = await fetch("/api/action/" + encodeURIComponent(nom), {
    method: "POST",
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(await r.text());
  return r.json().catch(() => ({}));
}

// Assistant de premier lancement : la langue choisie dans ce navigateur
// devient celle du tableau de bord de l'identité, servi à une autre adresse
// (`deploiement.packaging#langue-tableau-de-bord`).
function withWizardLang(nom, body) {
  if (nom !== "start") return body;
  let l = null;
  try {
    l = localStorage.getItem("s3m-lang");
  } catch (_) {}
  return l ? Object.assign({}, body, { "langue choisie": l }) : body;
}

// Rend `true` si l'action a réussi. Réponse `à confirmer` ({ texte, oui,
// valeurs }) : rien n'est fait ; acceptée, l'action repart avec `valeurs`.
async function runAction(nom, body, button, label) {
  body = withWizardLang(nom, body);
  let ok = false;
  if (button) button.disabled = true;
  try {
    const r = await fetch("/api/action/" + encodeURIComponent(nom), {
      method: "POST",
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (r.ok) {
      const res = await r.json().catch(() => ({}));
      const c = res["à confirmer"];
      if (c) return (await askConfirm(c["texte"], c["oui"])) && (await runAction(nom, Object.assign({}, body, c["valeurs"]), button, label));
      // `ouvrir` : page à ouvrir (dashboard d'un Nœud administré à distance).
      const w = res.ouvrir ? window.open(res.ouvrir, "_blank", "noopener") : true;
      toast(res.message || (label ? `${label} : c'est fait` : "C'est fait"), "ok", w ? undefined : res.ouvrir);
      // `langue` : langue de S3m changée depuis la page « Mes identités ».
      if (res.langue) {
        try {
          localStorage.setItem("s3m-lang", res.langue.toLowerCase());
        } catch (_) {}
        return location.reload();
      }
      // `révéler` : secret à noter, affiché une seule fois dans un panneau.
      if (res["révéler"]) showReveal(res["révéler"]);
      // `télécharger` : { nom, contenu (texte) ou hex (octets), type }
      // enregistré par le navigateur.
      const dl = res["télécharger"];
      if (dl) {
        const link = el("a");
        link.href = URL.createObjectURL(new Blob([dl["hex"] ? Uint8Array.from(dl["hex"].match(/../g), (h) => parseInt(h, 16)) : dl["contenu"] || ""], { type: dl["type"] || "application/octet-stream" }));
        link.download = dl["nom"] || "export";
        document.body.appendChild(link);
        link.click();
        setTimeout(() => {
          URL.revokeObjectURL(link.href);
          link.remove();
        }, 1000);
      }
      ok = true;
      refresh();
    } else {
      toast(await r.text(), "error");
      // Un refus peut changer l'écran (bouton grisé après 5 preuves fausses).
      refresh();
    }
  } catch (e) {
    toast("Connexion au moteur impossible", "error");
  } finally {
    if (button) button.disabled = false;
  }
  return ok;
}

// ---------------------------------------------------------------- panneaux

// Panneau modal : titre, contenu, puis barre fixe en bas (`foot`) avec la
// croix de fermeture, toujours visible même si le contenu défile ; fermé par
// Échap. Pas de croix à côté d'un bouton « Annuler » (classe `cancel`), qui
// ferme déjà. `show` affiche le panneau, une fois le contenu ajouté.
function modal(title, closable = true) {
  const d = el("dialog", undefined, "panel");
  const head = el("div", undefined, "panel-head");
  head.appendChild(el("h2", title));
  const foot = el("div", undefined, "panel-foot");
  const close = () => {
    d.close();
    d.remove();
  };
  const show = () => {
    if (foot.querySelector(".cancel")) foot.querySelector(".close")?.remove();
    d.appendChild(foot);
    d.showModal();
    d.scrollTop = 0;
  };
  if (closable) {
    const x = el("button", "✕", "secondary close");
    x.type = "button";
    x.title = "Fermer";
    x.setAttribute("aria-label", "Fermer");
    x.addEventListener("click", close);
    foot.appendChild(x);
  } else {
    d.addEventListener("cancel", (e) => e.preventDefault());
  }
  d.appendChild(head);
  document.body.appendChild(d);
  return { d, close, foot, show };
}

// Panneau d'édition d'une ligne : formulaires préremplis ; fermé après une
// modification réussie.
// Panneau ouvert dont la description porte une `clé` : son contenu est
// redessiné à chaque mise à jour (ex. message supprimé), fermé s'il disparaît.
let livePanel = null;

function panelBody(p) {
  const box = el("div", undefined, "panel-body");
  // `contenu` : valeurs affichées (ex. le message ouvert), `message` en bloc.
  if (p["contenu"]) box.appendChild(render(p["contenu"], p["clé"] ? "panneau:" + p["clé"] : undefined));
  if (p["message"] !== undefined) box.appendChild(el("blockquote", p["message"], "message"));
  return box;
}

function findPanel(v, key) {
  if (v === null || typeof v !== "object") return null;
  if (!Array.isArray(v) && v["clé"] === key && "titre" in v) return v;
  for (const x of Array.isArray(v) ? v : Object.values(v)) {
    const f = findPanel(x, key);
    if (f) return f;
  }
  return null;
}

function refreshPanel(status) {
  if (!livePanel || !livePanel.d.open) return (livePanel = null);
  const p = findPanel(status, livePanel.key);
  if (!p) {
    // Absent un instant (cycle du Nœud…) : gardé ; fermé après 30 s.
    livePanel.missing = livePanel.missing || Date.now();
    if (Date.now() - livePanel.missing < 30000) return;
    livePanel.close();
    livePanel = null;
    return;
  }
  livePanel.missing = 0;
  const json = JSON.stringify([p["contenu"], p["message"]]);
  if (json === livePanel.json) return;
  // Saisie ou liste déroulante ouverte dans le panneau : plus tard.
  if (busy(livePanel.body, true)) return;
  livePanel.json = json;
  const body = panelBody(p);
  livePanel.body.replaceWith(body);
  livePanel.body = body;
}

function openPanel(p) {
  const { d, close, foot, show } = modal(p["titre"] || "Modifier");
  // `large` : panneau élargi (tableaux).
  d.classList.toggle("wide", !!p["large"]);
  const texts = Array.isArray(p["texte"]) ? p["texte"] : p["texte"] ? [p["texte"]] : [];
  texts.forEach((t) => d.appendChild(el("p", t, "muted")));
  const body = panelBody(p);
  d.appendChild(body);
  if (p["clé"]) livePanel = { key: p["clé"], d, close, body, json: JSON.stringify([p["contenu"], p["message"]]) };
  const forms = (p["formulaires"] || []).map((a) => d.appendChild(actionForm(a, close)));
  if (d.querySelector(".proof-grid")) d.classList.add("proof");
  // Formulaire unique avec « Annuler » : ses boutons dans la barre fixe.
  const no = forms.length === 1 && forms[0].querySelector(".cancel");
  if (no) {
    const yes = forms[0].querySelector("button[type=submit]");
    forms[0].id = "panel-form";
    yes.setAttribute("form", "panel-form");
    foot.prepend(no, yes);
  }
  show();
  // `ouverture` : action silencieuse à l'ouverture (ex. marquer lu).
  if (p["ouverture"]) callAction(p["ouverture"]["nom"], p["ouverture"]["valeurs"] || {}).then(refresh, () => {});
  const first = d.querySelector("textarea, input:not([type=hidden])");
  if (first) first.focus();
}

// Secret affiché dans un panneau (24 mots en grille 6 × 4) et démarche.
// `revoir` : phrase qui peut être revue, fermée sans confirmation ;
// `fermer après` : se ferme seule (secondes) ; `vérifier` : phrase que S3m ne
// garde pas, 4 mots en sont demandés avant la fermeture.
function showReveal(r) {
  const { d, close, foot, show } = modal(r["titre"] || "À noter", false);
  const words = r["24 mots"];
  const steps = r["texte"] || [];
  steps.forEach((t, i) => d.appendChild(el("p", steps.length > 1 ? `${i + 1}. ${t}` : t)));
  const grid = words ? d.appendChild(wordGrid(words)) : null;
  // `à copier` : texte à transmettre (lien, invitation), avec bouton de copie.
  if (r["à copier"]) {
    const t = el("textarea", undefined, "to-copy");
    t.readOnly = true;
    t.value = r["à copier"];
    const c = el("button", "Copier", "secondary");
    c.type = "button";
    c.addEventListener("click", async () => {
      t.select();
      try {
        await navigator.clipboard.writeText(t.value);
      } catch (_) {
        document.execCommand("copy");
      }
      toast("Copié dans le presse-papiers", "ok");
    });
    d.append(t, c);
  }
  const b = el("button", r["fermer"] || "Fermer");
  b.type = "button";
  b.addEventListener("click", async () => {
    if (!words || r["revoir"]) return close();
    // Mots cachés pendant la question.
    grid.hidden = true;
    const noted = r["vérifier"]
      ? await checkNoted(words)
      : await askConfirm("Avez-vous bien noté les 24 mots ? Ils ne seront plus affichés.", "Oui, je les ai notés");
    grid.hidden = false;
    if (noted) close();
  });
  if (r["fermer après"]) closeAfter(r["fermer après"], d, close, foot);
  foot.appendChild(b);
  show();
}

// Ferme le panneau au bout de `seconds`, d'après l'horloge : un ordinateur
// sorti de veille ne montre plus la phrase.
function closeAfter(seconds, d, close, foot) {
  const end = Date.now() + seconds * 1000;
  const info = foot.appendChild(el("span", undefined, "muted closes-in"));
  const left = el("span");
  info.append(el("span", "Fermeture dans"), " ", left);
  const tick = () => {
    const s = Math.ceil((end - Date.now()) / 1000);
    left.textContent = `${Math.floor(Math.max(s, 0) / 60)}:${String(Math.max(s, 0) % 60).padStart(2, "0")}`;
    if (s <= 0) close();
  };
  const timer = setInterval(tick, 500);
  d.addEventListener("close", () => clearInterval(timer));
  tick();
}

// 4 mots de la phrase, demandés par la page elle-même : rend vrai si elle est
// notée, ou si l'utilisateur confirme s'en passer.
async function checkNoted(words) {
  const list = words.trim().split(/\s+/);
  const answers = await proofDialog({ "libellé": "Vérifier ma phrase" }, drawPositions(list.length), list.length);
  if (!answers) return askConfirm("Fermer sans vérifier ? Ces mots ne seront plus jamais affichés.", "Oui, je les ai notés");
  const good = Object.entries(answers).every(([k, v]) => sameWord(v, list[Number(k.slice(4)) - 1]));
  toast(good ? "Phrase bien notée" : "Un des mots est faux : relisez la phrase et corrigez votre papier.", good ? "ok" : "error");
  return good;
}

// 4 positions différentes, dans l'ordre.
function drawPositions(count) {
  const all = Array.from({ length: count }, (_, i) => i + 1);
  const r = crypto.getRandomValues(new Uint32Array(4));
  return Array.from(r, (x) => all.splice(x % all.length, 1)[0]).sort((a, b) => a - b);
}

// Mot saisi en entier, ou par ses 4 premières lettres au moins (BIP-39).
function sameWord(typed, word) {
  const t = typed.trim().toLowerCase();
  return t === word || (t.length >= 4 && word.startsWith(t));
}

// Fiche à imprimer (`deploiement.packaging#sauvegarde-phrase`) : cases vides,
// à remplir à la main. Les mots n'y sont jamais.
function printSheet(p) {
  const s = el("div", undefined, "print-sheet");
  s.appendChild(el("h1", p["titre"]));
  const t = s.appendChild(el("table"));
  [...(p["lignes"] || []), ["date", new Date().toLocaleDateString()]].forEach(([k, v]) => {
    const r = t.insertRow();
    r.append(el("th", lab(k).text), el("td", v));
  });
  s.appendChild(el("p", p["consigne"]));
  const grid = s.appendChild(el("ol", undefined, "print-words"));
  for (let n = 0; n < p["cases"]; n++) grid.appendChild(el("li"));
  const list = (title, items) => {
    s.appendChild(el("h2", title));
    const o = s.appendChild(el("ul"));
    (items || []).forEach((x) => o.appendChild(el("li", x)));
  };
  list("Pour tout retrouver", p["étapes"]);
  list("Où garder cette fiche", p["conseils"]);
  document.body.appendChild(s);
  document.body.classList.add("printing");
  const done = () => {
    document.body.classList.remove("printing");
    s.remove();
  };
  window.addEventListener("afterprint", done, { once: true });
  // Après la traduction des textes ajoutés.
  setTimeout(() => window.print(), 50);
}

function cell(v) {
  if (v === null || v === undefined) return "—";
  if (v === true) return "Oui";
  if (v === false) return "Non";
  if (Array.isArray(v) && v.every((x) => x === null || typeof x !== "object"))
    return v.length ? v.map((x) => (typeof x === "string" ? datesIn(x) : cell(x))).join("\n") : "Aucun";
  if (typeof v === "object" && "_badge" in v) return String(v["_texte"] || "");
  if (typeof v === "object") return JSON.stringify(v);
  return cap(typeof v === "string" ? datesIn(v) : String(v));
}

// Instants Unix (secondes, 2014 à 2103) : date et heure au format local
// du navigateur.
const isUnixTime = (n) => n > 1.4e9 && n < 4.2e9;
function localTime(n) {
  return new Date(n * 1000).toLocaleString();
}

// Instants dans un texte du moteur : en tête de ligne (« 1795435843
// réparation… ») ou après « depuis », « le », « à ».
function datesIn(s) {
  return s.replace(/(^|\bdepuis |\ble |\bà )(\d{10})(?=$|[\s,.;:)])(?!\s*(?:o|octets|Ko|Mo|Go|To|blocs?|fragments?)\b)/g, (m, pre, t) =>
    isUnixTime(Number(t)) ? pre + localTime(Number(t)) : m);
}

// Texte du moteur : première lettre en majuscule (sauf identifiants
// hexadécimaux, adresses web et régions S3, à recopier tels quels).
function cap(s) {
  if (/^([0-9a-f]{8,}|https?:|[a-z]{2}-[a-z]+-\d)/.test(s) || !/^[a-zàâçéèêëîïôûùüÿœ]/.test(s)) return s;
  return s.charAt(0).toUpperCase() + s.slice(1);
}

// Valeur lisible selon son libellé : tailles en octets, instants Unix.
function bytes(n) {
  const u = ["unit.b", "unit.kb", "unit.mb", "unit.gb", "unit.tb", "unit.pb"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) {
    n /= 1024;
    i++;
  }
  return NUM(n, i && n < 10 ? 1 : 0) + " " + T(u[i]);
}

// Libellés de tailles et de quantités : jamais pris pour des dates.
const SIZE_KEY = /(octets|bytes|capacit|quota|taille|budget|\(go\)|\(gio\)|\(mo\)|blocs|fragments|nombre|compte)/i;
// « … le » : toujours une date, même avec un mot de quantité (« quota réinitialisé le »).
const DATE_KEY = / le$/i;

// Durées (`deploiement.packaging#durees`) : saisies « 10s », « 10min »,
// « 2h », « 7d » (ou « 7j ») ; un nombre seul est dans l'unité du champ.
const DUR_UNITS = { s: 1, sec: 1, min: 60, m: 60, h: 3600, d: 86400, j: 86400 };
const DUR_HELP = "Formats acceptés : 10s (secondes), 10min (minutes), 2h (heures), 7d (jours) ; un nombre seul est dans l'unité du champ.";
function parseDuration(text, unit) {
  const m = String(text).trim().toLowerCase().replace(",", ".").match(/^(\d+(?:\.\d+)?)\s*(s|sec|min|m|h|d|j)?$/);
  if (!m) return null;
  return Number(m[1]) * (m[2] ? DUR_UNITS[m[2]] : unit);
}
// Écriture compacte : la plus grande unité exacte.
function shortDuration(sec) {
  if (!sec) return "0";
  for (const [u, n] of [["d", 86400], ["h", 3600], ["min", 60]]) if (sec % n === 0) return sec / n + u;
  return sec + "s";
}
function humanDuration(sec) {
  if (sec === 0) return T("unit.none");
  const parts = [];
  for (const [n, one, many] of [[86400, "unit.day", "unit.days"], [3600, "unit.hour", "unit.hours"], [60, "unit.minute", "unit.minutes"], [1, "unit.second", "unit.seconds"]]) {
    const q = Math.floor(sec / n);
    if (q) {
      parts.push(T(q > 1 ? many : one, { n: q }));
      sec -= q * n;
    }
  }
  return parts.slice(0, 2).join(" ");
}
const DUR_KEY = /\((s|secondes)\)$/;
const DAYS_KEY = /\((jours|j)\)$/;

function fmt(k, v) {
  // `… (octets, blocs)` : [octets, blocs] → « 128 Ko (2 blocs) ».
  if (Array.isArray(v) && v.length === 2 && k && /\(octets, blocs\)$/.test(k)) {
    const n = T(v[1] === 1 ? "emergency.one_block" : "emergency.n_blocks", { n: v[1] });
    // Taille inconnue (dépôt antérieur) : nombre de blocs seul.
    return v[0] > 0 ? bytes(v[0]) + " (" + n + ")" : n;
  }
  if (typeof v === "number" && k) {
    if (DUR_KEY.test(k)) return humanDuration(v);
    if (DAYS_KEY.test(k)) return humanDuration(v * 86400);
    if (/octets/i.test(k)) return bytes(v);
    if (isUnixTime(v) && /date et heure/i.test(k)) return new Date(v * 1000).toLocaleString(undefined, { dateStyle: "short", timeStyle: "short" });
    if (isUnixTime(v) && (DATE_KEY.test(k) || !SIZE_KEY.test(k))) return localTime(v);
  }
  return cell(v);
}

// Phrase de récupération : grille alignée de 6 lignes × 4 colonnes, numérotée.
function wordGrid(text) {
  const g = el("ol", undefined, "words");
  text.trim().split(/\s+/).forEach((w) => g.appendChild(el("li", w)));
  return g;
}

// Saisie d'un mot BIP-39 (`securite.incidents-compromissions#preuve-phrase`) :
// à partir de la 2e lettre, liste des mots possibles ; à la 4e, un seul mot
// reste : il se complète, la fin surlignée, et le curseur ne bouge pas (la fin
// de « abandon » est aussi le début de « donate » : rien n'est deviné). Espace,
// Entrée ou Tab passe à la suite. `multi` : plusieurs mots dans le champ ;
// `next` : case suivante. `input.fill` pose un mot collé.
function bip39Complete(input, multi, next) {
  if (typeof BIP39_WORDS === "undefined") return input;
  const wrap = el("span", undefined, "bip39-wrap");
  const list = el("div", undefined, "bip39-list");
  list.hidden = true;
  let items = [];
  let on = -1;
  input.autocomplete = "off";
  input.spellcheck = false;
  input.setAttribute("autocapitalize", "off");
  // Mot en cours : [début, fin, texte] (phrase : autour du curseur).
  const current = () => {
    const v = input.value;
    if (!multi) return [0, v.length, v.trim().toLowerCase()];
    const pos = input.selectionStart === null ? v.length : input.selectionStart;
    let a = pos;
    while (a > 0 && !/\s/.test(v[a - 1])) a--;
    let b = pos;
    while (b < v.length && !/\s/.test(v[b])) b++;
    return [a, b, v.slice(a, b).toLowerCase()];
  };
  const close = () => { list.hidden = true; on = -1; };
  const starting = (t) => (t ? BIP39_WORDS.filter((w) => w.startsWith(t)) : []);
  // Mot que `t` désigne à lui seul : ce mot, ou le seul qui commence ainsi.
  const meant = (t) => {
    const c = starting(t);
    return c.includes(t) ? t : c.length === 1 ? c[0] : null;
  };
  const pick = (w) => {
    const [a, b] = current();
    const v = input.value;
    if (multi) {
      const rest = v.slice(b).replace(/^\s*/, "");
      input.value = v.slice(0, a) + w + " " + rest;
      const caret = a + w.length + 1;
      input.setSelectionRange(caret, caret);
    } else {
      input.value = w;
    }
    close();
    check();
    if (!multi && next) next.focus();
  };
  const check = () => {
    if (multi) return;
    const v = input.value.trim().toLowerCase();
    input.classList.toggle("bad", v !== "" && !BIP39_WORDS.includes(v));
  };
  input.fill = (t) => { input.value = meant(t) || t; close(); check(); };
  // Espace tapé après un mot : mot complété, puis case suivante. Si plusieurs
  // mots restent possibles, le curseur attend devant la liste.
  const spaced = () => {
    const v = input.value;
    const pos = multi ? input.selectionStart || 0 : v.length;
    if (!/\s/.test(v.charAt(pos - 1))) return false;
    if (multi) {
      const t = v.slice(0, pos - 1).match(/\S*$/)[0].toLowerCase();
      const w = meant(t);
      if (w && w !== t) {
        input.value = v.slice(0, pos - 1 - t.length) + w + v.slice(pos - 1);
        input.setSelectionRange(pos - t.length + w.length, pos - t.length + w.length);
      }
      close();
      return true;
    }
    const t = v.trim().toLowerCase();
    if (/\s/.test(t)) return false;
    const w = meant(t);
    input.value = w || t;
    if (!w && starting(t).length) show();
    else {
      close();
      if (t && next) next.focus();
    }
    return true;
  };
  // `typed` : une lettre vient d'être tapée (effacer ne complète pas).
  const show = (typed) => {
    const [a, b, t] = current();
    if (t.length < 2) return close();
    items = starting(t);
    if (typed && t.length >= 4 && items.length === 1 && items[0] !== t && input.selectionStart === b) {
      input.value = input.value.slice(0, a) + items[0] + input.value.slice(b);
      input.setSelectionRange(a + t.length, a + items[0].length);
      return close();
    }
    if (!items.length || (items.length === 1 && items[0] === t)) return close();
    list.textContent = "";
    items.forEach((w, j) => {
      const d = el("div", w);
      d.addEventListener("mousedown", (ev) => { ev.preventDefault(); pick(w); });
      if (j === on) d.className = "on";
      list.appendChild(d);
    });
    list.hidden = false;
  };
  input.addEventListener("input", (ev) => {
    on = -1;
    const typed = !/^delete/.test(ev.inputType || "");
    // Clavier de téléphone (mot en composition) : la liste, sans surlignage.
    if (!typed || !spaced()) show(typed && !ev.isComposing);
    check();
  });
  input.addEventListener("blur", () => { close(); check(); });
  input.addEventListener("keydown", (ev) => {
    if (ev.key === "Tab" && ev.shiftKey) return;
    if (list.hidden) {
      if (ev.key === "Enter" && !multi && next && input.value.trim()) {
        ev.preventDefault();
        next.focus();
      }
      return;
    }
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      on = (on + (ev.key === "ArrowDown" ? 1 : items.length - 1)) % items.length;
      show();
      const x = list.children[on];
      if (x) x.scrollIntoView({ block: "nearest" });
    } else if ((ev.key === "Enter" || ev.key === "Tab") && items.length) {
      ev.preventDefault();
      pick(items[on >= 0 ? on : 0]);
    } else if (ev.key === "Escape") {
      close();
    }
  });
  wrap.append(input, list);
  return wrap;
}

// Preuve de la phrase : grille de la phrase (4 colonnes, 6 × 4 pour 24 mots),
// seules les cases demandées sont ouvertes. Rend { grille, champs }.
function proofGrid(positions, count) {
  const g = el("div", undefined, "proof-grid");
  const fields = {};
  const inputs = [];
  for (let n = 1; n <= count; n++) {
    const open = positions.includes(n);
    const cell = el("div", undefined, "proof-cell" + (open ? "" : " closed"));
    cell.appendChild(el("span", n + ".", "num"));
    if (open) {
      const i = el("input");
      i.name = "mot " + n;
      i.title = T("label.proof_word", { n: n });
      inputs.push(i);
      fields[i.name] = i;
      cell.appendChild(i);
    } else {
      cell.appendChild(el("span", "•••", "word"));
    }
    g.appendChild(cell);
  }
  // Complétion ; la case suivante est la prochaine ouverte.
  inputs.forEach((i, j) => {
    const cell = i.parentNode;
    cell.appendChild(bip39Complete(i, false, inputs[j + 1]));
  });
  return { grid: g, fields };
}

// Texte collé dans la case `at` d'une grille de `count` mots : ses mots (sans
// les numéros ni la ponctuation) et la première case à remplir. La phrase
// entière remplit toute la grille. `null` : un seul mot, collage ordinaire.
// `extra` : mots en trop.
function spreadWords(text, at, count) {
  const words = text.toLowerCase().match(/[a-z]+/g) || [];
  if (words.length < 2) return null;
  const from = words.length === count ? 0 : at;
  const extra = from + words.length - count;
  return extra > 0 ? { from, words, extra } : { from, words };
}

// Première case oubliée, ou -1. `short` : nombre de mots d'une phrase plus
// courte, acceptée si elle remplit les premières cases.
function firstHole(values, short) {
  const hole = values.findIndex((v) => !v.trim());
  return short && hole === short && values.slice(hole).every((v) => !v.trim()) ? -1 : hole;
}

// Phrase entière, une case par mot, dans la même grille : champ caché `name`,
// dont la valeur est la suite des mots, et ses cases (`cells`). `paste` : la
// phrase peut être collée ; `short` : nombre de mots d'une phrase plus courte
// acceptée (phrase à reprendre).
function wordsField(name, count, paste, short) {
  const { grid, fields } = proofGrid(Array.from({ length: count }, (_, i) => i + 1), count);
  const input = el("input");
  input.type = "hidden";
  input.name = name;
  input.cells = Object.values(fields);
  input.hole = () => input.cells[firstHole(input.cells.map((c) => c.value), short)];
  Object.defineProperty(input, "value", { get: () => input.cells.map((c) => c.value.trim()).filter(Boolean).join(" ") });
  if (paste) input.cells.forEach((cell, at) => cell.addEventListener("paste", (ev) => {
    const r = spreadWords(ev.clipboardData.getData("text"), at, count);
    if (!r) return;
    ev.preventDefault();
    if (r.extra) return toast(T("label.paste_too_long", { n: r.words.length, max: count - r.from }), "error");
    r.words.forEach((w, i) => (input.cells[r.from + i].fill || ((x) => (input.cells[r.from + i].value = x)))(w));
    (input.cells.find((c) => c.classList.contains("bad")) || input.hole() || input.cells[count - 1]).focus();
  }));
  return { grid, input };
}

// QR code : SVG fourni par le moteur, affiché comme image (jamais inséré).
// Objet imbriqué : sous-tableau.
// Barre de progression : `{ "_barre": pourcentage, "texte": détail }`.
function progressNode(v) {
  const box = el("div", undefined, "progress-box");
  const p = el("progress");
  p.max = 100;
  p.value = Math.max(0, Math.min(100, Number(v["_barre"]) || 0));
  p.style.width = "100%";
  p.style.height = "1.1em";
  box.appendChild(p);
  box.appendChild(el("div", (Math.round(p.value * 10) / 10) + " %" + (v["texte"] ? " — " + v["texte"] : ""), "muted"));
  return box;
}

// QR code animé : les images défilent, 4 par seconde. L'image montrée dépend
// de l'heure : la page peut se redessiner sans le faire recommencer.
function animatedQr(svgs) {
  const box = el("div", undefined, "qr-loop");
  const images = svgs.map((s) => {
    const i = box.appendChild(el("img", undefined, "qr large"));
    i.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(s);
    i.alt = "QR code";
    return i;
  });
  const show = () => images.forEach((i, j) => i.classList.toggle("on", j === Math.floor(Date.now() / 250) % images.length));
  show();
  const timer = setInterval(() => (box.isConnected ? show() : clearInterval(timer)), 125);
  return box;
}

function valueNode(v, k) {
  if (v !== null && typeof v === "object" && Array.isArray(v["_qr"])) return animatedQr(v["_qr"]);
  if (v !== null && typeof v === "object" && !Array.isArray(v) && "_barre" in v) return progressNode(v);
  // `{ "_texte": …, "_badge": … }` : texte suivi d'un badge (ex. « Cet appareil »).
  if (v !== null && typeof v === "object" && !Array.isArray(v) && "_badge" in v) {
    const s = el("span", v["_texte"] || "");
    s.appendChild(el("span", v["_badge"], "badge"));
    return s;
  }
  if (/24 mots|phrase d'annonce/.test(k || "") && typeof v === "string" && v.trim().split(/\s+/).length === 24) return wordGrid(v);
  if (v !== null && typeof v === "object" && !(Array.isArray(v) && v.every((x) => x === null || typeof x !== "object"))) {
    return render(v);
  }
  if (typeof v === "string" && /^\s*(<\?xml[^>]*>\s*)?<svg[\s>]/.test(v)) {
    const i = el("img", undefined, "qr");
    i.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(v);
    i.alt = "QR code";
    return i;
  }
  if (copyable(k, v)) {
    const s = el("span", undefined, "copyable");
    s.appendChild(el("span", v, "code"));
    s.appendChild(copyButton(v));
    return s;
  }
  return document.createTextNode(fmt(k, v));
}

// Identifiants, clés, sels, empreintes… : difficiles à recopier à la main.
const COPY_KEY = /^(identifiant|clé|sel|empreinte|racine|peer_id|node_id|user_id|hash|adresse du nœud|adresse à saisir dans S3m|mon identifiant|nœud de remplacement|clé publique|clé d'annonce)/i;
function copyable(k, v) {
  // Phrase envoyée sous forme de clé (`⟦…⟧`, ex. « 0 sur 8 ») : rien à copier.
  if (typeof v === "string" && v.includes("⟦")) return false;
  if (typeof v !== "string" || v.length < 12 || v.includes("…") || /\s/.test(v.trim())) return false;
  return COPY_KEY.test(k || "") || /^[0-9a-f]{32,}$/i.test(v) || /^12D3Koo/.test(v) || /^(S3MS2:|S3MC1:|s3m:\/\/)/.test(v);
}

function copyButton(text) {
  const b = el("button", "", "copy-btn");
  b.type = "button";
  b.title = "Copier";
  b.setAttribute("aria-label", "Copier");
  b.innerHTML = '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M9 4h9a2 2 0 0 1 2 2v11M6 8h9a1 1 0 0 1 1 1v11a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V9a1 1 0 0 1 1-1z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/></svg>';
  b.addEventListener("click", async (ev) => {
    ev.stopPropagation();
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const t = el("textarea");
      t.value = text;
      document.body.appendChild(t);
      t.select();
      document.execCommand("copy");
      t.remove();
    }
    b.title = "Copié !";
    b.classList.add("done");
    setTimeout(() => {
      b.title = "Copier";
      b.classList.remove("done");
    }, 1500);
    toast("Copié dans le presse-papiers", "ok");
  });
  return b;
}

// Confirmation dans une vraie fenêtre (remplace window.confirm).
function askConfirm(text, okLabel, title) {
  return new Promise((resolve) => {
    const { d, close, foot, show } = modal(title || "Confirmer");
    d.classList.add("confirm");
    d.appendChild(el("p", text));
    const no = el("button", "Annuler", "secondary cancel");
    no.type = "button";
    const yes = el("button", okLabel || "Confirmer", /supprim|retir|purg|oubli|effac|révoqu/i.test(text) ? "danger" : "");
    yes.type = "button";
    let done = false;
    const end = (v) => {
      if (done) return;
      done = true;
      close();
      resolve(v);
    };
    no.addEventListener("click", () => end(false));
    yes.addEventListener("click", () => end(true));
    d.addEventListener("close", () => end(false));
    foot.prepend(no, yes);
    show();
    yes.focus();
  });
}

// Preuve de la phrase dans une fenêtre : grille des mots, seules les cases
// demandées ouvertes. Rend { "mot N": saisie } ou null (annulé).
// La grille demande d'autres mots à chaque ouverture : le moteur les tire.
let proofPending = false;
async function askProof(a) {
  if (proofPending) return null;
  proofPending = true;
  try {
    const asked = (await callAction("phrase_challenge", {}))["données"];
    return await proofDialog(a, asked["positions"], asked["mots"]);
  } catch (e) {
    toast(e instanceof TypeError ? "Connexion au moteur impossible" : e.message, "error");
    refresh();
    return null;
  } finally {
    proofPending = false;
  }
}

function proofDialog(a, positions, count) {
  return new Promise((resolve) => {
    const { d, close, foot, show } = modal(a["libellé"] || "Preuve de la phrase");
    d.classList.add("proof");
    const f = el("form");
    f.id = "proof-form";
    f.appendChild(el("p", T("label.proof_help"), "form-text"));
    const proof = proofGrid(positions, count);
    f.appendChild(proof.grid);
    const no = el("button", "Annuler", "secondary cancel");
    no.type = "button";
    const yes = el("button", "Valider");
    yes.type = "submit";
    yes.setAttribute("form", f.id);
    foot.prepend(no, yes);
    d.appendChild(f);
    let done = false;
    const end = (v) => {
      if (done) return;
      done = true;
      close();
      resolve(v);
    };
    const fields = Object.values(proof.fields);
    no.addEventListener("click", () => end(null));
    d.addEventListener("close", () => end(null));
    f.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const empty = fields.find((i) => !i.value.trim());
      if (empty) return empty.focus();
      const v = {};
      Object.entries(proof.fields).forEach(([n, i]) => (v[n] = i.value.trim()));
      end(v);
    });
    show();
    if (fields[0]) fields[0].focus();
  });
}

// ------------------------------------------------------- clés de sécurité
// WebAuthn (`securite.mfa`) : le Nœud donne le défi et vérifie la réponse ;
// la page ne fait que la demander à la clé.

const fromB64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const toHex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");
const credentialList = (ids) => ids.map((id) => ({ type: "public-key", id: fromB64(id) }));
// Un peu moins que la validité du défi (2 min).
const KEY_TIMEOUT = 110000;

// Présente un défi à une clé : `ask(défi)` appelle le navigateur. Rend sa
// réponse, ou null après avoir expliqué l'échec.
async function withSecurityKey(nom, body, button, ask) {
  if (!window.PublicKeyCredential || !navigator.credentials) {
    toast("Ce navigateur ne prend pas en charge les clés de sécurité : utilisez un code, ou un autre navigateur.", "error");
    return null;
  }
  if (button) button.disabled = true;
  let hint = () => {};
  try {
    const c = (await callAction(nom, body))["données"];
    hint = toast("Touchez votre clé de sécurité, ou suivez la demande de votre ordinateur…", "ok");
    return await ask(c);
  } catch (e) {
    if (e instanceof DOMException) {
      toast(e.name === "InvalidStateError" ? "Cette clé de sécurité est déjà enregistrée." : "Clé de sécurité non présentée : demande annulée ou expirée.", "error");
    } else {
      toast(e instanceof TypeError ? "Connexion au moteur impossible" : e.message, "error");
    }
    refresh();
    return null;
  } finally {
    hint();
    if (button) button.disabled = false;
  }
}

// Réponse d'une clé enregistrée, pour l'action `nom` et ses valeurs.
const askKey = (nom, valeurs, button) =>
  withSecurityKey("mfa_challenge", { action: nom, valeurs }, button, async (c) => {
    const r = await navigator.credentials.get({
      publicKey: {
        challenge: fromB64(c.challenge), rpId: "localhost", timeout: KEY_TIMEOUT,
        userVerification: "preferred", allowCredentials: credentialList(c.credentials),
      },
    });
    return {
      nonce: c.nonce, credential_id: toHex(r.rawId), authenticator_data: toHex(r.response.authenticatorData),
      client_data_json: toHex(r.response.clientDataJSON), signature: toHex(r.response.signature),
    };
  });

// Nouvelle clé : ce que le moteur doit vérifier et enregistrer.
const registerKey = (body, button) =>
  withSecurityKey("key_challenge", body, button, async (c) => {
    const name = body["nom de la clé"];
    const r = await navigator.credentials.create({
      publicKey: {
        challenge: fromB64(c.challenge), rp: { id: "localhost", name: "S3m" },
        user: { id: crypto.getRandomValues(new Uint8Array(32)), name, displayName: name },
        // ES256, EdDSA, RS256.
        pubKeyCredParams: [-7, -8, -257].map((alg) => ({ type: "public-key", alg })),
        excludeCredentials: credentialList(c.credentials), timeout: KEY_TIMEOUT, attestation: "none",
        authenticatorSelection: { residentKey: "discouraged", userVerification: "preferred" },
      },
    });
    return { nonce: c.nonce, attestation_object: toHex(r.response.attestationObject), client_data_json: toHex(r.response.clientDataJSON) };
  });

// `mfa` : { key, only } — une clé de sécurité peut remplacer le code
// (second bouton), ou est exigée (`only` : le bouton de l'action la demande).
function keyButton(a, cls) {
  const m = a["mfa"];
  if (!m || !m.key || m.only) return null;
  const b = el("button", "Utiliser une clé de sécurité", cls);
  b.title = "Autorise cette action avec une clé déjà enregistrée, à la place d'un code 2FA";
  b.type = "button";
  // Aucune clé utilisable : le bouton dit pourquoi et mène à l'ajout, au lieu
  // d'envoyer l'action.
  if (m["absente"]) {
    b.addEventListener("click", (ev) => {
      ev.stopImmediatePropagation();
      toast(m["absente"], "error");
      const to = (!expert && m["page simple"]) || m["page"];
      if (!to) return;
      document.querySelectorAll("dialog[open]").forEach((d) => d.close());
      go(to, { section: m["montrer"] });
    });
  }
  return b;
}

// `formats` : { champ: { regexp, erreur, vide } } — saisie contrôlée avant
// l'envoi (ex. code 2FA : une saisie qui n'en est pas un ne doit pas coûter
// un essai). Signale le premier champ refusé ; vrai si tout convient.
function checkFormats(formats, inputs) {
  const bad = inputs.find((i) => {
    const f = (formats || {})[i.name];
    const t = i.value.trim();
    return f && !i.disabled && !(t === "" && f["vide"]) && !new RegExp(f["regexp"]).test(t);
  });
  if (!bad) return true;
  toast(formats[bad.name]["erreur"], "error");
  bad.focus();
  return false;
}

function rowActions(list) {
  const td = el("td", undefined, "row-actions" + ((list || []).length > 3 ? " many" : ""));
  for (const a of list || []) {
    // `champs` : zones de saisie dans la ligne, envoyées avec `fixes` et `valeurs`.
    const inputs = (a["panneau"] ? [] : a["champs"] || []).map((name) => {
      const i = el("input", undefined, "row-input");
      i.name = name;
      i.autocomplete = "off";
      i.placeholder = lab(name).text;
      i.title = lab(name).tip || lab(name).text;
      td.appendChild(i);
      return i;
    });
    const b = el("button", a["libellé"], "small" + (a["style"] ? " " + a["style"] : ""));
    b.type = "button";
    // `infobulle` : effet du bouton, au survol.
    if (a["infobulle"]) b.title = a["infobulle"];
    // `panneau` : le bouton ouvre un panneau (formulaires) ; `confirmer` :
    // confirmation avant l'envoi.
    const send = async (ev, key) => {
      ev.stopPropagation();
      if (a["panneau"]) return openPanel(a["panneau"]);
      if (!checkFormats(a["formats"], inputs.filter((i) => !key || i.name !== "code 2FA"))) return;
      if (a["confirmer"] && !(await askConfirm(a["confirmer"]))) return;
      const v = Object.assign({}, a["fixes"] || {}, a["valeurs"] || {});
      inputs.forEach((i) => (v[i.name] = i.value));
      if (a["preuve_phrase"]) {
        const words = await askProof(a);
        if (!words) return;
        Object.assign(v, words);
      }
      if (key) {
        delete v["code 2FA"];
        v["assertion"] = await askKey(a["nom"], v, b);
        if (!v["assertion"]) return;
      }
      runAction(a["nom"], v, b, a["libellé"]);
    };
    b.addEventListener("click", (ev) => send(ev, Boolean(a["mfa"] && a["mfa"].only)));
    td.appendChild(b);
    const k = keyButton(a, "small secondary");
    if (k) {
      k.addEventListener("click", (ev) => send(ev, true));
      td.appendChild(k);
    }
  }
  return td;
}

// Tableaux : filtre, tri, 10 / 50 / 100 lignes par page (ou un nombre
// saisi), export CSV (séparateur « ; », Excel). Une ligne qui porte
// `_ouvrir` s'ouvre dans un panneau au clic.
const PAGE_SIZES = [10, 50, 100];
const tableState = {};
const HIDDEN_COLS = new Set(["_actions", "_ouvrir", "_gras", "_explorer"]);
// `_explorer` : dossier ouvert dans l'Explorateur au clic sur la ligne.
// Import en cours dans ce cadre (Explorateur) ?
function frameImporting(f) {
  try {
    return !!(f && f.contentWindow && f.contentWindow.s3mImporting && f.contentWindow.s3mImporting());
  } catch (_) {
    return false;
  }
}

function openExplorer(path) {
  try {
    sessionStorage.setItem("s3m-explorer", path);
  } catch (e) {
    /* sans effet */
  }
  const f = document.getElementById("frame");
  // Import en cours : le cadre reste (l'envoi s'arrêterait), le dossier
  // demandé n'est pas ouvert.
  if (f && !frameImporting(f)) f.remove();
  go("explorateur");
}

// Un texte venu d'un autre (nom, message) n'est jamais lu comme une formule par
// un tableur ; un nombre reste un nombre.
function csvCell(s) {
  const t = String(s);
  const formula = /^[=+\-@\t\r]/.test(t) && !/^[+-]?[\d\s.,]+$/.test(t);
  return '"' + (formula ? "'" : "") + t.replace(/"/g, '""') + '"';
}

function csvOf(cols, rows) {
  const q = csvCell;
  return [cols.map((c) => q(lab(c).text)).join(";"), ...rows.map((o) => cols.map((c) => q(fmt(c, o[c]))).join(";"))].join("\r\n");
}

function download(name, text) {
  const a = el("a");
  a.href = URL.createObjectURL(new Blob(["﻿" + text], { type: "text/csv;charset=utf-8" }));
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// Date et heure d'un filtre : saisie jj/mm/aaaa hh:mm (dd/mm/yyyy hors
// français) et calendrier du navigateur ; valeur au format `datetime-local`.
function dateTimeField(value, onChange) {
  const box = el("span", undefined, "date-field");
  const i = el("input", undefined, "table-filter date-text");
  i.type = "text";
  i.placeholder = T("label.date_placeholder");
  const pick = el("input", undefined, "date-picker");
  pick.type = "datetime-local";
  pick.tabIndex = -1;
  pick.setAttribute("aria-hidden", "true");
  const two = (n) => String(n).padStart(2, "0");
  const put = (v) => {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(v || "");
    i.value = m ? `${m[3]}/${m[2]}/${m[1]} ${m[4]}:${m[5]}` : "";
    pick.value = v || "";
    i.classList.remove("invalid");
    i.title = "";
  };
  put(value);
  const b = el("button", "📅", "small secondary date-button");
  b.type = "button";
  b.title = T("label.pick_a_date");
  b.addEventListener("click", () => {
    try {
      pick.showPicker();
    } catch (_) {
      pick.focus();
    }
  });
  pick.addEventListener("change", () => {
    put(pick.value);
    onChange(pick.value);
  });
  i.addEventListener("change", () => {
    const t = i.value.trim();
    if (!t) {
      put("");
      return onChange("");
    }
    const m = /^(\d{1,2})\/(\d{1,2})\/(\d{4})(?:[ T]+(\d{1,2})(?::(\d{2}))?)?$/.exec(t);
    const d = m && new Date(+m[3], +m[2] - 1, +m[1], +(m[4] || 0), +(m[5] || 0));
    if (!d || d.getDate() !== +m[1] || d.getMonth() !== +m[2] - 1 || +(m[4] || 0) > 23 || +(m[5] || 0) > 59) {
      i.classList.add("invalid");
      i.title = T("label.unrecognized_date");
      return;
    }
    const v = `${m[3]}-${two(m[2])}-${two(m[1])}T${two(m[4] || 0)}:${two(m[5] || 0)}`;
    put(v);
    onChange(v);
  });
  box.append(i, b, pick);
  return { box, input: i };
}

function render(value, key) {
  if (Array.isArray(value)) {
    if (value.length === 0) return el("p", "Aucun", "empty");
    if (typeof value[0] !== "object" || value[0] === null) {
      const ul = el("ul");
      value.forEach((v) => ul.appendChild(el("li", cell(v))));
      return ul;
    }
    const cols = [...new Set(value.flatMap((o) => Object.keys(o)))].filter((c) => !HIDDEN_COLS.has(c) && !c.startsWith("_"));
    const withActions = value.some((o) => o["_actions"]);
    const box = el("div", undefined, "table-box");
    const t = el("table");
    const head = t.createTHead().insertRow();
    const body = t.createTBody();
    // Tri et page conservés d'un rafraîchissement à l'autre (par section).
    const fresh = () => ({ sortCol: null, asc: true, page: 0, size: 10, filter: "", from: "", to: "" });
    const st = key ? (tableState[key] = tableState[key] || fresh()) : fresh();
    const foot = el("div", undefined, "table-foot");
    // Barre d'outils : filtre et nombre de lignes par page.
    const tools = el("div", undefined, "table-tools");
    if (value.length > 5) {
      const q = el("input", undefined, "table-filter");
      q.type = "search";
      q.placeholder = "Filtrer…";
      q.value = st.filter;
      q.dataset.filterKey = key || "";
      q.addEventListener("input", () => { st.filter = q.value; st.page = 0; fill(); });
      tools.appendChild(q);
    }
    // Colonne `date` (journaux) : filtre par période, début et fin.
    if (cols.includes("date") && value.length > 5) {
      const range = (label, prop) => {
        const l = el("label", undefined, "date-filter");
        l.appendChild(el("span", label));
        const { box, input } = dateTimeField(st[prop] || "", (v) => { st[prop] = v; st.page = 0; fill(); });
        input.dataset.filterKey = (key || "") + ":" + prop;
        l.appendChild(box);
        tools.appendChild(l);
      };
      range("Du", "from");
      range("au", "to");
    }
    if (value.length > PAGE_SIZES[0]) {
      const sizeBox = el("label", undefined, "page-size");
      sizeBox.appendChild(el("span", "Lignes par page"));
      const sel = el("select");
      [...PAGE_SIZES, "autre"].forEach((n) => {
        const o = el("option", n === "autre" ? "Autre…" : String(n));
        o.value = String(n);
        sel.appendChild(o);
      });
      sel.value = PAGE_SIZES.includes(st.size) ? String(st.size) : "autre";
      const other = el("input", undefined, "page-size-other");
      other.type = "number";
      other.min = "1";
      other.value = String(st.size);
      other.hidden = sel.value !== "autre";
      sel.addEventListener("change", () => {
        other.hidden = sel.value !== "autre";
        if (sel.value !== "autre") { st.size = Number(sel.value); st.page = 0; fill(); } else other.focus();
      });
      other.addEventListener("change", () => {
        const n = Math.max(1, Math.floor(Number(other.value) || 10));
        st.size = n; st.page = 0; fill();
      });
      sizeBox.append(sel, other);
      tools.appendChild(sizeBox);
    }
    const matches = (o) => {
      const t = typeof o["date"] === "number" ? o["date"] * 1000 : null;
      if (st.from && (t === null || t < new Date(st.from).getTime())) return false;
      if (st.to && (t === null || t > new Date(st.to).getTime() + 59999)) return false;
      const f = st.filter.trim().toLowerCase();
      return !f || cols.some((c) => fmt(c, o[c]).toLowerCase().includes(f));
    };
    const sorted = () =>
      st.sortCol === null
        ? value.filter(matches)
        : value.filter(matches).sort((a, b) => {
            const x = a[st.sortCol], y = b[st.sortCol];
            const r = typeof x === "number" && typeof y === "number" ? x - y : cell(x).localeCompare(cell(y), "fr", { numeric: true });
            return st.asc ? r : -r;
          });
    const fill = () => {
      body.replaceChildren();
      const rows = sorted();
      const size = st.size || 10;
      const pages = Math.max(1, Math.ceil(rows.length / size));
      st.page = Math.min(st.page, pages - 1);
      if (!rows.length) {
        const r = body.insertRow();
        const c = el("td", st.filter ? "Aucune ligne ne correspond au filtre" : "Aucun", "empty");
        c.colSpan = cols.length + (withActions ? 1 : 0);
        r.appendChild(c);
      }
      rows.slice(st.page * size, (st.page + 1) * size).forEach((o) => {
        const r = body.insertRow();
        // `_gras` : ligne mise en évidence (ex. message non lu).
        if (o["_gras"]) r.classList.add("unread");
        // `_gris` : ligne qui n'est plus en service (ex. clé révoquée).
        if (o["_gris"]) r.classList.add("off");
        if (o["_explorer"] && !o["_ouvrir"]) {
          r.classList.add("clickable");
          r.tabIndex = 0;
          r.title = "Ouvrir dans l'Explorateur";
          const open = (e) => { if (!e.target.closest("button, input")) openExplorer(o["_explorer"]); };
          r.addEventListener("click", open);
          r.addEventListener("keydown", (e) => { if (e.key === "Enter") openExplorer(o["_explorer"]); });
        }
        if (o["_ouvrir"]) {
          r.classList.add("clickable");
          r.tabIndex = 0;
          r.title = "Ouvrir";
          const open = () => openPanel(o["_ouvrir"]);
          r.addEventListener("click", open);
          r.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
        }
        cols.forEach((c) => {
          const text = fmt(c, o[c]);
          // Valeur longue (chemin, identifiant) : largeur minimale lisible.
          // Mesurée sur le texte affiché : les moteurs envoient une clé
          // (`⟦wait.step⟧`), souvent bien plus courte que sa phrase.
          const size = (window.s3mT ? window.s3mT(text) : text).length;
          const td = el("td", undefined, size > 40 ? "long" : size <= 16 ? "short" : undefined);
          // Badge ou code à copier : rendu riche ; sinon texte.
          const v = o[c];
          if ((v !== null && typeof v === "object" && "_badge" in v) || copyable(c, v)) td.appendChild(valueNode(v, c));
          else td.textContent = text;
          // État, droits ou date : coupé entre les mots, jamais au milieu.
          if (["état", "droits", "clés autorisées"].includes(c) || (typeof v === "number" && isUnixTime(v))) td.classList.add("words");
          // Journal : toujours en anglais, jamais traduit.
          if (c === "événement" || c === "source") td.translate = false;
          // Nom exigé tel quel par les logiciels S3 : ni majuscule, ni traduction.
          if (c === "bucket") {
            td.translate = false;
            td.textContent = String(v);
          }
          r.appendChild(td);
        });
        if (withActions) r.appendChild(rowActions(o["_actions"]));
      });
      foot.replaceChildren();
      if (pages > 1) {
        const prev = el("button", "‹ Précédent", "small");
        const next = el("button", "Suivant ›", "small");
        prev.disabled = st.page === 0;
        next.disabled = st.page >= pages - 1;
        prev.addEventListener("click", () => { st.page--; fill(); });
        next.addEventListener("click", () => { st.page++; fill(); });
        foot.append(prev, el("span", T("table.page_rows", { page: st.page + 1, pages: pages, n: NUM(rows.length) }), "muted"), next);
      } else if (rows.length) {
        foot.append(el("span", T(rows.length > 1 ? "table.rows" : "table.row", { n: NUM(rows.length) }), "muted"));
      }
      if (key) {
        const csv = el("button", "Exporter en CSV", "small");
        csv.addEventListener("click", () => download(key + ".csv", csvOf(cols, sorted())));
        foot.append(csv);
      }
    };
    // En-tête : libellé, flèche de tri, infobulle (explication puis « cliquer pour trier »).
    const headText = (h) => {
      const c = h.dataset.col;
      h.textContent = lab(c).text + (st.sortCol === c ? (st.asc ? " ▲" : " ▼") : "");
      if (lab(c).tip) h.appendChild(el("span", " ⓘ", "tip"));
    };
    cols.forEach((c) => {
      const th = el("th");
      th.title = (lab(c).tip ? lab(c).tip + "\n" : "") + "Cliquer pour trier";
      th.style.cursor = "pointer";
      th.dataset.col = c;
      headText(th);
      th.addEventListener("click", () => {
        st.asc = st.sortCol === c ? !st.asc : true;
        st.sortCol = c;
        head.querySelectorAll("th[data-col]").forEach(headText);
        fill();
      });
      head.appendChild(th);
    });
    if (withActions) head.appendChild(el("th", ""));
    fill();
    if (tools.childNodes.length) box.append(tools);
    box.append(t, foot);
    return box;
  }
  if (value !== null && typeof value === "object" && ("_contenu" in value || "_formulaires" in value)) {
    // (`_repliable` : traité par la section.)
    const box = el("div", undefined, "section-body");
    if (value["_contenu"] !== undefined) box.appendChild(render(value["_contenu"], key));
    if (value["_note"]) box.appendChild(el("p", value["_note"], "muted kv-note"));
    // Formulaires réduits à un bouton (sans titre ni texte) : côte à côte.
    let row = null;
    (value["_formulaires"] || []).forEach((a) => {
      const lone = !a["titre"] && !a["texte"] && (a["panneau"] || a["fichier"] || !(a["champs"] || []).length);
      if (!lone) {
        row = null;
        return box.appendChild(cachedForm(a));
      }
      if (!row) {
        row = el("div", undefined, "form-buttons");
        box.appendChild(row);
      }
      row.appendChild(cachedForm(a));
    });
    return box;
  }
  if (value !== null && typeof value === "object") {
    // `_note` : texte d'aide sous le tableau ; `_détails` : bouton qui
    // ouvre un panneau (ex. tableau complet derrière un agrégat).
    const t = el("table", undefined, "kv");
    Object.entries(value)
      .filter(([k]) => !k.startsWith("_"))
      .forEach(([k, v]) => {
        const r = t.insertRow();
        r.dataset.k = k;
        if (v !== null && typeof v === "object") r.dataset.complex = "1";
        r.appendChild(labelEl("th", k));
        const td = el("td");
        td.appendChild(valueNode(v, k));
        // `_liens` : { ligne: { page, section } } — valeur réglée dans un
        // autre écran : lien qui le nomme (pas un « Modifier » sur place).
        const link = (value["_liens"] || {})[k];
        if (link) td.appendChild(screenLink(link));
        r.appendChild(td);
      });
    if (!value["_note"] && !value["_détails"]) return t;
    const box = el("div", undefined, "kv-box");
    box.appendChild(t);
    if (value["_note"]) box.appendChild(el("p", value["_note"], "muted kv-note"));
    if (value["_détails"]) {
      const p = value["_détails"];
      const b = el("button", p["libellé"] || "Détails", "secondary small");
      b.type = "button";
      b.addEventListener("click", () => openPanel(p));
      box.appendChild(b);
    }
    return box;
  }
  return el("p", cell(value));
}

// Formulaire : champs texte, nombre ou case à cocher, valeurs pré-remplies.
// `fixes` : valeurs envoyées sans champ visible (ligne éditée) ; `done` :
// appelé après succès (fermeture du panneau).
// Date d'un lancement et temps écoulé, tenu à jour chaque seconde tant que
// l'élément est affiché.
function sinceNode(at) {
  const n = el("span");
  const draw = () => {
    const s = Math.max(0, Math.floor(Date.now() / 1000) - at);
    const t = s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)} min ${s % 60} s` : `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
    n.textContent = " — " + T("msg.started_since", { 0: new Date(at * 1000).toLocaleString(window.s3mLang || "fr"), 1: t });
  };
  draw();
  const timer = setInterval(() => (n.isConnected ? draw() : clearInterval(timer)), 1000);
  return n;
}

// Grille de choix : une ligne par élément, une colonne par valeur. Rend un
// champ caché par ligne, envoyé comme les autres.
function choiceGrid(f, g) {
  const t = el("table", undefined, "choice-grid");
  const top = t.createTHead().insertRow();
  top.appendChild(el("th", cap(g["entête"])));
  g["options"].forEach(([, label]) => top.appendChild(el("th", label)));
  const body = t.createTBody();
  const group = "g" + Math.random().toString(36).slice(2);
  const inputs = g["lignes"].map((l, n) => {
    const i = el("input");
    i.type = "hidden";
    i.name = g["champs"][n];
    i.value = g["valeurs"][i.name];
    const r = body.insertRow();
    const th = el("th");
    th.scope = "row";
    // Nom exigé tel quel ; sans nom, le détail est un libellé.
    if (l["nom"]) {
      const name = el("span", l["nom"], "grid-name");
      const detail = el("span", l["détail"], "muted");
      name.translate = detail.translate = false;
      th.append(name, detail);
    } else {
      th.appendChild(el("span", l["détail"], "grid-name"));
      r.className = "grid-default";
    }
    r.appendChild(th);
    g["options"].forEach(([v, label]) => {
      const td = r.insertCell();
      const hit = el("label");
      hit.title = label;
      const x = el("input");
      x.type = "radio";
      x.name = group + n;
      x.checked = v === i.value;
      x.setAttribute("aria-label", (l["nom"] || l["détail"]) + " : " + label);
      x.addEventListener("change", () => (i.value = v));
      hit.appendChild(x);
      td.appendChild(hit);
    });
    f.appendChild(i);
    return i;
  });
  if (g["texte"]) f.appendChild(el("p", g["texte"], "form-text"));
  f.appendChild(t);
  return inputs;
}

// Portée de l'API S3 : schéma du PC à Internet (`protocols.api-s3#portee`).
const SCOPE_ICONS = {
  ordinateur: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M9 20h6M12 16v4"/>',
  reseau: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="2.5" y="16" width="6" height="5" rx="1"/><rect x="15.5" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M5.5 16v-4h13v4"/>',
  box: '<rect x="3" y="12" width="18" height="7" rx="1.5"/><path d="M7 15.5h.01M10.5 15.5h.01M17 12V7M14.5 6a3.5 3.5 0 0 1 5 0"/>',
  internet: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
};
const SCOPES = [
  ["ordinateur", "Ce PC", "Vos logiciels ici"],
  ["reseau", "Réseau local", "Autres PC, NAS…"],
  ["internet", "Internet", "Partout ailleurs"],
];
const SCOPE_CONFIRM = {
  reseau: "Ouvrir l'API S3 au réseau local ? Les appareils de ce réseau pourront s'y présenter ; seule une clé d'accès ouvre vos fichiers. Les échanges sont chiffrés (HTTPS).",
  internet: "Ouvrir l'API S3 à Internet ? Une fois la box réglée, toute machine du monde pourra s'y présenter, et une clé d'accès volée ouvrira vos buckets depuis n'importe où. Les échanges sont chiffrés (HTTPS).",
};
function scopeForm(a, done) {
  const s = Object.assign({}, a["portée"], a["portée"]["valeurs"]);
  const f = el("form", undefined, "form scope");
  f.appendChild(el("h3", "Qui peut se connecter ?"));
  const map = el("div", undefined, "scope-map");
  map.setAttribute("role", "radiogroup");
  map.setAttribute("aria-label", "Qui peut se connecter ?");
  const icon = (k) => {
    const x = el("span", undefined, "scope-icon");
    x.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${SCOPE_ICONS[k]}</svg>`;
    return x;
  };
  const steps = [];
  const group = "p" + Math.random().toString(36).slice(2);
  const add = (node, level) => {
    steps.push([node, level]);
    map.appendChild(node);
  };
  const boxState = el("span", "", "muted");
  const radios = SCOPES.map(([v, title, detail], n) => {
    if (n) add(el("span", undefined, "scope-link"), n);
    if (v === "internet") {
      const box = el("div", undefined, "scope-zone scope-box");
      box.append(icon("box"), el("strong", "Votre box"), boxState);
      add(box, n);
      add(el("span", undefined, "scope-link"), n);
    }
    const l = el("label", undefined, "scope-zone");
    const x = el("input");
    x.type = "radio";
    x.name = group;
    x.value = v;
    x.checked = v === s["portée"];
    l.append(x, icon(v), el("strong", title), el("span", detail, "muted"));
    add(l, n);
    x.addEventListener("change", show);
    return x;
  });
  const text = el("div", undefined, "scope-text");
  const address = el("input");
  address.value = s["adresse publique"] || "";
  address.placeholder = "maison.exemple.fr";
  address.autocomplete = "off";
  address.addEventListener("input", ready);
  const b = el("button", "Appliquer");
  b.type = "submit";
  f.append(map, text, b);
  const chosen = () => radios.find((x) => x.checked).value;
  function ready() {
    const v = chosen();
    b.disabled = v === s["portée"] && (v !== "internet" || address.value.trim() === (s["adresse publique"] || ""));
  }
  function show() {
    const v = chosen(), level = SCOPES.findIndex((x) => x[0] === v);
    steps.forEach(([node, n]) => node.classList.toggle("open", n <= level));
    boxState.textContent = v === "internet" ? "Port à rediriger" : "Ne laisse rien entrer";
    const list = (tag, items) => {
      const o = el(tag);
      items.forEach((t) => {
        const li = el("li");
        li.append(...(Array.isArray(t) ? t : [t]));
        o.appendChild(li);
      });
      return o;
    };
    text.replaceChildren();
    const add = (...n) => text.append(...n);
    const secure = [T("s3.scope_firewall", { port: s["port"] }), "Sur l'autre machine, installez le certificat de cet appareil : bouton « Afficher le certificat », une fois ce choix appliqué.", "Créez une clé par logiciel, avec les seuls droits nécessaires."];
    if (v === "ordinateur") {
      add(el("p", "Seuls les logiciels de ce PC peuvent se connecter. Rien n'est ouvert sur le réseau : c'est le choix le plus sûr, et il n'y a rien à régler."));
    } else if (v === "reseau") {
      add(el("p", "Les appareils du même réseau que ce PC peuvent se connecter, en HTTPS et avec une clé d'accès. S3m refuse les adresses venues d'Internet."), el("h4", "À faire"), list("ol", secure), el("h4", "À savoir"),
        list("ul", ["Sur un Wi-Fi public, « le réseau local » est celui de tout le monde : revenez à « Ce PC ».", "Ne redirigez pas ce port dans la box : certaines masquent l'adresse d'origine, et S3m ne pourrait plus reconnaître une connexion d'Internet."]));
    } else {
      const l = el("label");
      l.append(el("span", "Adresse publique de la box, ou nom de domaine"), address);
      const t = el("table", undefined, "scope-nat");
      [["Protocole", "TCP"], ["Port externe", s["port"]], ["Adresse de destination", s["adresse locale"] || "—"], ["Port de destination", s["port"]]].forEach(([k, x]) => {
        const r = t.insertRow();
        r.append(el("th", k), el("td", String(x)));
      });
      add(el("p", "Toute machine du monde peut tenter de se connecter. Seule une clé d'accès ouvre vos fichiers, et les échanges sont chiffrés (HTTPS)."), l,
        el("p", "Elle est ajoutée au certificat et aux réglages à copier. Si elle change de temps en temps, préférez un nom de domaine qui la suit.", "muted"),
        el("h4", "À faire"),
        list("ol", [["Dans la page de réglage de votre box, créez cette redirection de port. S3m ne le fait pas pour vous.", t], "Toujours dans la box, réservez cette adresse à ce PC (bail DHCP fixe) : sinon la redirection peut viser un autre appareil.", ...secure, "Essayez depuis l'extérieur, par exemple en 4G : S3m ne peut pas le vérifier d'ici."]),
        el("h4", "À savoir"),
        list("ul", ["Une clé volée ouvre vos buckets depuis n'importe où : révoquez-la au moindre doute. Un VPN vers votre box évite d'exposer l'API.", "En IPv6, il n'y a pas de redirection : autorisez ce port vers ce PC dans le pare-feu de la box.", "Si votre opérateur partage une adresse IPv4 entre plusieurs abonnés, la redirection peut être impossible : demandez-lui une adresse dédiée.", "Pour refermer, choisissez un autre niveau ici, puis supprimez la redirection dans la box."]));
    }
    ready();
  }
  f.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const v = chosen(), rank = (x) => SCOPES.findIndex((y) => y[0] === x);
    // Confirmation à l'ouverture seulement.
    if (rank(v) > rank(s["portée"]) && !(await askConfirm(SCOPE_CONFIRM[v]))) return;
    const body = { "portée": v };
    if (v === "internet") body["adresse publique"] = address.value.trim();
    if ((await runAction(a["nom"], body, b, "Appliquer")) && done) done();
    ready();
  });
  show();
  return f;
}

function actionForm(a, done) {
  if (a["portée"]) return scopeForm(a, done);
  // `_aller` : bouton vers une page, et un onglet de réglages.
  if (a["nom"] === "_aller") {
    const box = el("div", undefined, "form-button");
    box.appendChild(goButton(a["libellé"], a["page"], a["onglet"], a["style"] || "secondary"));
    return box;
  }
  // `désactivé` : bouton grisé, avec l'explication (ex. « Renouveler la clé
  // d'attachement » tant que l'espace de secours contient un dépôt).
  if (a["désactivé"]) {
    const box = el("div", undefined, "form-button");
    const b = el("button", a["libellé"], a["style"]);
    b.type = "button";
    b.disabled = true;
    b.title = a["désactivé"];
    const why = el("p", a["désactivé"], "muted");
    box.append(b, why);
    if (a["depuis"]) why.append(sinceNode(Number(a["depuis"])));
    return box;
  }
  // `fichier` : bouton qui fait choisir un fichier sur l'appareil ; son
  // contenu (texte) est envoyé dans ce champ.
  if (a["fichier"]) {
    const box = el("div", undefined, "form-button");
    const b = el("button", a["libellé"], a["style"]);
    b.type = "button";
    const pick = el("input");
    pick.type = "file";
    pick.hidden = true;
    if (a["accepte"]) pick.accept = a["accepte"];
    pick.addEventListener("change", async () => {
      const file = pick.files && pick.files[0];
      pick.value = "";
      if (!file) return;
      const body = Object.assign({}, a["fixes"] || {});
      body[a["fichier"]] = await file.text();
      runAction(a["nom"], body, b, a["libellé"]).then((ok) => ok && done && done());
    });
    b.addEventListener("click", () => pick.click());
    box.append(b, pick);
    return box;
  }
  // `panneau` : simple bouton qui ouvre le panneau (ex. « Ajouter un volume ») ;
  // `imprimer` : fiche à imprimer.
  if (a["panneau"] || a["imprimer"]) {
    const box = el("div", undefined, "form-button");
    const b = el("button", a["libellé"], a["style"]);
    b.type = "button";
    b.addEventListener("click", () => (a["panneau"] ? openPanel(a["panneau"]) : printSheet(a["imprimer"])));
    if (a["titre"]) box.appendChild(el("h3", a["titre"]));
    box.appendChild(b);
    return box;
  }
  const plainFields = a["champs"] || [];
  const f = el("form", undefined, plainFields.length > 3 || (plainFields.length && a["grille"]) ? "form grid" : "form");
  const values = a["valeurs"] || {};
  const types = a["types"] || {};
  const help = a["aide"] || {};
  // `options` : choix d'un champ `choix` ([valeur, libellé]) ou suggestions
  // d'un champ `lettre` ; `visible_si` : { champ: [autre champ, valeur] }.
  const options = a["options"] || {};
  const visibleIf = a["visible_si"] || {};
  const labelsOf = {};
  // `libellés` : texte affiché d'un champ (le nom envoyé reste `champs`).
  const labels = a["libellés"] || {};
  if (a["titre"]) f.appendChild(el("h3", a["titre"]));
  // `texte` : explication (une ligne ou une liste) sous le titre.
  (Array.isArray(a["texte"]) ? a["texte"] : a["texte"] ? [a["texte"]] : []).forEach((t) =>
    f.appendChild(el("p", t, "form-text")));
  // `décisions` : un message, puis plusieurs choix, chacun avec son effet
  // ([{ nom, libellé, texte, style, confirmer }]).
  if (a["décisions"]) {
    const box = el("div", undefined, "decisions");
    box.append(...f.childNodes);
    a["décisions"].forEach((d) => {
      const row = el("div", undefined, "decision");
      const b = el("button", d["libellé"], d["style"]);
      b.type = "button";
      b.addEventListener("click", async () => {
        if (d["confirmer"] && !(await askConfirm(d["confirmer"]))) return;
        if ((await runAction(d["nom"], {}, b, d["libellé"])) && done) done();
      });
      row.append(b, el("p", d["texte"], "muted"));
      box.appendChild(row);
    });
    return box;
  }
  // `preuve_phrase` : mots de la phrase demandés dans une fenêtre, à l'envoi.
  const inputs = plainFields.map((name) => {
    const type = types[name];
    // `mots` : phrase entière ; `cases` : { champ: nombre de mots }.
    if (type === "mots") {
      const w = wordsField(name, a["cases"][name], a["coller"], a["court"]);
      f.append(w.grid, w.input);
      return w.input;
    }
    const l = el("label");
    labelsOf[name] = l;
    const i = type === "texte" ? el("textarea") : type === "choix" ? el("select") : el("input");
    i.name = name;
    i.autocomplete = "off";
    const text = labels[name] ? labels[name].charAt(0).toUpperCase() + labels[name].slice(1) : lab(name).text;
    const tip = help[name] || lab(name).tip;
    if (type === "texte") {
      i.rows = 5;
      if (values[name] !== undefined && values[name] !== null) i.value = String(values[name]);
      l.classList.add("wide");
      // Phrase de 24 mots : chaque mot complété d'après la liste BIP-39.
      const phrase = /^phrase (de récupération|d'annonce)$/.test(name);
      l.append(el("span", text), phrase ? bip39Complete(i, true) : i);
      if (tip) l.firstChild.appendChild(el("span", " ⓘ", "tip"));
    } else if (type === "choix") {
      (options[name] || []).forEach(([v, t]) => {
        const o = el("option", t);
        o.value = v;
        i.appendChild(o);
      });
      if (values[name] !== undefined && values[name] !== null) i.value = String(values[name]);
      l.append(el("span", text), i);
      if (tip) l.firstChild.appendChild(el("span", " ⓘ", "tip"));
    } else if (type === "chemin") {
      // Chemin saisissable, ou choisi avec l'explorateur ; espace du disque.
      if (values[name] !== undefined && values[name] !== null) i.value = String(values[name]);
      const row = el("span", undefined, "path-row");
      const browse = el("button", "Parcourir…", "small secondary");
      browse.type = "button";
      // `explorateurs` : action d'exploration du champ (par défaut, disque local).
      const explorer = (a["explorateurs"] || {})[name] || "fs_browse";
      const space = el("span", "", "muted path-space");
      const showSpace = async () => {
        if (!i.value.trim() || explorer !== "fs_browse") { space.textContent = ""; return; }
        try {
          const r = await callAction("fs_browse", { chemin: i.value.trim(), "espace seul": true });
          space.textContent = spaceText(r["données"] && r["données"]["espace"]);
        } catch (_) {
          space.textContent = "";
        }
      };
      browse.addEventListener("click", () => openBrowser(i.value.trim(), (p) => { i.value = p; showSpace(); }, explorer));
      i.addEventListener("change", showSpace);
      row.append(i, browse);
      l.classList.add("wide");
      l.append(el("span", text), row, space);
      if (tip) l.firstChild.appendChild(el("span", " ⓘ", "tip"));
      showSpace();
    } else if (type === "lettre") {
      // Lettre saisissable, avec les lettres libres en suggestion.
      const list = el("datalist");
      list.id = "dl-" + Math.random().toString(36).slice(2);
      (options[name] || []).forEach((v) => {
        const o = el("option");
        o.value = Array.isArray(v) ? v[0] : v;
        list.appendChild(o);
      });
      i.setAttribute("list", list.id);
      i.classList.add("short-input");
      if (values[name] !== undefined && values[name] !== null) i.value = String(values[name]);
      l.append(el("span", text), i, list);
      if (tip) l.firstChild.appendChild(el("span", " ⓘ", "tip"));
    } else if (type === "durée") {
      // `unités` : { champ: "s" | "j" } (secondes par défaut).
      const unit = ((a["unités"] || {})[name] || "s") === "j" ? 86400 : 1;
      i.dataset.unit = String(unit);
      i.classList.add("short-input");
      if (values[name] !== undefined && values[name] !== null && values[name] !== "") {
        const n = Number(values[name]);
        i.value = isNaN(n) ? String(values[name]) : shortDuration(n * unit);
      }
      const show = () => {
        const sec = parseDuration(i.value, unit);
        i.title = i.value.trim() === "" ? DUR_HELP : sec === null ? "Format non reconnu. " + DUR_HELP : humanDuration(sec);
        i.classList.toggle("bad", i.value.trim() !== "" && sec === null);
      };
      i.addEventListener("input", show);
      show();
      l.append(el("span", text), i);
      l.firstChild.appendChild(el("span", " ⓘ", "tip"));
    } else if (type === "bool") {
      i.type = "checkbox";
      i.checked = values[name] === true;
      l.classList.add("check");
      l.append(i, el("span", text));
      if (tip) l.lastChild.appendChild(el("span", " ⓘ", "tip"));
    } else {
      if (types[name] === "number") {
        i.type = "number";
        i.step = "any"; // valeurs à virgule acceptées ; le moteur vérifie
      }
      if (types[name] === "secret") { i.type = "password"; i.autocomplete = "off"; }
      if (values[name] !== undefined && values[name] !== null) i.value = String(values[name]);
      // `options` d'un champ texte : suggestions (ex. pseudos des contacts).
      if (Array.isArray(options[name]) && options[name].length) {
        const list = el("datalist");
        list.id = "dl-" + Math.random().toString(36).slice(2);
        options[name].forEach((o) => {
          const x = el("option");
          x.value = Array.isArray(o) ? o[0] : o;
          list.appendChild(x);
        });
        i.setAttribute("list", list.id);
        l.appendChild(list);
      }
      // Phrase saisie sur une ligne : mots complétés d'après la liste BIP-39.
      const phrase = /^phrase (de récupération|d'annonce)$/.test(name);
      l.append(el("span", text), phrase ? bip39Complete(i, true) : i);
      if (tip) l.firstChild.appendChild(el("span", " ⓘ", "tip"));
    }
    if (tip) l.title = tip;
    if (type === "durée") l.title = (tip ? tip + "\n" : "") + DUR_HELP;
    // `inactifs` : { champ: explication } — champ grisé, non modifiable,
    // l'explication en infobulle.
    const off = (a["inactifs"] || {})[name];
    if (off) {
      i.disabled = true;
      l.classList.add("inactive");
      l.title = off;
    }
    f.appendChild(l);
    return i;
  });
  // `grille` : tableau de choix, sous les champs.
  if (a["grille"]) inputs.push(...choiceGrid(f, a["grille"]));
  // Visibilité conditionnelle des champs.
  const sync = () => {
    Object.entries(visibleIf).forEach(([name, [other, want]]) => {
      const o = inputs.find((x) => x.name === other);
      if (!labelsOf[name] || !o) return;
      labelsOf[name].hidden = o.value !== want;
      // Champ placé sur une ligne de section : la ligne suit.
      const row = labelsOf[name].closest("tr");
      if (row) row.hidden = labelsOf[name].hidden;
    });
  };
  inputs.forEach((x) => x.addEventListener("change", sync));
  sync();
  // `scanner` : bouton de lecture d'un QR code pour ce champ.
  const scanned = a["scanner"] && inputs.find((x) => x.name === a["scanner"]);
  if (scanned) f.appendChild(scanButton(scanned));
  const b = el("button", a["libellé"], a["style"]);
  b.type = "submit";
  // Tous les champs inactifs : rien à envoyer.
  if (inputs.length && inputs.every((x) => x.disabled)) b.disabled = true;
  f.appendChild(b);
  // `annuler` : même fenêtre, avec ou sans grille.
  if ((a["grille"] || a["annuler"]) && done) {
    const no = el("button", "Annuler", "secondary cancel");
    no.type = "button";
    no.addEventListener("click", () => done());
    f.appendChild(no);
  }
  const kb = keyButton(a, "secondary");
  if (kb) f.appendChild(kb);
  const submit = async (withKey) => {
    const key = withKey === true || Boolean(a["mfa"] && a["mfa"].only);
    const body = Object.assign({}, a["fixes"] || {}, a["valeurs"] && !plainFields.length ? a["valeurs"] : {});
    inputs
      .filter((i) => !(labelsOf[i.name] && labelsOf[i.name].hidden))
      .forEach((i) => {
        if (i.dataset.unit && i.value.trim() !== "") {
          // Durée : envoyée dans l'unité du champ.
          const sec = parseDuration(i.value, Number(i.dataset.unit));
          body[i.name] = sec === null ? i.value.trim() : String(Math.round(sec / Number(i.dataset.unit)));
        } else {
          body[i.name] = i.type === "checkbox" ? i.checked : i.value.trim();
        }
      });
    const bad = inputs.find((i) => i.dataset.unit && i.value.trim() !== "" && parseDuration(i.value, Number(i.dataset.unit)) === null);
    if (bad) {
      toast("Durée non reconnue : " + bad.value + ". " + DUR_HELP, "error");
      bad.focus();
      return false;
    }
    // Durée qui n'est pas un nombre entier de l'unité du champ (« 2s » pour
    // des jours) : refusée plutôt qu'arrondie (0 aurait un autre sens).
    const inexact = inputs.find((i) => {
      if (!i.dataset.unit || i.value.trim() === "") return false;
      const sec = parseDuration(i.value, Number(i.dataset.unit));
      return sec !== null && sec % Number(i.dataset.unit) !== 0;
    });
    if (inexact) {
      const u = Number(inexact.dataset.unit);
      toast("Durée refusée : " + inexact.value + " — ce champ se compte en " + (u === 86400 ? "jours entiers (ex. 180d)" : u === 3600 ? "heures entières" : u === 60 ? "minutes entières" : "secondes") + ".", "error");
      inexact.focus();
      return false;
    }
    // Nombre illisible (le navigateur rend un champ vide).
    const nan = inputs.find((i) => i.type === "number" && i.validity.badInput);
    if (nan) {
      toast("Nombre attendu", "error");
      nan.focus();
      return false;
    }
    const hole = inputs.map((i) => i.hole && i.hole()).find(Boolean);
    if (hole) {
      toast("Il manque des mots : remplissez toutes les cases", "error");
      hole.focus();
      return false;
    }
    if (!checkFormats(a["formats"], inputs.filter((i) => !(labelsOf[i.name] && labelsOf[i.name].hidden) && !(key && i.name === "code 2FA")))) return false;
    // `confirmer` : fenêtre de confirmation avant l'envoi ; `oui` : son bouton.
    if (a["confirmer"] && !(await askConfirm(a["confirmer"], a["oui"]))) return false;
    // `preuve_phrase` : mots demandés dans la grille, dans une fenêtre.
    if (a["preuve_phrase"]) {
      const words = await askProof(a);
      if (!words) return false;
      Object.assign(body, words);
    }
    if (key) delete body["code 2FA"];
    // `register` : la nouvelle clé est présentée d'abord, puis, au besoin,
    // une clé déjà enregistrée.
    if (a["register"]) {
      const r = await registerKey(body, b);
      if (!r) return false;
      Object.assign(body, r);
    }
    if (key) {
      if (a["register"] && !(await askConfirm("Nouvelle clé lue. Présentez maintenant une clé déjà enregistrée, pour autoriser l'ajout.", "Continuer"))) return false;
      const r = await askKey(a["nom"], body, kb || b);
      if (!r) return false;
      body["assertion"] = r;
    }
    const send = () =>
      runAction(a["nom"], body, b, a["libellé"]).then((ok) => {
        if (!ok) return false;
        // Zone de texte vidée : le même message ne part pas deux fois.
        f.querySelectorAll("textarea").forEach((t) => (t.value = ""));
        // Clé ajoutée : nom vidé, sinon la page garde ce formulaire tel quel
        // (saisie en cours) et ne propose pas la clé.
        if (a["register"]) inputs.forEach((i) => (i.value = ""));
        if (done) done();
        return true;
      });
    // `différer` : envoi après n secondes, annulable.
    const delay = Number(a["différer"] || 0);
    if (!delay) return send();
    const fields = [...f.querySelectorAll("input, textarea, select")];
    fields.forEach((x) => (x.disabled = true));
    b.hidden = true;
    const bar = el("span", undefined, "send-delay");
    const info = el("span", "", "muted");
    const cancel = el("button", "Annuler l'envoi", "secondary");
    cancel.type = "button";
    bar.append(info, cancel);
    f.appendChild(bar);
    let left = delay;
    const tick = () => (info.textContent = T("msg.sending_in_s", { 0: left }));
    tick();
    const timer = setInterval(() => {
      left -= 1;
      if (left > 0) return tick();
      clearInterval(timer);
      bar.remove();
      b.hidden = false;
      fields.forEach((x) => (x.disabled = false));
      send();
    }, 1000);
    cancel.addEventListener("click", () => {
      clearInterval(timer);
      bar.remove();
      b.hidden = false;
      fields.forEach((x) => (x.disabled = false));
      toast("Envoi annulé", "ok");
    });
    return false;
  };
  f.addEventListener("submit", (ev) => {
    ev.preventDefault();
    submit();
  });
  if (kb) kb.addEventListener("click", () => submit(true));
  // `interrupteur` : une case, envoyée dès qu'elle change ; refus ou
  // annulation : elle revient à l'état réel.
  if (a["interrupteur"]) {
    const i = inputs[0];
    b.hidden = true;
    i.setAttribute("role", "switch");
    i.addEventListener("change", async () => {
      i.disabled = true;
      const ok = await submit();
      i.disabled = false;
      if (!ok) i.checked = !i.checked;
    });
  }
  // Édition sur place (`editSection`) : champs, envoi, changement depuis
  // l'ouverture.
  const snapshot = () => JSON.stringify(inputs.map((i) => (i.type === "checkbox" ? i.checked : i.value)));
  let before = snapshot();
  f.edit = {
    fields: inputs.map((i) => ({ name: i.name, label: labelsOf[i.name], input: i })),
    submit,
    sync,
    dirty: () => snapshot() !== before || inputs.some((i) => i.type === "number" && i.validity.badInput),
    saved: () => (before = snapshot()),
  };
  return f;
}

// -------------------------------------------------- réglages d'une section

// Réglages affichés et modifiés dans la section `k`
// (`deploiement.packaging#organisation`) : actions dont `section` vaut `k`.
// `remplace` : { champ: ligne de la section qui affiche déjà sa valeur } ;
// les autres champs ont leur propre ligne.
function settingsOf(status, k) {
  return (status["actions"] || []).filter((a) => a["section"] === k && (!a["expert"] || expert));
}

// Valeur d'un réglage en lecture.
function settingText(a, name) {
  const v = (a["valeurs"] || {})[name];
  const type = (a["types"] || {})[name];
  if (type === "bool") return cell(v === true);
  if (v === undefined || v === null || v === "") return "—";
  if (type === "secret") return "••••••••";
  if (type === "choix") {
    const o = ((a["options"] || {})[name] || []).find((x) => x[0] === v);
    return o ? o[1] : String(v);
  }
  if (type === "durée" && !isNaN(Number(v))) {
    return humanDuration(Number(v) * (((a["unités"] || {})[name] || "s") === "j" ? 86400 : 1));
  }
  if (type === "number" && !isNaN(Number(v))) return /\(octets\)$/.test(name) ? bytes(Number(v))
    : Number(v).toLocaleString(window.s3mLang || "fr", { maximumFractionDigits: 2, useGrouping: false }); // port : sans séparateur
  return String(v);
}

function settingLabel(a, name) {
  const l = (a["libellés"] || {})[name];
  const { text, tip } = lab(name);
  const th = el("th", l ? cap(l) : text);
  const t = (a["aide"] || {})[name] || tip;
  if (t) {
    th.title = t;
    th.appendChild(el("span", " ⓘ", "tip"));
  }
  return th;
}

// Corps d'une section avec ses réglages, en lecture (`forms` nul) ou en
// modification : les champs prennent la place des valeurs.
function settingsBody(v, k, list, forms) {
  let body = render(v === null || v === undefined ? {} : v, k);
  const at = [":scope > table.kv", ":scope > .kv-box > table.kv"];
  let table = body.matches("table.kv") ? body : at.map((q) => body.querySelector(q)).find((x) => x);
  if (!table) {
    // Section en tableau (journal, stockage local…) : réglages au-dessus.
    table = el("table", undefined, "kv");
    const box = el("div", undefined, "section-body");
    box.append(table, body);
    body = box;
  }
  const tb = table.tBodies[0] || table.createTBody();
  // Lignes ajoutées avant le premier sous-tableau : près des valeurs simples.
  const anchor = [...tb.rows].find((r) => r.dataset.complex) || null;
  const used = new Set();
  list.forEach((a, n) => {
    const visible = a["visible_si"] || {};
    (a["champs"] || []).forEach((name) => {
      const shown = (a["remplace"] || {})[name];
      const row = shown !== undefined ? [...tb.rows].find((r) => r.dataset.k === shown) : null;
      const cond = visible[name];
      if (!forms) {
        if (shown !== undefined) return; // déjà affiché par la section
        if (cond && String((a["valeurs"] || {})[cond[0]]) !== cond[1]) return;
        const r = el("tr");
        const td = el("td", settingText(a, name));
        // `en_attente` : enregistré, actif au prochain redémarrage.
        if ((a["en_attente"] || []).includes(name)) td.appendChild(el("span", "au prochain redémarrage", "badge"));
        r.append(settingLabel(a, name), td);
        tb.insertBefore(r, anchor);
        return;
      }
      const field = forms[n].edit.fields.find((x) => x.name === name);
      const r = el("tr", undefined, "edit-row");
      const th = el("th");
      const text = field.label.querySelector(":scope > span");
      field.input.setAttribute("aria-label", text.textContent.replace(" ⓘ", ""));
      th.append(...text.childNodes);
      th.title = field.label.title;
      text.remove();
      const td = el("td");
      td.appendChild(field.label);
      r.append(th, td);
      if (row && !used.has(row)) {
        used.add(row);
        row.replaceWith(r);
      } else {
        tb.insertBefore(r, anchor);
      }
    });
  });
  if (forms) forms.forEach((f) => f.edit.sync());
  return body;
}

// Passe la section `s` en modification : un seul « Enregistrer », qui
// n'envoie que les formulaires modifiés, et « Annuler ».
function editSection(s, v, k, list) {
  const forms = list.map((a) => actionForm(a));
  const body = settingsBody(v, k, list, forms);
  body.classList.add("section-content");
  const save = el("button", "Enregistrer");
  const cancel = el("button", "Annuler", "secondary");
  save.type = cancel.type = "button";
  const bar = el("div", undefined, "edit-bar");
  bar.append(save, cancel);
  // Boutons juste sous les champs, avant les sous-tableaux éventuels.
  const rows = [...body.querySelectorAll("tr.edit-row")];
  const r = el("tr", undefined, "edit-actions");
  const td = el("td");
  td.colSpan = 2;
  td.appendChild(bar);
  r.appendChild(td);
  rows[rows.length - 1].after(r);
  const close = () => {
    if (s.contains(document.activeElement)) document.activeElement.blur();
    delete s.dataset.editing;
    s.dataset.sig = ""; // reconstruite au prochain affichage
  };
  cancel.addEventListener("click", () => {
    close();
    show(lastStatus);
  });
  const submit = async () => {
    if (save.disabled) return;
    const changed = forms.filter((f) => f.edit.dirty());
    save.disabled = cancel.disabled = true;
    let ok = true;
    for (const f of changed) {
      ok = (await f.edit.submit()) === true;
      if (!ok) break; // refus : la saisie reste ouverte
      f.edit.saved();
    }
    save.disabled = cancel.disabled = false;
    if (!ok) return;
    if (!changed.length) toast("Aucun changement", "ok");
    close();
    await refresh();
  };
  save.addEventListener("click", submit);
  body.addEventListener("keydown", (e) => {
    if (!e.target.closest(".edit-row") || e.target.tagName !== "INPUT") return;
    if (e.key === "Enter") {
      e.preventDefault();
      submit();
    } else if (e.key === "Escape") {
      cancel.click();
    }
  });
  s.dataset.editing = "1";
  s.querySelector(":scope > .section-content").replaceWith(body);
  const b = s.querySelector(":scope > .section-head button");
  if (b) b.hidden = true;
  const first = body.querySelector(".edit-row:not([hidden]) :is(input, select, textarea):not(:disabled)");
  if (first) first.focus();
}

// Formulaire d'une section : le même élément est réutilisé tant que sa
// description ne change pas (saisie et focus conservés).
let formCache = new Map();
let formCacheNext = new Map();
function cachedForm(a) {
  // `expert` : formulaire réservé au mode expert.
  if (a["expert"] && !expert) return document.createDocumentFragment();
  const k = JSON.stringify(a);
  const f = formCache.get(k) || actionForm(a);
  if (a["nom"]) f.dataset.action = a["nom"];
  formCacheNext.set(k, f);
  return f;
}

// --------------------------------------------------------- explorateur

function spaceText(e) {
  if (!e || !e["total (octets)"]) return "";
  const t = e["total (octets)"], f = e["disponible (octets)"];
  return T("space.available_of", { free: bytes(f), total: bytes(t), pct: Math.round((f * 100) / t) });
}

// Choix d'un dossier : racines (disques, points de montage), dossier parent,
// sous-dossiers, création d'un dossier, chemin saisissable ; espace affiché.
function openBrowser(start, pick, explorer = "fs_browse") {
  const { d, close, foot, show } = modal("Choisir un dossier");
  const bar = el("form", undefined, "browser-bar");
  const path = el("input");
  path.value = start || "";
  path.placeholder = "Chemin du dossier";
  const go = el("button", "Aller", "small");
  go.type = "submit";
  bar.append(path, go);
  const roots = el("div", undefined, "browser-roots");
  const space = el("p", "", "muted");
  const list = el("ul", undefined, "browser-list");
  const mk = el("form", undefined, "browser-new");
  const name = el("input");
  name.placeholder = "Nom du nouveau dossier";
  const mkb = el("button", "Créer le dossier", "small secondary");
  mkb.type = "submit";
  mk.append(name, mkb);
  const choose = el("button", "Choisir ce dossier");
  choose.type = "button";
  const err = el("p", "", "error");
  d.append(bar, roots, space, list, mk, err);
  foot.prepend(choose);
  let current = "";
  const load = async (p) => {
    err.textContent = "";
    try {
      const r = (await callAction(explorer, { chemin: p }))["données"] || {};
      mk.hidden = r["création"] === false;
      current = r["chemin"] || "";
      path.value = current;
      space.textContent = spaceText(r["espace"]);
      roots.replaceChildren();
      (r["racines"] || []).forEach((x) => {
        const b = el("button", x, "small secondary");
        b.type = "button";
        b.addEventListener("click", () => load(x));
        roots.appendChild(b);
      });
      list.replaceChildren();
      if (r["parent"]) {
        const li = el("li", "⬑ Dossier parent", "up");
        li.tabIndex = 0;
        li.addEventListener("click", () => load(r["parent"]));
        list.appendChild(li);
      }
      (r["dossiers"] || []).forEach((n) => {
        const li = el("li", "📁 " + n);
        li.tabIndex = 0;
        li.addEventListener("click", () => load(r["séparateur"] ? current.replace(/[\\/]$/, "") + r["séparateur"] + n : n));
        li.addEventListener("keydown", (e) => { if (e.key === "Enter") li.click(); });
        list.appendChild(li);
      });
      // `fichiers` : un clic choisit le fichier (ex. élément à partager).
      (r["fichiers"] || []).forEach((n) => {
        const li = el("li", "📄 " + n, "file");
        li.tabIndex = 0;
        li.addEventListener("click", () => {
          pick(current.replace(/[\/]$/, "") + (r["séparateur"] || "/") + n);
          close();
        });
        li.addEventListener("keydown", (e) => { if (e.key === "Enter") li.click(); });
        list.appendChild(li);
      });
      if (!(r["dossiers"] || []).length && !(r["fichiers"] || []).length) list.appendChild(el("li", "Aucun sous-dossier", "empty"));
      choose.disabled = !current;
    } catch (e) {
      err.textContent = e.message;
    }
  };
  bar.addEventListener("submit", (e) => { e.preventDefault(); load(path.value.trim()); });
  mk.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!name.value.trim()) return;
    try {
      const r = await callAction("fs_mkdir", { chemin: current, nom: name.value.trim() });
      name.value = "";
      load((r["données"] || {})["chemin"] || current);
    } catch (x) {
      err.textContent = x.message;
    }
  });
  choose.addEventListener("click", () => { pick(current); close(); });
  show();
  load(start || "");
}

// --------------------------------------------------------------- affichage

// Écrans : le moteur décrit `pages` (sections et actions de chacune) et
// `résumé` (indicateurs de la vue d'ensemble). Sans `pages`, un seul écran.
const RESERVED = new Set(["_assistant", "titre", "actions", "carte", "pages", "pages simples", "résumé", "à signaler", "bandeau", "page des réglages", "moteur", "nœud en ligne", "connexion au nœud en attente", "rattachement refusé", "logiciel"]);

// Thème clair / foncé / système, mémorisé dans ce navigateur (aussi lu par
// l'Explorateur et la carte).
function themeChoice() {
  try {
    return localStorage.getItem("s3m-theme") || "systeme";
  } catch (_) {
    return "systeme";
  }
}
function applyTheme(t) {
  if (t === "clair") document.documentElement.dataset.theme = "light";
  else if (t === "fonce") document.documentElement.dataset.theme = "dark";
  else delete document.documentElement.dataset.theme;
}
applyTheme(themeChoice());
const THEME_ICONS = {
  clair: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  fonce: '<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/>',
  systeme: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>',
};
function themeSwitch() {
  if (document.getElementById("theme")) return;
  const box = el("div", undefined, "theme-switch");
  box.id = "theme";
  box.setAttribute("role", "radiogroup");
  box.setAttribute("aria-label", "Thème de l'affichage");
  const paint = () => box.querySelectorAll("button").forEach((b) => b.setAttribute("aria-checked", String(b.dataset.theme === themeChoice())));
  for (const [v, t] of [["clair", "Thème clair"], ["fonce", "Thème foncé"], ["systeme", "Thème du système"]]) {
    const b = el("button");
    b.type = "button";
    b.dataset.theme = v;
    b.title = t;
    b.setAttribute("role", "radio");
    b.setAttribute("aria-label", t);
    b.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true">' + THEME_ICONS[v] + "</svg>";
    b.addEventListener("click", () => {
      try {
        localStorage.setItem("s3m-theme", v);
      } catch (_) {}
      applyTheme(v);
      paint();
    });
    box.appendChild(b);
  }
  paint();
  const header = document.querySelector("header");
  header.insertBefore(box, document.getElementById("live"));
  // Langue (drapeaux) : `i18n.js`.
  if (window.s3mLangSwitch) header.insertBefore(window.s3mLangSwitch(), box);
}
themeSwitch();

// Bandeau persistant en haut du dashboard : `{ texte, détail, page, niveau }`.
function bannerNode(b) {
  const s = el("section", undefined, "alert-banner " + (b["niveau"] || "critique"));
  s.setAttribute("role", "alert");
  s.appendChild(el("strong", b["texte"] || ""));
  (Array.isArray(b["détail"]) ? b["détail"] : b["détail"] ? [b["détail"]] : []).forEach((t) => s.appendChild(el("p", t)));
  const target = (!expert && b["page simple"]) || b["page"];
  // Un lien (« ↗ »), pas un bouton : il mène à l'écran où décider, où la
  // section `montrer` (et son formulaire `action`) est amenée et surlignée.
  // `onglet` : onglet des réglages à ouvrir.
  if (target) {
    const link = goButton("", target, b["onglet"], "row-link", b["section"], b["montrer"] && { section: b["montrer"], action: b["action"] });
    const arrow = el("span", " ↗");
    arrow.setAttribute("aria-hidden", "true");
    link.append(el("span", b["bouton"] || "Régler maintenant"), arrow);
    s.appendChild(link);
  }
  return s;
}
// Mode simple (par défaut) ou expert : `pages simples` / `pages` du moteur
// (`deploiement.packaging#modes`), choix mémorisé dans ce navigateur.
let expert = false;
try {
  expert = localStorage.getItem("s3m-mode") === "expert";
} catch (e) {
  /* stockage indisponible : mode simple */
}
function setExpert(on) {
  expert = on;
  try {
    localStorage.setItem("s3m-mode", on ? "expert" : "simple");
  } catch (e) {
    /* sans effet */
  }
  if (lastStatus) show(lastStatus);
}
function modeSwitch(status) {
  let box = document.getElementById("mode");
  const has = Array.isArray(status["pages simples"]) && status["pages simples"].length > 0;
  if (!has) {
    if (box) box.remove();
    return;
  }
  if (!box) {
    box = el("label", undefined, "mode-switch");
    box.id = "mode";
    box.title = "Le mode expert affiche tous les écrans, réglages et détails techniques";
    const c = el("input");
    c.type = "checkbox";
    c.id = "mode-check";
    c.addEventListener("change", () => setExpert(c.checked));
    box.append(c, document.createTextNode(" Mode expert"));
    const header = document.querySelector("header");
    header.insertBefore(box, document.getElementById("live"));
  }
  document.getElementById("mode-check").checked = expert;
}
// `à signaler` : message affiché une fois, au premier chargement.
let signaled = false;
let actionsKey = "";
let shownPage = null;
const tabState = {};
let lastStatus = null;
let page = null;

function pagesOf(status) {
  const all = Object.keys(status).filter((k) => !RESERVED.has(k));
  const simple = status["pages simples"];
  if (!expert && Array.isArray(simple) && simple.length) {
    // Mode simple : seulement ce que chaque écran cite.
    return simple
      .filter((p) => p["cadre"] !== "map.html" || status["carte"])
      .map((p) => ({ ...p, sections: [...(p.sections || [])], extra: [] }));
  }
  const pages = status["pages"];
  // Sections propres au mode simple : jamais reversées dans « autres ».
  if (Array.isArray(simple) && Array.isArray(pages)) {
    const cited = new Set(pages.flatMap((p) => [...(p.sections || []), ...(p["onglets de sections"] || []).flatMap((t) => t.sections || [])]));
    const simpleOnly = new Set(simple.flatMap((p) => p.sections || []).filter((k) => !cited.has(k)));
    for (let i = all.length - 1; i >= 0; i--) if (simpleOnly.has(all[i])) all.splice(i, 1);
  }
  if (!Array.isArray(pages) || pages.length === 0) {
    return [{ id: "_", titre: "", sections: all, actions: null, carte: true }];
  }
  // La carte n'existe que sur le Nœud lui-même (pas à distance).
  const out = pages
    .filter((p) => p["cadre"] !== "map.html" || status["carte"])
    .map((p) => ({ ...p, sections: [...(p.sections || [])] }));
  // Ce qu'aucun écran ne cite va dans l'écran « autres » (rien ne se perd).
  // `onglets de sections` : [{ titre, sections }], sections réparties en onglets.
  const tabbed = (p) => (p["onglets de sections"] || []).flatMap((t) => t.sections || []);
  const used = new Set(out.flatMap((p) => [...p.sections, ...tabbed(p)]));
  const other = out.find((p) => p["autres"]) || out[out.length - 1];
  all.filter((k) => !used.has(k)).forEach((k) => other.sections.push(k));
  const named = new Set(out.flatMap((p) => p.actions || []));
  other.extra = (status["actions"] || []).filter((a) => !(a["section"] in status) && !named.has(a["nom"]) && !(a["id"] && named.has(a["id"]))).map((a) => a["id"] || a["nom"]);
  return out;
}

// Onglet à ouvrir à la prochaine page (bouton « Configurer »).
let pendingTab = null;
// Zone visée par le dernier lien suivi : `{ section, action, edit }` (`edit` :
// section ouverte en modification). Sans section : le haut de l'écran, sous
// les bandeaux. Elle est amenée à l'écran et surlignée, et y reste quand les
// données changent au-dessus d'elle ou qu'elle n'arrive qu'à la mise à jour
// suivante ; abandonnée dès que l'utilisateur défile, clique ou tape.
const AIM_MS = 4000;
let aim = null;
["wheel", "touchstart", "pointerdown", "keydown"].forEach((e) =>
  window.addEventListener(e, () => aim && aim.seen && (aim = null), { capture: true, passive: true }),
);
function placeAim() {
  if (!aim || aim.page !== page) return (aim = null);
  // Section absente : attendue 15 s, le temps d'une mise à jour de l'état.
  if (Date.now() > (aim.until || aim.born + 15000)) return (aim = null);
  const top = (x) => x.getBoundingClientRect().top + window.scrollY;
  const s = aim.section && [...main.querySelectorAll("section")].find((x) => x.dataset.section === aim.section);
  if (!s) {
    const title = main.querySelector(".page-title");
    // Titre déjà en haut de la fenêtre : rien ne le cache.
    window.scrollTo(0, title && top(title) > window.innerHeight / 3 ? top(title) - 12 : 0);
    aim.seen = true;
    if (!aim.section) aim.until = aim.until || Date.now() + AIM_MS;
    return;
  }
  const first = !aim.until;
  if (first) {
    aim.until = Date.now() + AIM_MS;
    const fold = s.querySelector("details.foldable");
    if (fold) fold.open = true;
    const b = aim.edit && s.querySelector(":scope > .section-head button");
    if (b && !b.hidden) b.click();
  }
  const form = aim.action && [...s.querySelectorAll("[data-action]")].find((x) => x.dataset.action === aim.action);
  const at = form || s;
  const end = top(at) + at.offsetHeight + 12;
  // Déjà entière en haut de l'écran : la page ne bouge pas. Sinon le titre de
  // la section, ou le formulaire s'il ne tient pas avec elle.
  window.scrollTo(0, end <= window.innerHeight ? 0 : (end - top(s) <= window.innerHeight ? top(s) : top(at)) - 12);
  const b = first && form && form.querySelector("button:not(:disabled)");
  if (b) b.focus({ preventScroll: true });
  if (!at.classList.contains("pointed")) {
    at.classList.add("pointed");
    setTimeout(() => at.classList.remove("pointed"), Math.max(0, aim.until - Date.now()));
  }
  aim.seen = true;
}
function goButton(label, target, tab, cls, section, focus) {
  const b = el("button", label, cls || "secondary");
  b.type = "button";
  b.title = tab ? "Ouvrir les réglages : onglet « " + tab + " »" : "";
  b.addEventListener("click", () => {
    pendingTab = tab || null;
    actionsKey = "";
    go(target, focus || { section, edit: true });
  });
  return b;
}

// Lien vers l'écran où une valeur se règle : son nom et une flèche « ↗ ».
function screenLink(link) {
  const p = pagesOf(lastStatus).find((x) => x.id === link["page"]);
  const b = goButton("", link["page"], null, "row-link", link["section"]);
  const name = el("span", p ? p.titre : "Modifier");
  const arrow = el("span", " ↗");
  arrow.setAttribute("aria-hidden", "true");
  b.append(name, arrow);
  b.title = "Se règle dans un autre écran : cliquez pour l'ouvrir";
  return b;
}

// `to` : zone visée ([`aim`]) ; sans elle, le haut de la page.
function go(id, to) {
  page = id;
  aim = to ? { ...to, page: id, born: Date.now() } : null;
  try {
    sessionStorage.setItem("s3m-page", id);
  } catch (e) {
    /* stockage indisponible : sans effet */
  }
  window.scrollTo(0, 0);
  if (lastStatus) show(lastStatus);
}

function menu(pages) {
  let nav = document.getElementById("menu");
  if (pages.length < 2) {
    if (nav) nav.remove();
    document.body.classList.remove("with-menu");
    return;
  }
  document.body.classList.add("with-menu");
  if (!nav) {
    nav = el("nav");
    nav.id = "menu";
    nav.setAttribute("aria-label", "Écrans");
    document.body.insertBefore(nav, main);
  }
  // Une entrée par groupe d'écrans (`groupe`) ; un écran sans groupe a la
  // sienne. Les écrans d'un groupe sont ses onglets (`screenTabs`).
  const groups = [];
  pages.forEach((p) => {
    const name = p["groupe"] || p.titre;
    const g = p["groupe"] && groups.find((x) => x.name === name && x.grouped);
    if (g) g.pages.push(p.id);
    else groups.push({ name, grouped: !!p["groupe"], pages: [p.id] });
  });
  groups.forEach((g) => g.pages.includes(page) && (lastScreen[g.name] = page));
  const soft = lastStatus && lastStatus["logiciel"];
  const key = JSON.stringify([groups, soft]) + "#" + page;
  if (nav.dataset.key === key) return;
  nav.dataset.key = key;
  nav.replaceChildren();
  groups.forEach((g) => {
    const on = g.pages.includes(page);
    const b = el("button", g.name, on ? "active" : undefined);
    b.type = "button";
    if (on) b.setAttribute("aria-current", "page");
    // Retour sur le dernier écran vu du groupe.
    b.addEventListener("click", () => go(g.pages.includes(lastScreen[g.name]) ? lastScreen[g.name] : g.pages[0]));
    nav.appendChild(b);
  });
  // Version et date de build (`deploiement.packaging#version`).
  if (soft) {
    const at = new Date(soft["date de build"] * 1000), lang = window.s3mLang || "fr";
    const v = el("div", `S3m ${soft.version} · ${at.toLocaleDateString(lang)}`, "version");
    v.translate = false;
    v.title = T("version.tip", { 0: soft.version, 1: at.toLocaleString(lang) });
    nav.appendChild(v);
  }
}
const lastScreen = {};

// Onglets des écrans du groupe courant.
function screenTabs(list) {
  const tabs = el("nav", undefined, "tabs screen-tabs");
  tabs.setAttribute("aria-label", "Écrans");
  list.forEach((x) => {
    const b = el("button", x.titre, "tab");
    b.type = "button";
    b.setAttribute("aria-selected", String(x.id === page));
    if (x.id === page) b.setAttribute("aria-current", "page");
    b.addEventListener("click", () => x.id !== page && go(x.id));
    tabs.appendChild(b);
  });
  return tabs;
}

function cards(list) {
  const box = el("div", undefined, "cards");
  list.forEach((c) => {
    const d = el(c["page"] ? "button" : "div", undefined, "card " + (c["état"] || "neutre"));
    if (c["page"]) {
      d.type = "button";
      d.addEventListener("click", () => go(c["page"], {}));
    }
    d.appendChild(el("span", c["libellé"], "card-label"));
    d.appendChild(el("span", c["unité"] === "octets" ? bytes(c["valeur"] || 0) : cell(c["valeur"]), "card-value"));
    if (c["détail"]) d.appendChild(el("span", c["détail"], "card-detail"));
    box.appendChild(d);
  });
  return box;
}

// --------------------------------------------------- mise à jour des pages

// Mise à jour remise à plus tard : un bloc changé était en cours
// d'utilisation (saisie, liste déroulante ouverte) ; refaite à la sortie.
let deferred = false;

// Bloc en cours d'utilisation : le focus est dans un de ses champs (le
// filtre d'un tableau, lui, est rendu avec son curseur après reconstruction,
// sauf `strict`).
function busy(node, strict) {
  const a = document.activeElement;
  if (!a || !node || !node.contains(a) || !/^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) return false;
  return strict || !a.classList.contains("table-filter");
}

// Enfants de `parent` mis en conformité avec `blocks` ({ key, sig, build }) :
// bloc inchangé gardé tel quel (jamais déplacé s'il est déjà à sa place),
// bloc changé reconstruit en place, bloc disparu retiré.
function reconcile(parent, blocks) {
  const old = new Map();
  [...parent.children].forEach((c) => {
    if (c.dataset.block !== undefined) old.set(c.dataset.block, c);
  });
  let prev = null;
  blocks.forEach((b) => {
    let n = old.get(b.key);
    old.delete(b.key);
    if (n && n.dataset.sig !== b.sig) {
      // Section en cours de modification : gardée jusqu'à « Enregistrer »
      // ou « Annuler ».
      if (n.dataset.editing) {
        /* reconstruite à la fermeture */
      } else if (busy(n)) {
        deferred = true;
      } else {
        const fresh = b.build();
        fresh.dataset.block = b.key;
        fresh.dataset.sig = b.sig;
        n.replaceWith(fresh);
        n = fresh;
      }
    } else if (!n) {
      n = b.build();
      n.dataset.block = b.key;
      n.dataset.sig = b.sig;
    }
    const ref = prev ? prev.nextElementSibling : parent.firstElementChild;
    if (ref !== n) parent.insertBefore(n, ref);
    prev = n;
  });
  old.forEach((n) => n.remove());
}

function pickSectionTab(n) {
  tabState[page + "#sections"] = n;
  const bar = [...main.children].find((c) => c.classList.contains("section-tabs"));
  if (bar) [...bar.children].forEach((b, j) => b.setAttribute("aria-selected", String(j === n)));
  [...main.children].filter((c) => c.dataset.pane !== undefined).forEach((x) => (x.hidden = Number(x.dataset.pane) !== n));
}

document.addEventListener("focusout", () =>
  setTimeout(() => {
    if (deferred && lastStatus) show(lastStatus);
  }, 0),
);

// Assistant remplacé, à la même adresse, par le tableau de bord de l'identité
// créée (`deploiement.packaging#ligne-de-commande`) : page rechargée.
let inSetup = false;
function show(status) {
  if (inSetup && !status["_assistant"]) return location.reload();
  inSetup = !!status["_assistant"];
  lastStatus = status;
  if (engineUp !== null) showLive(engineUp);
  modeSwitch(status);
  refreshPanel(status);
  if (!signaled) {
    signaled = true;
    if (status["à signaler"]) toast(status["à signaler"], "ok");
  }
  // Pas de redessin pendant qu'un panneau est ouvert, ni de perte de saisie
  // dans un filtre de tableau.
  const focused = document.activeElement;
  const filterKey = focused && focused.dataset ? focused.dataset.filterKey : undefined;
  // Saisie dans un formulaire de section (réutilisé d'un rafraîchissement à
  // l'autre) : focus et curseur rendus après le redessin.
  const typing = focused && filterKey === undefined && /^(INPUT|TEXTAREA|SELECT)$/.test(focused.tagName) && main.contains(focused) ? focused : null;
  const sel = typing && typeof typing.selectionStart === "number" ? [typing.selectionStart, typing.selectionEnd] : null;
  setTimeout(() => {
    if (typing && document.contains(typing) && document.activeElement !== typing) {
      typing.focus();
      if (sel) try { typing.setSelectionRange(sel[0], sel[1]); } catch (e) { /* champ sans sélection */ }
    }
  }, 0);
  const caret = filterKey !== undefined ? focused.selectionStart : 0;
  setTimeout(() => {
    if (filterKey === undefined) return;
    const q = [...document.querySelectorAll("input.table-filter")].find((x) => x.dataset.filterKey === filterKey);
    if (q) {
      q.focus();
      try { q.setSelectionRange(caret, caret); } catch (e) { /* champ de date */ }
    }
  }, 0);
  document.getElementById("title").textContent = status["titre"] || "S3m";
  document.title = status["titre"] || "S3m";
  const pages = pagesOf(status);
  if (!page || !pages.some((p) => p.id === page)) {
    let saved = null;
    try {
      saved = sessionStorage.getItem("s3m-page");
    } catch (e) {
      /* stockage indisponible */
    }
    const want = linkedPage || saved;
    page = pages.some((p) => p.id === want) ? want : pages[0].id;
  }
  menu(pages);
  const p = pages.find((x) => x.id === page);
  const wanted = p.actions === null ? null : [...(p.actions || []), ...(p.extra || [])];
  // Une action se désigne par son `nom`, ou par son `id` (plusieurs `_aller`).
  const pageActions = (status["actions"] || []).filter((a) => !(a["section"] in status)).filter((a) => wanted === null || wanted.includes(a["nom"]) || (a["id"] && wanted.includes(a["id"])));
  // `mise_en_avant` : en bandeau en haut de l'écran (ex. modifications en
  // attente à appliquer), pas avec les autres actions.
  const highlighted = pageActions.filter((a) => a["mise_en_avant"]);
  const actions = pageActions.filter((a) => !a["mise_en_avant"]);
  // Défilement horizontal des sections conservé d'un rafraîchissement à l'autre.
  const scrolls = {};
  main.querySelectorAll("[data-scroll-key]").forEach((x) => (scrolls[x.dataset.scrollKey] = x.scrollLeft));
  // Défilement vertical : la page ne remonte pas pendant la mise à jour.
  const pageY = window.scrollY;
  main.style.minHeight = main.offsetHeight + "px";
  deferred = false;
  // Les formulaires ne sont reconstruits que s'ils changent, et restent dans
  // la page entre deux rafraîchissements : saisie et focus préservés ; en
  // cours de saisie, ils attendent la fin de la saisie.
  const key = page + JSON.stringify(actions);
  let keep = document.getElementById("actions");
  if (keep && key !== actionsKey) {
    if (keep.dataset.page === page && busy(keep)) {
      deferred = true;
    } else {
      keep.remove();
      keep = null;
    }
  }
  // Écran intégré (`cadre`, ex. la carte) : gardé entre deux rafraîchissements
  // (zoom et position conservés).
  let frame = document.getElementById("frame");
  // Cadre dont un import est en cours (Explorateur) : caché, pas supprimé,
  // pendant la visite d'une autre page ; repris au retour (jamais déplacé :
  // un cadre déplacé se recharge).
  if (frame && frame.dataset.page !== page) {
    if (frameImporting(frame)) {
      frame.hidden = true;
      frame.id = "frame-parked";
    } else {
      frame.remove();
    }
    frame = null;
  }
  let parked = document.getElementById("frame-parked");
  if (parked && parked.dataset.page === page && !frame) {
    parked.hidden = false;
    parked.id = "frame";
    frame = parked;
    parked = null;
  }
  // Mise à jour chirurgicale : chaque bloc (bandeau, cartes, section…) a une
  // clé et la signature des données qu'il affiche ; seuls les blocs dont les
  // données changent sont reconstruits, en place.
  [...main.children].forEach((c) => c !== keep && c !== frame && c !== parked && c.dataset.block === undefined && c.remove());
  const salt = JSON.stringify([page, expert]);
  const blocks = [];
  const add = (k, data, build) => blocks.push({ key: page + "\u0000" + k, sig: salt + JSON.stringify(data === undefined ? null : data), build });
  // `bandeau` : un objet, ou une liste de bandeaux.
  // `sauf` : écran où il serait en double (il y mène).
  [].concat(status["bandeau"] || [])
    .filter((b) => b["sauf"] !== page)
    .forEach((b, i) => add("bandeau:" + i, b, () => bannerNode(b)));
  // Import en cours dans un cadre caché : avancement, retour d'un clic.
  if (parked && frameImporting(parked)) {
    let text = "";
    try {
      const st = parked.contentDocument.getElementById("status");
      text = st ? st.textContent : "";
    } catch (_) {
      /* sans effet */
    }
    const target = parked.dataset.page;
    add("import", [text, target], () => {
      const b = el("p", T("label.import_running") + (text ? " — " + text : ""), "callout import-running");
      b.addEventListener("click", () => go(target));
      return b;
    });
  }
  // Titre du groupe et onglets de ses écrans ; un écran seul : son titre.
  const siblings = p["groupe"] ? pages.filter((x) => x["groupe"] === p["groupe"]) : [p];
  const tabbed = siblings.length > 1 || (p["groupe"] && p["groupe"] !== p.titre);
  if (pages.length > 1) add("titre", tabbed ? p["groupe"] : p.titre, () => el("h2", tabbed ? p["groupe"] : p.titre, "page-title"));
  if (tabbed) add("écrans", siblings.map((x) => [x.id, x.titre]), () => screenTabs(siblings));
  if (highlighted.length) {
    add("mise en avant", highlighted, () => {
      const b = el("section", undefined, "callout");
      const row = el("div", undefined, "callout-forms");
      highlighted.forEach((a) => row.appendChild(actionForm(a)));
      b.appendChild(row);
      return b;
    });
  }
  if (p["résumé"] && Array.isArray(status["résumé"])) {
    // Carte menant à un écran masqué en mode simple : masquée aussi.
    const shown = status["résumé"].filter((c) => expert || !c["page"] || pages.some((x) => x.id === c["page"]));
    add("résumé", shown, () => cards(shown));
  }
  const mapPage = pages.find((x) => x["cadre"] === "map.html");
  // Inutile si la carte est un onglet voisin.
  if (status["carte"] && p.carte && !(mapPage && p.groupe && mapPage.groupe === p.groupe)) {
    add("carte", mapPage ? mapPage.id : null, () => {
      const s = el("section");
      const b = el("button", "Ouvrir la carte du monde");
      b.addEventListener("click", () =>
        mapPage ? go(mapPage.id) : window.open("map.html#token=" + encodeURIComponent(token), "_blank", "noopener"),
      );
      s.appendChild(b);
      return s;
    });
  }
  if (p["cadre"] && !frame) {
    frame = el("iframe", undefined, "frame");
    frame.id = "frame";
    frame.dataset.page = page;
    frame.title = p.titre;
    frame.src = p["cadre"] + "#token=" + encodeURIComponent(token);
    main.appendChild(frame);
  }
  if (p["cadre"]) {
    add("plein écran", p["cadre"], () => {
      const full = el("a", "Ouvrir en plein écran", "frame-link");
      full.href = p["cadre"] + "#token=" + encodeURIComponent(token);
      full.target = "_blank";
      full.rel = "noopener";
      return full;
    });
  }
  formCacheNext = new Map();
  const section = (k) => ({
    key: page + "\u0000s:" + k,
    sig: salt + JSON.stringify([status[k], settingsOf(status, k), (p["configurer"] || {})[k] || null, status["page des réglages"] || null]),
    build: () => {
      const s = el("section");
      s.dataset.scrollKey = page + "/" + k;
      s.dataset.section = k;
      const v = status[k];
      const list = settingsOf(status, k);
      if (list.length) {
        // Réglages affichés et modifiés au même endroit.
        const head = el("div", undefined, "section-head");
        const b = el("button", "Modifier", "secondary small");
        b.type = "button";
        b.addEventListener("click", () => editSection(s, v, k, list));
        head.append(labelEl("h2", k), b);
        const body = settingsBody(v, k, list, null);
        body.classList.add("section-content");
        s.append(head, body);
        return s;
      }
      if (v && typeof v === "object" && v["_repliable"]) {
        // Section repliable ; l'état est retenu dans ce navigateur.
        const d = el("details", undefined, "foldable");
        const sum = el("summary");
        sum.appendChild(labelEl("span", k));
        d.appendChild(sum);
        let open = true;
        try {
          open = localStorage.getItem("s3m-fold:" + k) !== "0";
        } catch (e) {
          /* ouvert */
        }
        d.open = open;
        d.addEventListener("toggle", () => {
          try {
            localStorage.setItem("s3m-fold:" + k, d.open ? "1" : "0");
          } catch (e) {
            /* sans effet */
          }
        });
        d.appendChild(render(v, k));
        s.appendChild(d);
      } else {
        s.appendChild(labelEl("h2", k));
        s.appendChild(render(v, k));
      }
      // `configurer` : { section: onglet } — bouton vers la page des réglages
      // (Nœud d'une version antérieure, administré à distance).
      const tab = (p["configurer"] || {})[k];
      if (tab) s.appendChild(goButton("Configurer", status["page des réglages"] || "configuration", tab, "secondary small configure"));
      return s;
    },
  });
  p.sections.filter((k) => k in status).forEach((k) => blocks.push(section(k)));
  // Onglets de sections ; l'onglet ouvert est retenu. Chaque volet garde
  // ses sections d'un rafraîchissement à l'autre.
  const groups = p["onglets de sections"] || [];
  if (groups.length) {
    add("onglets", groups.map((g) => g.titre), () => {
      const tabs = el("div", undefined, "tabs section-tabs");
      tabs.setAttribute("role", "tablist");
      groups.forEach((g, n) => {
        const b = el("button", g.titre, "tab");
        b.type = "button";
        b.setAttribute("role", "tab");
        b.addEventListener("click", () => pickSectionTab(n));
        tabs.appendChild(b);
      });
      return tabs;
    });
    groups.forEach((g, n) =>
      add("volet:" + n, g.titre, () => {
        const pane = el("div");
        pane.dataset.pane = String(n);
        return pane;
      }),
    );
  }
  reconcile(main, blocks);
  groups.forEach((g, n) => {
    const pane = [...main.children].find((c) => c.dataset.block === page + "\u0000volet:" + n);
    if (pane) reconcile(pane, (g.sections || []).filter((k) => k in status).map(section));
  });
  if (aim && aim.section && !aim.until) {
    const n = groups.findIndex((g) => (g.sections || []).includes(aim.section));
    if (n >= 0) tabState[page + "#sections"] = n;
  }
  // Après le redessin (actions comprises) et la remise du défilement.
  if (aim) setTimeout(placeAim, 0);
  if (groups.length) pickSectionTab(Math.min(tabState[page + "#sections"] || 0, groups.length - 1));
  // Formulaires des sections gardées telles quelles : toujours en cache.
  formCache.forEach((f, k) => {
    if (!formCacheNext.has(k) && main.contains(f)) formCacheNext.set(k, f);
  });
  formCache = formCacheNext;
  main.querySelectorAll("[data-scroll-key]").forEach((x) => {
    if (scrolls[x.dataset.scrollKey]) x.scrollLeft = scrolls[x.dataset.scrollKey];
  });
  main.style.minHeight = "";
  if (page === shownPage) window.scrollTo(0, pageY);
  shownPage = page;
  if (!keep && actions.length) {
    const s = el("section");
    s.id = "actions";
    s.dataset.page = page;
    // `titre des actions` : nom propre à l'écran.
    s.appendChild(el("h2", p["titre des actions"] || "Actions"));
    if (p["onglets"] && actions.length > 1) {
      // Une sous-section par onglet ; l'onglet ouvert est retenu.
      const tabs = el("div", undefined, "tabs");
      tabs.setAttribute("role", "tablist");
      const name = (a) => (a["titre"] || a["libellé"] || a["nom"]).replace(/^Configuration — /, "");
      // Formulaires de même nom réunis dans un seul onglet.
      const groupsByName = [];
      actions.forEach((a) => {
        const g = groupsByName.find((x) => x.name === name(a));
        if (g) g.list.push(a);
        else groupsByName.push({ name: name(a), list: [a] });
      });
      const panes = groupsByName.map((g) => {
        const pane = el("div", undefined, "tab-pane");
        g.list.forEach((a) => pane.appendChild(actionForm(a)));
        pane.hidden = true;
        return pane;
      });
      const tabActions = groupsByName.map((g) => g.list[0]);
      const pick = (n) => {
        tabState[page] = n;
        [...tabs.children].forEach((b, j) => b.setAttribute("aria-selected", String(j === n)));
        panes.forEach((x, j) => (x.hidden = j !== n));
      };
      tabActions.forEach((a, n) => {
        const b = el("button", name(a), "tab");
        b.type = "button";
        b.setAttribute("role", "tab");
        b.addEventListener("click", () => pick(n));
        tabs.appendChild(b);
      });
      s.appendChild(tabs);
      panes.forEach((x) => {
        const h = x.querySelector("h3");
        if (h) h.remove();
        s.appendChild(x);
      });
      const wanted = pendingTab ? groupsByName.findIndex((g) => g.name === pendingTab) : -1;
      pendingTab = null;
      pick(wanted >= 0 ? wanted : Math.min(tabState[page] || 0, actions.length - 1));
    } else {
      actions.forEach((a) => s.appendChild(actionForm(a)));
    }
    main.appendChild(s);
    actionsKey = key;
  }
}

async function refresh() {
  const r = await fetch("/api/status", { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) {
    live.textContent = "accès refusé : ouvrez une fois le tableau de bord depuis S3m (icône ou adresse affichée au démarrage)";
    live.className = "error";
    return;
  }
  show(await r.json());
}

// En-tête : moteur joint par cette page et, sur le Connecteur, état du Nœud
// (`deploiement.packaging#organisation`). Moteur arrêté : celui du Nœud est
// inconnu, il n'est pas affiché. `moteur` = "noeud" : la page est celle du
// Nœud, un seul état.
let engineUp = null;
function showLive(up) {
  engineUp = up;
  const st = lastStatus || {};
  const part = (text, cls) => el("span", text, cls);
  const parts = [];
  if (st["moteur"] === "noeud") {
    parts.push(up ? part("● Nœud en ligne", "online") : part("● Nœud hors ligne — nouvelle tentative…", "offline"));
  } else {
    parts.push(up ? part("● S3m actif", "online") : part("● S3m arrêté — nouvelle tentative…", "offline"));
    if (up && "nœud en ligne" in st) {
      const n = st["nœud en ligne"];
      if (st["connexion au nœud en attente"]) parts.push(part("● Connexion au Nœud en attente de votre preuve d'identité"));
      else if (st["rattachement refusé"]) parts.push(part("● Rattachement refusé par votre Nœud", "offline"));
      else parts.push(n === true ? part("● Nœud en ligne", "online") : n === false ? part("● Nœud hors ligne", "offline") : part("● Nœud : vérification…"));
    }
  }
  live.className = "";
  live.replaceChildren(...parts);
}

function connect() {
  const ws = new WebSocket("ws://" + location.host + "/api/ws");
  ws.onopen = () => {
    ws.send(token);
    showLive(true);
  };
  ws.onmessage = (m) => show(JSON.parse(m.data));
  ws.onclose = () => {
    showLive(false);
    setTimeout(connect, 3000);
  };
}

refresh().then(connect);
