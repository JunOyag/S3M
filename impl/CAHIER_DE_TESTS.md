# Cahier de tests — fiabilité de S3m

Version initiale du 2026-11-25 ; mise à jour du 2026-12-16 (commit source
`6b02a5c`, branche `docs/resync-implementation`). Objectif : démontrer la fiabilité du système sur un
réseau réel (30 Nœuds locaux au minimum, puis plusieurs machines et sites)
et faire apparaître les améliorations importantes ou critiques à cadrer.

## Conventions

- **Priorité** : P0 critique (perte ou fuite de données, compromission) ·
  P1 majeure (indisponibilité durable, réparation manuelle) · P2 notable
  (dégradation, confort).
- **Couverture actuelle** : ✅ test automatisé existant · 🟡 partielle
  (logique testée, jamais en conditions réelles) · ❌ aucune · ⚠ lacune
  connue : le résultat attendu n'est pas atteint aujourd'hui (amélioration
  à cadrer, voir la synthèse finale).
- **Trois niveaux de preuve, jamais déduits l'un de l'autre** (depuis le
  2026-12-16) : ✅ `fichier::test` = test unitaire ou d'intégration
  (`cargo test`) · `E2E ✅ CAS-NN` = essai de bout en bout automatisé
  (`tests/integration/`, Docker, un seul hôte), campagne du 2026-12-09
  menée **avec `correctifs-proposes.patch`**, intégré à `main` le
  2026-12-16 (`1f106a3`) puis campagne rejouée (voir « Campagne de bout en
  bout de décembre ») · « réel » = essai sur réseau
  réel (plusieurs machines ; 🟡 réel = pas encore fait).
- **Constat** à consigner pour chaque essai : date, version, topologie,
  durée, résultat (conforme / non conforme), journaux des Nœuds et de S3m,
  captures du tableau de bord.
- Sauf mention contraire, chaque essai commence sur un réseau stable :
  dispersion à jour (« Stockage et protection »), annuaire persisté depuis
  au moins 10 minutes, Connecteurs « À jour ».
- Les essais destructifs se font sur les Nœuds de test (`D:\nodes\…`), jamais
  sur un Nœud portant des données réelles.

---

## 1. Volumes (stockage physique d'un Nœud)

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| VOL-01 | P0 | Supprimer le dossier d'un volume pendant que le Nœud tourne | Maintenance sous 30 s, Utilisateurs prévenus, blocs reconstruits depuis la parité, fin de maintenance annoncée, aucune donnée perdue si tout était dispersé | ✅ `maintenance::a_deleted_volume_is_rebuilt_from_the_network` · E2E ✅ ADM-05, ADM-07 · 🟡 réel |
| VOL-02 | P0 | Même suppression, Nœud arrêté, puis redémarrage | Le Nœud démarre, détecte la perte, même suite que VOL-01 | ✅ `disk_faults::a_deleted_volume_folder_does_not_prevent_startup` · 🟡 réel |
| VOL-03 | P0 | « Ransomware » côté Nœud : chiffrer/écraser le contenu de tous les fichiers conteneurs (tailles inchangées) | Scrubbing : blocs altérés détectés, alerte « Blocs altérés / remplacer le disque », reconstruction depuis la parité, lectures du Connecteur toujours justes (hash vérifié) | ✅ `maintenance::a_burst_of_corrupted_blocks_triggers_a_full_repair` (2026-11-25, `62cc5be`) · E2E ✅ COR-01, COR-03 · 🟡 réel |
| VOL-04 | P0 | Altérer quelques octets d'un bloc précis | Le Connecteur rejette le bloc (hash), lit la version reconstruite, signale l'incident ; le Nœud répare sa copie | ✅ `integrity::*`, `repairs::*`, `maintenance::a_block_sent_again_only_replaces_an_altered_copy_of_the_same_user` · E2E ✅ COR-01 à COR-03 · 🟡 réel |
| VOL-05 | P0 | Perte simultanée du volume et de plus de `coef × k` partenaires d'un même stripe | Blocs déclarés irrécupérables, nombre exact annoncé aux Utilisateurs ; aucun bloc faux servi | ❌ |
| VOL-06 | P1 | Débrancher le disque d'un volume (ou changer sa lettre) | Alerte « Volume introuvable », rien n'est oublié ni reconstruit, aucune allocation sur ce volume ; rebrancher efface l'alerte | ✅ `disk_faults::an_unplugged_disk_is_reported_without_forgetting_its_blocks` · 🟡 réel |
| VOL-07 | P1 | Disque plein (remplir le disque hors S3m) | Alerte « Disque plein », refus propres des écritures, aucune corruption de la base | ❌ |
| VOL-08 | P1 | Droits retirés sur le dossier du volume | Alerte « Accès refusé » avec conduite à tenir | ❌ |
| VOL-09 | P1 | Supprimer ou corrompre la base SQLite (`store.sqlite`) en gardant les conteneurs | Démarrage refusé avec message clair, ou reconstruction de l'index depuis les conteneurs ; jamais de perte silencieuse | ✅ `disk_faults::a_lost_or_corrupted_*` (2026-11-25, `079963a`) · 🟡 réel |
| VOL-10 | P1 | Coupure de courant pendant des écritures (tuer le processus en boucle pendant un envoi massif) | Base et conteneurs cohérents au redémarrage, blocs en attente repris (`reconcile`) | E2E ✅ CHA-01 (Nœud tué trois fois pendant une rafale d'écritures) · 🟡 réel |
| VOL-11 | P1 | Erreurs de lecture intermittentes (disque défaillant simulé) | Alerte « Erreurs de lecture » avec compteur, lectures servies par reconstruction | ❌ (difficile à simuler : prévoir un volume sur disque virtuel défaillant) |
| VOL-12 | P2 | Ajout, vidage, retrait, déclaration « perdu » d'un volume en charge | Blocs déplacés ou reconstruits, aucune interruption de service | ✅ `volumes::*` · 🟡 réel |
| VOL-13 | P2 | Import d'un ancien volume (disque déplacé) | Blocs reconnus réintégrés, inconnus ignorés | ✅ · 🟡 réel |

## 2. Nœuds

### 2.1 Pannes et destruction

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| NOD-01 | P0 | Destruction complète d'un Nœud (dossier effacé), recréation avec sa seed | Sauvegarde retrouvée dans l'annuaire, Utilisateurs et partenaires repris, fichiers reconstruits, Connecteurs revenus sans action | 🟡 réel échoué le 2026-11-24 (annuaire perdu), pas rejoué depuis (non vérifié) · ✅ `recovery::node_restored_from_seed_alone_recovers_users_partners_and_every_block` · E2E ✅ PER-01, PER-02 (2026-12-09 ; le correctif du quota restauré, premier échec de PER-01, n'existe que dans `correctifs-proposes.patch`) |
| NOD-02 | P0 | Même destruction **et** redémarrage simultané de tout le réseau | Annuaire rechargé depuis le disque de chaque Nœud ; NOD-01 réussit | ✅ `dht_records::*` · 🟡 réel |
| NOD-03 | P0 | Destruction d'un Nœud sans recréation | Ses Utilisateurs basculent en écriture d'urgence et lecture de secours ; les partenaires replacent leurs fragments ; purge des fragments du Nœud disparu après 6 mois | 🟡 |
| NOD-04 | P1 | Nœud arrêté 7 mois puis redémarré | Aucun Utilisateur supprimé (temps d'arrêt rendu), partenariats repris ou remplacés | ✅ `inactivity::a_stopped_node_gives_its_downtime_back` · ❌ réel |
| NOD-05 | P1 | Coupure réseau d'un Nœud 1 h, 24 h, 8 jours | Connecteurs en mode hors ligne puis resynchronisés ; partenaires : manquements comptés sans exclusion abusive | 🟡 |
| NOD-06 | P1 | Changement d'adresse IP / NAT du Nœud | Connecteurs le retrouvent via l'annuaire ou le réseau local | ✅ `node_moved`, `nat` |
| NOD-07 | P2 | Horloge du Nœud décalée (±1 h, +1 an) | Aucune suppression ni expiration en masse ; signatures et avis rejoués refusés | ✅ `clock_guard::*` (2026-11-25, `f466f77`) · ❌ réel |

### 2.2 Compromission et implémentations pirates

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| NOD-10 | P0 | Partenaire qui jette les fragments reçus et répond « introuvable » | Manquements, retrait après 3, fragments replacés | ✅ `upkeep::*`, `exchange` · E2E ✅ FRA-04 |
| NOD-11 | P0 | Partenaire qui renvoie des données fausses aux contrôles (PoS) | Fraude détectée, liste noire, réparation immédiate | ✅ · E2E ✅ FRA-01 à FRA-03 |
| NOD-12 | P0 | Partenaire qui garde seulement les hash et recalcule les réponses | Impossible : le contrôle porte sur un nonce frais ; fraude détectée | ✅ |
| NOD-13 | P0 | Nœud principal malveillant servant une **ancienne** racine (retour arrière) | Risque assumé (§3.12) : documenter ce que voit l'Utilisateur ; le Connecteur qui connaît une racine plus récente doit le signaler | ✅ `rollback::*` (2026-11-25, `0da3d3d`) · ❌ réel |
| NOD-14 | P0 | Nœud principal qui lit les données de ses Utilisateurs | Impossible : blocs chiffrés de bout en bout, descripteur de racine illisible | ✅ (cryptographie) · ❌ audit externe |
| NOD-15 | P1 | Nœud Sybil : 20 identités de partenaires sur une même machine | Limite par sous-réseau (si activée), coût VDF par identité | ✅ `partnering` (sous-réseau) |
| NOD-16 | P1 | Partenaire qui promet de l'espace puis refuse (quota négocié non tenu) | Manquements, confiance réinitialisée, remplissage révélant la tricherie | ✅ |
| NOD-17 | P1 | Partenaire qui s'annonce « en maintenance » en permanence pour échapper aux manquements | Doit finir par être traité comme défaillant | ✅ `exchange::a_partner_maintenance_is_tolerated_once_a_week_for_a_day` (2026-11-25, `ca9c3b1`) |
| NOD-18 | P1 | Virus sur la machine d'un Nœud : vol de `node.seed` | Usurpation possible ; alerte de compromission et migration vers un Nœud de remplacement | 🟡 `canal-noeud` (alerte) |
| NOD-19 | P2 | Messages malformés / géants / en rafale (fuzzing du protocole) | Refus propres, pas de panne ni de fuite mémoire | ❌ |

## 3. Redondance et réparation

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| RED-01 | P0 | Arrêt simultané de `coef × k` partenaires d'un stripe (limite tolérée) | Lecture et reconstruction toujours possibles | ✅ `erasure` · E2E ✅ ABS-02, ABS-03 · 🟡 réel |
| RED-02 | P0 | Un partenaire de plus que la limite | Blocs signalés irrécupérables, sans donnée fausse | E2E ✅ CHA-04 (moins de k fragments : échec explicite, jamais de contenu faux) · ❌ réel |
| RED-03 | P0 | Délai entre réception d'un bloc et sa dispersion (bloc seul chez le Nœud) | Mesurer la fenêtre ; une perte du Nœud pendant cette fenêtre perd le bloc sauf si le Connecteur en a une copie | ✅ `unsent::*` (2026-11-25, `b69bb10`) ; reste la P2 « copie locale abandonnée au-delà de Q_max » ci-dessous |
| RED-04 | P1 | Disparition lente de partenaires (10 % par jour) | Replacement continu, redondance maintenue | 🟡 |
| RED-05 | P1 | Réseau trop petit (moins de `k × (1 + coef)` partenaires joignables) | Confirmations insuffisantes signalées clairement, aucune perte | 🟡 |
| RED-06 | P2 | Mesure : délai de dispersion d'un fichier de 1 Gio, de 10 000 petits fichiers | Valeurs de référence consignées | ❌ |

## 4. Annuaire (DHT)

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| DHT-01 | P0 | Redémarrage de tous les Nœuds | Entrées rechargées depuis le disque, aucune perte | ✅ `dht_records` · E2E ✅ CHA-03 |
| DHT-02 | P0 | Entrée falsifiée ou rejouée (mauvaise signature, ancienne version) | Rejetée à la lecture | ✅ |
| DHT-03 | P1 | Entrée User absente (> 6 mois) | Appareil neuf : Nœud retrouvé par identité ou empreinte, sel et racine rendus par le Nœud | ✅ unitaires · ❌ bout en bout |
| DHT-04 | P1 | Éclipse : un attaquant contrôle tous les voisins d'une clé | Lecture échoue ou rend une entrée signée valide ; jamais une entrée forgée | ❌ |
| DHT-05 | P1 | Partition réseau (deux moitiés pendant 1 h) puis réunion | Convergence des entrées, aucune incohérence durable | ❌ |
| DHT-07 | P1 | Adresse IPv6 filtrée par la box, ou changement de préfixe | Jamais publiée sans la connexion réelle d'un autre Nœud ; retirée dès qu'elle disparaît | ✅ `reach6`, `nat` · E2E ✅ V6-00 (publication ; filtrage et changement de préfixe : unitaires seulement) · 🟡 réel |
| DHT-08 | P1 | Nœud ou Connecteur sans IPv4, pair sans IPv6 | Fonctionnement normal en IPv6 ; joint par un relais à deux familles | E2E ✅ V6-01 à V6-04 (2026-12-29) · 🟡 réel |
| DHT-09 | P0 | Entrée signée mais datée loin dans l'avenir, reçue du réseau ou relue du disque | Refusée au-delà de 1 jour ; durée de vie toujours bornée ; une entrée valide la remplace | ✅ `dht::entries_dated_in_the_future_are_refused_beyond_the_clock_tolerance`, `dht_records::an_absurd_expiry_on_disk_is_bounded` (2026-12-31) |
| DHT-10 | P0 | Entrée valide signée par une autre clé, présentée sous la clé de recherche d'un Utilisateur, d'une fiche de dispersion ou de secours ; relue du disque | Refusée partout | ✅ `entries`, `dispersal`, `emergency`, `dht`, `dht_records::a_record_out_of_place_is_not_reloaded` (2027-01-01) |
| DHT-11 | P0 | Une seule origine remplit l'annuaire d'un Nœud | Les entrées des autres et celles du Nœud restent ; elle ne perd que les siennes | ✅ `dht_guard` (2027-01-01) |
| DHT-12 | P1 | Deux Nœuds rendent deux versions valides de la même entrée | La plus récente est lue | ✅ `partition::the_freshest_answer_wins_whoever_answers_first` (2027-01-01) |
| DHT-13 | P1 | Une machine ouvre beaucoup de connexions vers un Nœud | Limitée à sa part ; les autres entrent toujours | ✅ `doors` (2027-01-01) |
| DHT-06 | P2 | Aucun Nœud sur le réseau local, aucun pair connu | Message clair dans l'assistant ; saisie d'une adresse permet d'entrer | 🟡 |

## 5. Connecteur et données

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| CON-01 | P0 | Nœud injoignable pendant des écritures | Modifications gardées localement, écriture d'urgence chez les partenaires de secours, renvoi au retour du Nœud | ✅ `emergency`, `write_queue` · E2E ✅ IND-02 à IND-04, URG-01 à URG-03 · 🟡 réel |
| CON-02 | P0 | Ransomware côté utilisateur : chiffrer tout le dossier synchronisé | Les versions chiffrées sont envoyées ; il doit être possible de **revenir à une version antérieure** | ✅ `history::*`, `rollback::*` (2026-11-25, `5a9f6fe`, `0da3d3d`) · E2E ✅ VER-01, MAS-01 |
| CON-03 | P0 | Suppression accidentelle d'un dossier entier par l'utilisateur | Récupération possible pendant un délai (corbeille, versions) | ✅ `history::*` (versions, 30 j ; 2026-11-25, `5a9f6fe`) · E2E ✅ VER-01 |
| CON-04 | P0 | Lecture de secours, Nœud arrêté | Fichiers lisibles depuis la parité des partenaires | ✅ · E2E ✅ IND-01, URG-02 |
| CON-05 | P1 | Arrêt brutal du PC pendant un envoi | File d'écriture rejouée, aucun fichier tronqué côté Nœud | ✅ `write_queue` · E2E ✅ IND-03 (Connecteur tué) · 🟡 réel |
| CON-06 | P1 | Nœud recréé vide (sans restauration) | Message « fichiers introuvables chez votre Nœud », racine non transmise | ✅ `files_missing` |
| CON-07 | P1 | Disque du PC plein, dossier synchronisé déplacé ou supprimé | Erreur claire, aucune propagation de suppression non voulue | 🟡 dossier supprimé pendant que S3m est fermé : ✅ `cloud_folder::a_folder_lost_while_closed_does_not_empty_the_space` ; reste à faire |
| CON-09 | P0 | Sauvegarde par l'API S3 locale avec restic et rclone, puis panne du Nœud | Contenus identiques, restauration depuis les partenaires, écritures gardées en attente, accès refusé sans clé valable | ✅ `s3_api::*` · E2E ✅ S3-00 à S3-04 |
| CON-10 | P0 | API S3 ouverte aux autres machines, puis refermée | HTTPS et clé exigés, certificat vérifié, sauvegarde restic et rclone depuis une autre machine, plus rien une fois refermée | ✅ `s3_api::other_machines_need_https_the_right_certificate_and_a_key` · E2E ✅ S3-05 (2026-12-30) |
| CON-11 | P0 | Bucket posé sur un dossier hors de `/S3`, droits par clé et par bucket | Rien sans droit, lecture seule respectée, dossier suivi quand S3m le renomme, retrait sans perte de fichier | ✅ `s3_api::a_bucket_may_point_to_a_folder_and_each_key_has_its_rights`, `explorer::*` · E2E ✅ S3-06 (2026-12-30) |
| CON-12 | P0 | Portée de l'API S3 : ce PC, réseau local, Internet | Adresses d'Internet refusées en « Réseau local », certificat valable pour l'adresse publique en « Internet », rien d'ouvert en « Ce PC » | ✅ `s3_api::the_local_network_excludes_the_internet`, `s3_api::other_machines_need_https_the_right_certificate_and_a_key` · E2E ✅ S3-05 (2026-12-31) ; vraie box : à faire à la main |
| CON-13 | P1 | Clé d'accès S3 limitée dans le temps, puis renouvelée ; clé révoquée | Échéance annoncée, refus dès l'échéance, même secret après renouvellement ; révocation définitive et visible, secret effacé | ✅ `s3_api::an_expired_key_is_refused_until_its_validity_is_renewed`, `explorer::explorer_creates_uploads_reads_moves_and_deletes`, `dashboard_shared::row_buttons_send_what_they_target` |
| CON-14 | P0 | Bucket renommé ou supprimé depuis la page « API S3 » | Fichiers et droits suivent le nouveau nom ; un refus ne change rien ; « Supprimer » n'atteint ni un bucket relié, ni un autre dossier, ni `/S3` entier | ✅ `explorer::explorer_creates_uploads_reads_moves_and_deletes` |
| CON-08 | P2 | Libération d'espace puis réouverture hors ligne d'un fichier libéré | Message clair ; lecture de secours si possible | 🟡 |

## 6. Accès concurrents

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| CNC-01 | P0 | Deux appareils de la même identité modifient le même fichier en même temps | Conflit détecté, la plus récente gagne, l'autre gardée en « (conflit …) », rien de perdu | ✅ `drive` (rebase) · E2E ✅ DEV-02 · 🟡 réel |
| CNC-02 | P0 | Un appareil supprime un dossier que l'autre modifie | Les modifications ne sont pas perdues | ✅ · 🟡 réel |
| CNC-03 | P1 | Appareil hors ligne 2 semaines avec de nombreuses modifications, puis retour | Fusion complète, copies de conflit nommées | 🟡 |
| CNC-04 | P1 | Écritures d'urgence de deux appareils pendant la même panne du Nœud | Réconciliation sans perte au retour du Nœud | 🟡 |
| CNC-05 | P2 | Explorateur web et dossier synchronisé modifiés simultanément | Même comportement que CNC-01 | ❌ |

## 7. Partages

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| PAR-01 | P0 | Retrait d'un partage | Le destinataire ne lit plus rien, immédiatement | ✅ `shares` · E2E ✅ PAR-04 |
| PAR-02 | P0 | Destinataire qui tente d'écrire ou de lire hors du dossier partagé | Refusé | ✅ · E2E ✅ PAR-02 |
| PAR-03 | P1 | Partage expiré, débit de lecture excessif | Refus, limitation | ✅ |
| PAR-04 | P1 | Lien de partage transmis à un tiers | Documenter la portée (le porteur lit) | 🟡 |
| PAR-05 | P2 | Propriétaire supprimé pour inactivité | Partages caducs, message clair au destinataire | ❌ |
| PAR-06 | P0 | Invitation hybride (X25519 + ML-KEM) : code de contact manquant, altéré, ou d'un algorithme inconnu | Refus expliqué, jamais d'invitation affaiblie | ✅ `share`, `contact_card`, `share_rotation` · E2E ✅ CNT-01 (2026-12-29) |
| PAR-08 | P0 | Partage reçu contenant des noms impossibles (`..`, séparateurs) | Entrées écartées, reste du partage affiché, rien d'écrit hors du dossier synchronisé | ✅ `shares::*`, `cloud_folder::a_received_share_cannot_write_outside_its_folder` (vrai dossier Windows, 2026-12-31) ; noms qui changent de longueur en minuscules ✅ `cloud_folder::names_that_change_length_in_lowercase_open_normally` (2027-01-01) · ❌ lecteurs WinFsp et FUSE |
| PAR-09 | P1 | Utilisateur qui retire le partage d'un autre | Sans effet sur le partage visé | ✅ `share::a_user_cannot_revoke_the_share_of_another_user` (2026-12-31) |
| PAR-07 | P1 | QR code d'un code de contact lu par la caméra | Code complet lu en quelques secondes malgré le flou, l'angle et le bruit | ✅ `contact_card::a_code_is_split_into_small_qr_codes_that_give_it_back`, `dashboard_shared::*` · d'un Connecteur à l'autre dans Chrome le 2027-01-01, 4 caméras simulées avec défauts (2,5 à 15 s) · ✅ vraie caméra, essai de l'utilisateur le 2027-01-01 |
| PAR-10 | P2 | QR code de contact enregistré en image GIF, affiché puis filmé | Mêmes QR codes qu'à l'écran, 250 ms chacun, en boucle ; contact ajouté | ✅ `share_rotation::an_invitation_needs_the_contact_code_and_brings_back_the_owner_one` · téléchargé puis filmé par une caméra simulée dans Chrome le 2027-01-01 · ❌ vraie caméra et messagerie à essayer |

## 8. Identités utilisateur

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| IDE-01 | P0 | Appareil neuf, phrase de récupération seule, entrée User présente | Nœud trouvé automatiquement, fichiers lisibles | E2E ✅ DEV-00, FIC-08 · 🟡 réel |
| IDE-02 | P0 | Appareil neuf, phrase seule, entrée User expirée | Nœud saisi, sel et racine rendus par le Nœud, fichiers lisibles | ✅ unitaires · ❌ bout en bout |
| IDE-03 | P0 | Vol de la phrase de récupération | Le voleur lit tout ; il faut pouvoir **changer d'identité** en conservant ses fichiers | ✅ `rotation::*` (2026-11-25, `a1393dc`) · E2E ✅ ROT-01 |
| IDE-04 | P0 | Perte de la phrase et de tous les appareils | Données irrécupérables (assumé) : vérifier que l'utilisateur en est clairement prévenu à la création | ✅ avertissement à la création et rappel à l'accueil jusqu'à la vérification : `phrase::the_assistant_hides_the_phrase_until_asked`, `phrase_backup::*` (2027-01-01) |
| IDE-05 | P1 | Utilisateur inactif au-delà de sa durée | Supprimé avec ses fragments ; éternel jamais supprimé | ✅ `inactivity::*` · ❌ réel |
| IDE-06 | P1 | Plusieurs identités sur un même PC, archivage, réactivation, suppression | Aucune fuite entre identités, lecteurs distincts | 🟡 |
| IDE-07 | P2 | Reprise d'une identité sur un Nœud qui l'a supprimée | Traitée comme nouvelle, message clair | ❌ |
| IDE-08 | P0 | Phrase notée puis vérifiée (4 mots, ou 24 avec une faute de copie) | Plus jamais affichée ensuite, mot juste donné pour corriger le papier | ✅ `phrase_backup::*` (protocole et Nœud), `rotation::*` · page parcourue dans Chrome le 2027-01-01 |
| IDE-09 | P0 | Historique des affichages effacé ou modifié sur le disque | Signalé, phrase plus affichée, lignes retrouvées depuis les autres appareils | ✅ `phrase_history::*`, `contacts_sync::*`, `phrase_backup::a_node_without_its_history_does_not_show_its_phrase` (2027-01-01) |
| IDE-10 | P0 | « Afficher ma phrase » sous Windows, session avec code, empreinte ou mot de passe | Windows le demande ; refus ou annulation : rien d'affiché, rien d'inscrit | ✅ refus simulé (`phrase_backup::a_refused_windows_prompt_shows_and_records_nothing`) · ❌ vraie demande à essayer |
| IDE-11 | P1 | Fiche à imprimer | Une page, 24 cases vides, aucun mot de la phrase | ✅ `phrase_backup::the_sheet_has_empty_boxes_and_never_the_words` · Chrome le 2027-01-01 · ❌ imprimante réelle |
| IDE-12 | P1 | 24 mots saisis ou collés dans la grille (vérifier, reprendre, ressaisir) | Aucun mot ne déborde dans la case suivante, retour arrière efface, collage de toute la phrase, 12 mots acceptés à la reprise | ✅ `dashboard_shared::*` (`test.js`), `phrase_backup::a_phrase_to_restore_opens_a_grid_that_can_be_pasted_into` · assistants du Nœud et du Connecteur parcourus dans Chrome le 2027-01-01 |

## 9. Administration et exploitation

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| ADM-01 | P0 | Accès au tableau de bord du Nœud depuis le réseau sans 2FA | Refusé | ✅ · E2E ✅ API-C3, API-N3 (API injoignable depuis le réseau) |
| ADM-02 | P1 | Mise à jour d'un Nœud sur 30 avec une version plus récente | Compatibilité des messages (champs ajoutés ignorés par les anciens) | 🟡 |
| ADM-03 | P1 | Alerte disque, maintenance, messages : l'opérateur absent du tableau de bord les reçoit-il ? | Notification hors tableau de bord (courriel, barre des tâches) | ✅ `alerts::*` (fenêtre, webhook, courriel ; 2026-11-25, `a0b9796`) · ❌ réel |
| ADM-04 | P2 | Montée en charge : 100 Utilisateurs, 1 To par Nœud | Temps de cycle, mémoire, taille de l'annuaire consignés | ❌ |
| ADM-05 | P0 | Clé de sécurité à la place du code (Nœud, compte Utilisateur, administration à distance) : enregistrement, action critique, retrait, clé copiée, réponse rejouée ou d'une autre page | Action immédiate avec la bonne clé, refus sinon, 72 h ou 7 jours sans facteur | ✅ `webauthn::*`, `operator_keys::*`, `security_keys::*`, `exchange::*` · essai dans Chrome avec un authentificateur virtuel (2026-12-24) · ❌ réel (clé USB, Windows Hello, Touch ID ; Safari, Firefox) |
| ADM-06 | P0 | Copie du dossier de données d'un Nœud sans sa phrase | Aucun secret lisible (SMTP, webhook, MFA) | ✅ `secrets::*` |
| ADM-07 | P1 | Nœud réinstallé avec ses seuls 24 mots | Réglages publiés retrouvés, 2FA à scanner de nouveau | ✅ `secrets::a_new_installation_gets_the_published_settings_back` · ❌ réel |
| ADM-09 | P0 | Essais répétés sur le canal d'administration (phrase, code, appairage), depuis une ou plusieurs adresses | Seules les adresses en cause sont bloquées ; 100 échecs par jour au plus pour les adresses inconnues ; l'opérateur garde l'accès | ✅ `admin::failed_logins_block_their_own_address_only`, `admin::many_addresses_together_are_limited_but_not_a_known_one`, `appairage::failed_logins_from_one_address_leave_the_channel_open_to_another` (vraies connexions, 2026-12-31) · ❌ réel |
| ADM-08 | P1 | Processeur, mémoire ou disque au-delà du seuil | Une seule alerte, par les canaux réglés | ✅ `monitoring::*`, `daemon::alert_limits_apply_at_once_and_reach_the_alerts` · ❌ réel (température, conteneur Linux) |

---

## Synthèse : améliorations à cadrer

Classées par priorité, issues des lacunes ⚠ relevées le 2026-11-25. Toutes
réalisées le jour même : voir « Campagne du 2026-11-25 » ci-dessous.

| Rang | Priorité | Amélioration | Essais |
|---|---|---|---|
| 1 | P0 | **Historique et retour arrière** : garder les racines passées pendant une durée (30 jours par exemple), corbeille, restauration d'un dossier à une date ; protéger cet historique de « Libérer les anciennes versions » | CON-02, CON-03 |
| 2 | P0 | **Rotation d'identité utilisateur** après vol de la phrase : nouvelle identité qui reprend les fichiers, ancienne révoquée | IDE-03 |
| 3 | P0 | **Renvoi des blocs non dispersés** : le Connecteur garde ses blocs jusqu'à confirmation de dispersion et les renvoie si le Nœud les a perdus | RED-03, VOL-05 |
| 4 | P0 | **Altération massive** : passer en maintenance quand le scrubbing ou les lectures trouvent beaucoup de blocs altérés (ransomware côté Nœud), relecture complète immédiate | VOL-03 |
| 5 | P1 | **Garde-fou d'horloge** : refuser les suppressions et expirations après un saut d'horloge anormal | NOD-07 |
| 6 | P1 | **Détection du retour arrière** de racine par le Connecteur | NOD-13 |
| 7 | P1 | **Limite des maintenances déclarées** par un partenaire (durée, fréquence) | NOD-17 |
| 8 | P1 | **Reconstruction de la base** du stockage depuis les conteneurs | VOL-09 |
| 9 | P1 | **Alertes hors tableau de bord** pour l'opérateur (notification, courriel) | ADM-03 |
| 10 | P2 | Fuzzing du protocole, essais de partition et d'éclipse de l'annuaire, mesures de performance | NOD-19, DHT-04, DHT-05, RED-06, ADM-04 |

## Mise en œuvre

- Les essais ✅ sont rejoués à chaque modification (`cargo test` dans
  `impl/core`, `impl/protocol`, `impl/node`, `impl/connector`).
- Les essais 🟡 et ❌ en conditions réelles s'automatisent en scénarios
  Docker Compose (`tests/integration/scenarios/`, un par identifiant), en
  commençant par les P0 : NOD-01, NOD-02, VOL-01, VOL-03, CON-01, CON-02,
  CNC-01, IDE-02.
- Une lacune ⚠ confirmée par un essai devient une entrée de
  `impl/SPEC_GAPS.md`, puis une fonctionnalité cadrée.

## Campagne du 2026-11-25 : améliorations réalisées et résultats

Les dix améliorations de la synthèse sont intégrées (spec, code, tests) :

| Rang | Amélioration | Couverture désormais | Essais |
|---|---|---|---|
| 1 | Historique des versions, restauration, purge, garde-fou rançongiciel | ✅ `history::*` | CON-02, CON-03 |
| 2 | Rotation d'identité, « Rechiffrer avec la nouvelle clé » | ✅ `rotation::*`, `exchange::rotation_*` | IDE-03 |
| 3 | Copie locale des blocs jusqu'à leur dispersion | ✅ `unsent::*` | RED-03, VOL-05 (partiel) |
| 4 | Altération massive → maintenance et relecture complète | ✅ `maintenance::a_burst_*` | VOL-03 |
| 5 | Garde-fou d'horloge | ✅ `clock_guard::*` | NOD-07 |
| 6 | Retour arrière : tout l'espace à une version ; ancienne version imposée refusée | ✅ `rollback::*` | NOD-13 |
| 7 | Maintenance déclarée : 24 h, une fois par semaine | ✅ `exchange::a_partner_maintenance_*` | NOD-17 |
| 8 | Reconstruction de la base du stockage | ✅ `disk_faults::a_lost_or_corrupted_*` | VOL-09 |
| 9 | Alertes hors tableau de bord (fenêtre, webhook, courriel) | ✅ `alerts::*` | ADM-03 |
| 10 | Fuzzing, partition de l'annuaire, mesures | ✅ voir ci-dessous | NOD-19, DHT-05, RED-06 |

### Fuzzing (NOD-19)

- `protocol/tests/fuzz.rs` : 20 000 messages aléatoires ou altérés, 20 000
  enveloppes d'annuaire ; `node/tests/fuzz_requests.rs` : requêtes aux
  champs aléatoires sous un identifiant valide.
- **Défaut trouvé et corrigé** : un message ou une enveloppe d'annuaire de
  moins de 8 octets faisait paniquer le décodeur FlatBuffers ; reçu d'un
  pair dans l'annuaire, il pouvait faire tomber la boucle réseau du Nœud.

### Partition de l'annuaire (DHT-05)

- `node/tests/partition.rs`, pile réseau de production : deux groupes
  isolés ne se voient pas ; un Nœud qui les relie rend l'entrée lisible
  partout, sans attendre de republication. ✅
- Éclipse (DHT-04) : non outillé ; l'intégrité reste garantie par la
  vérification des signatures (DHT-02).

### Mesures de référence (RED-06), `cargo run --release --example perf`

Machine de développement (Windows), 32 Mio, blocs de 64 Kio :

| Opération | Débit |
|---|---|
| Chiffrement des blocs (ChaCha20-Poly1305) | 959 Mio/s |
| Hachage SHA-256 | 1 693 Mio/s |
| Parité Reed-Solomon k=2, coef=2 | 862 Mio/s |
| Parité Reed-Solomon k=4, coef=3 | 323 Mio/s |
| **Écriture du stockage physique** | **6,6 Mio/s** |
| Relecture du stockage physique | 388 Mio/s |

### Nouvelles améliorations à cadrer

| Priorité | Constat | Piste |
|---|---|---|
| P1 | L'écriture sur le stockage physique plafonne à 6,6 Mio/s : chaque bloc est synchronisé sur le disque un par un (données, en-tête, journal SQLite) ; un envoi de 1 Gio prend environ 2 min 30 côté Nœud | **En partie corrigé le 2026-12-28** : bloc et en-tête synchronisés ensemble, 2 synchronisations par bloc au lieu de 3 ; 5 mesures alternées avant/après, 6,4 → 9,2 Mio/s en moyenne, même durabilité. Reste : des lots n'auraient d'effet que si le Connecteur envoyait plusieurs blocs à la fois (il attend chaque réponse) ; à cadrer. Piste d'origine : écritures groupées, un `sync` et une transaction par lot de blocs reçus, réponse `Stored` après le lot |
| P2 | Les scénarios Docker de `tests/integration/` sont des squelettes (pas de Dockerfile) | Images Nœud / Connecteur et scénarios NOD-01, VOL-01, CON-01 automatisés. **Fait** (2026-12-08/09, commits `a02c4dc`, `3cdd369`) : 14 scénarios, 88 cas, voir « Campagne de bout en bout de décembre » |
| P2 | Bloc non dispersé perdu alors que sa copie locale a été abandonnée (au-delà de Q_max) | Signaler l'abandon de copie à l'Utilisateur, ou ralentir l'envoi plutôt qu'abandonner |

## Campagne de bout en bout de décembre 2026 (essais automatisés)

Banc `tests/integration/` (Docker Compose, 16 Nœuds et 3 Connecteurs sur un
même hôte, sans Internet ; voir `INTEGRATION_TEST_MANIFEST.md`). 25
exécutions du 2026-12-08 21:09 au 2026-12-09 22:35 ; résultats dans
`tests/integration/resultats/` (dossier ignoré par git : preuve locale
seulement). Dernière exécution complète `20261209-223543` : **88 cas sur
88 PASS, 14 scénarios sur 14** (le « 84/84 » du commit `a02c4dc` porte sur
les 13 scénarios d'avant `rotation_attachement`).

**Réserve** : la campagne a été menée avec
`tests/integration/correctifs-proposes.patch` (commit `a02c4dc` : « 84/84
verts avec correctifs-proposes.patch »), **non intégré à `main`** au
2026-12-16 (SPEC_GAPS « Banc de bout en bout — Campagne du 2026-12-09 verte
avec des correctifs non intégrés »). Ces résultats ne valent donc pas pour
`main` seul ; ils ne valent pas non plus pour un réseau réel. Correctif
intégré à `main` le 2026-12-16 (`1f106a3`) : voir « Campagne rejouée le
2026-12-16 ».

Les identifiants du banc (`ADM-0x`, `PAR-0x`…) sont ceux de
`tests/integration/scenarios/`, distincts des identifiants homonymes de ce
cahier ; dans les tableaux ci-dessus, ils sont toujours précédés de « E2E ».

Colonnes : résultat de la dernière exécution (PASS sur nombre
d'exécutions) ; défaut trouvé = premier verdict non PASS (date, heure,
détail) ; correctif ; commit qui porte le scénario.

| Cas | Scénario | Titre | Résultat | Défaut trouvé | Correctif | Commit |
|---|---|---|---|---|---|---|
| ADM-00 | administration_noeud | Fichiers écrits et dispersés | PASS (8/8) | aucun | — | `a02c4dc` |
| ADM-01 | administration_noeud | Entrées invalides refusées | PASS (8/8) | aucun | — | `a02c4dc` |
| ADM-02 | administration_noeud | Action critique sans 2FA : différée de 72 h, annulable, pas exécutée aussitôt | PASS (8/8) | aucun | — | `a02c4dc` |
| ADM-03 | administration_noeud | 2FA activé : code faux refusé, volume ajouté avec le bon code | PASS (8/8) | aucun | — | `a02c4dc` |
| ADM-04 | administration_noeud | Retrait du premier volume : blocs déplacés, fichiers intacts | PASS (8/8) | aucun | — | `a02c4dc` |
| ADM-05 | administration_noeud | Disque vidé sous le Nœud : les lectures continuent pendant la maintenance | PASS (6/8) | 20261208 21:38 ERREUR : ApiError: explorer_read → 400 bloc introuvable | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| ADM-06 | administration_noeud | Coffre par phrase de passe : verrouillé au redémarrage, ouvert par la bonne phrase | PASS (8/8) | aucun | — | `a02c4dc` |
| ADM-07 | administration_noeud | Disque vidé sous le Nœud : blocs reconstruits depuis le réseau | PASS (7/7) | aucun | — | `a02c4dc` |
| DOC-01 | administration_noeud | `docker stop` : arrêt propre et rapide | PASS (6/8) | 20261208 21:38 FAIL : arrêt en 10.4 s, code de sortie 137 (137 = tué de force) | `correctifs-proposes.patch` (arrêt sur SIGTERM ; absent de `main`) | `a02c4dc` |
| DOC-02 | administration_noeud | « Redémarrer le Nœud » depuis le tableau de bord, dans un conteneur | PASS (6/8) | 20261208 21:38 FAIL : délai dépassé (90 s) : Nœud de nouveau en service dans son conteneur — dernier état : False | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| API-00 | api_et_cli | Connecteur rattaché | PASS (7/7) | aucun | — | `a02c4dc` |
| API-C1 | api_et_cli | Connecteur : sans jeton, jeton faux, hôte ou origine étrangers refusés | PASS (7/7) | aucun | — | `a02c4dc` |
| API-C2 | api_et_cli | Connecteur : entrées malformées, sans plantage | PASS (7/7) | aucun | — | `a02c4dc` |
| API-C3 | api_et_cli | Connecteur : API injoignable depuis le réseau | PASS (7/7) | aucun | — | `a02c4dc` |
| API-N1 | api_et_cli | Nœud : sans jeton, jeton faux, hôte ou origine étrangers refusés | PASS (7/7) | aucun | — | `a02c4dc` |
| API-N2 | api_et_cli | Nœud : entrées malformées, sans plantage | PASS (7/7) | aucun | — | `a02c4dc` |
| API-N3 | api_et_cli | Nœud : API injoignable depuis le réseau | PASS (7/7) | aucun | — | `a02c4dc` |
| CLI-01 | api_et_cli | Erreurs d'usage : message et code de sortie non nul | PASS (7/7) | aucun | — | `a02c4dc` |
| CLI-02 | api_et_cli | `init` n'écrase jamais une identité existante | PASS (7/7) | aucun | — | `a02c4dc` |
| CLI-03 | api_et_cli | Phrase de récupération écrite par `init` lisible du seul propriétaire | PASS (5/7) | 20261208 21:10 FAIL : droits des phrases de récupération : {'/data/i-s3m-node/node.seed': '644', '/data/i-s3m-connector/user.seed': … | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| PRE-01 | api_et_cli | Premier démarrage : assistant, phrase invalide refusée, identité créée puis confirmée | PASS (7/7) | aucun | — | `a02c4dc` |
| RES-01 | api_et_cli | Réseaux étanches : un Nœud mainnet ne devient pas partenaire du testnet | PASS (7/7) | aucun | — | `a02c4dc` |
| CHA-00 | chaos | Fichiers écrits et dispersés | PASS (13/13) | aucun | — | `a02c4dc` |
| CHA-01 | chaos | Nœud tué trois fois pendant une rafale d'écritures : rien de perdu | PASS (9/13) | 20261209 15:19 FAIL : explorer_read → 400 introuvable | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| CHA-02 | chaos | Partition : six partenaires isolés puis revenus, sans liste noire | PASS (13/13) | aucun | — | `a02c4dc` |
| CHA-03 | chaos | Extinction brutale de tout le réseau, redémarrage : tout est relu | PASS (10/13) | 20261209 15:19 FAIL : explorer_read → 400 introuvable | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| CHA-04 | chaos | Nœud perdu et moins de k = 4 fragments : échec explicite, jamais de contenu faux | PASS (13/13) | aucun | — | `a02c4dc` |
| 2FA-01 | compte | Activation : mots faux refusés, code faux refusé, vrai code accepté | PASS (11/11) | aucun | — | `a02c4dc` |
| 2FA-02 | compte | Purge immédiate avec code ; sans code, code faux ou code rejoué : refus | PASS (11/11) | aucun | — | `a02c4dc` |
| CPT-00 | compte | Utilisateur rattaché | PASS (11/11) | aucun | — | `a02c4dc` |
| DEV-00 | compte | Second appareil ajouté avec la seule phrase : espace repris | PASS (10/10) | aucun | — | `a02c4dc` |
| DEV-01 | compte | Second appareil au repos : voit les nouveaux fichiers du premier | PASS (7/11) | 20261208 21:38 FAIL : délai dépassé (180 s) : visible sur le second appareil — dernier état : False | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| DEV-02 | compte | Même fichier modifié sur les deux appareils : aucun contenu perdu | PASS (10/10) | aucun | — | `a02c4dc` |
| MAS-01 | compte | Plus de 100 fichiers modifiés d'un coup : synchronisation suspendue puis reprise | PASS (8/11) | 20261208 21:38 ERREUR : ApiError: explorer_write → 400 bloc introuvable | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| PUR-01 | compte | Purge sans 2FA : différée, versions gardées, annulable | PASS (11/11) | aucun | — | `a02c4dc` |
| ROT-01 | compte | Changement d'identité avec 2FA : nouvel identifiant, fichiers intacts | PASS (10/11) | 20261209 17:54 FAIL : délai dépassé (120 s) : connector : modifications envoyées au Nœud — dernier état : False | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| VER-01 | compte | Versions : ancien contenu relu, fichier restauré, fichier supprimé restauré | PASS (11/11) | aucun | — | `a02c4dc` |
| COR-00 | corrupted_block_detected | Fichiers écrits et dispersés | PASS (7/7) | aucun | — | `a02c4dc` |
| COR-01 | corrupted_block_detected | Tous les blocs de l'utilisateur altérés sur le disque : lecture exacte | PASS (5/7) | 20261208 21:25 ERREUR : ApiError: explorer_read → 400 bloc introuvable | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| COR-02 | corrupted_block_detected | Incident visible côté Connecteur | PASS (5/7) | 20261208 21:25 NON EXÉCUTÉ : dépend de COR-01 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| COR-03 | corrupted_block_detected | Copie locale du Nœud réparée par le scrubbing | PASS (7/7) | aucun | — | `a02c4dc` |
| ALR-01 | echanges | Alerte de compromission : phrase fausse refusée, vraie alerte reçue et acquittée | PASS (6/8) | 20261208 21:38 FAIL : délai dépassé (240 s) : clé d'annonce retenue par Alice — dernier état : None | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| CNT-01 | echanges | Contacts : ajout, doublon, identifiant invalide, export, import, suppression | PASS (7/8) | 20261209 02:05 NON EXÉCUTÉ : dépend de ECH-00 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| ECH-00 | echanges | Alice et Eve sur un Nœud, Bob sur un autre | PASS (7/8) | 20261209 02:05 FAIL : délai dépassé (120 s) : connector : modifications envoyées au Nœud — dernier état : False | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| MSG-01 | echanges | Messages dans les deux sens, par utilisateur et à tous ; vide et surnombre refusés | PASS (7/8) | 20261209 02:05 NON EXÉCUTÉ : dépend de ECH-00 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| PAR-01 | echanges | Dossier partagé avec Bob (autre Nœud) : lu à l'identique, en lecture seule | PASS (7/8) | 20261209 02:05 NON EXÉCUTÉ : dépend de CNT-01 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| PAR-02 | echanges | Invitation nominative inutilisable par Eve ; texte altéré refusé | PASS (7/8) | 20261209 02:05 NON EXÉCUTÉ : dépend de PAR-01 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| PAR-03 | echanges | Lien public lu par Eve | PASS (7/8) | 20261209 02:05 NON EXÉCUTÉ : dépend de ECH-00 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| PAR-04 | echanges | Retrait du partage : Bob ne peut plus rien lire | PASS (6/8) | 20261208 23:33 FAIL : aucune lecture servie après le retrait (servies : 22) ; réponse en 118 s : explorer_read → 400 introuvable | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| FIC-00 | fichiers | Rattachement automatique d'un nouvel utilisateur (identité VDF incluse) | PASS (7/7) | aucun | — | `a02c4dc` |
| FIC-01 | fichiers | Écriture puis relecture depuis le réseau, aux tailles limites | PASS (7/7) | aucun | — | `a02c4dc` |
| FIC-02 | fichiers | Remplacement, dossier, déplacement, suppression | PASS (7/7) | aucun | — | `a02c4dc` |
| FIC-03 | fichiers | Entrées invalides refusées proprement | PASS (7/7) | aucun | — | `a02c4dc` |
| FIC-04 | fichiers | Dispersion : 12 parités chez 12 partenaires distincts, vérifiées sur leurs disques | PASS (7/7) | aucun | — | `a02c4dc` |
| FIC-05 | fichiers | Aucun contenu en clair sur les disques du Nœud et des partenaires | PASS (6/7) | 20261208 21:25 ERREUR : TimeoutExpired: Command '('docker', 'exec', '-i', '-u', '0', 's3m-e2e-node-host', 'sh', '-c', "grep -rla 'MARQ… | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| FIC-06 | fichiers | Quota : dépassement refusé, espace rendu utilisable après suppression | PASS (6/7) | 20261208 21:25 ERREUR : TypeError: string indices must be integers, not 'str' | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| FIC-07 | fichiers | Redémarrage du Connecteur : rien de perdu | PASS (7/7) | aucun | — | `a02c4dc` |
| FIC-08 | fichiers | Second appareil (même phrase) : tout l'espace est relu à l'identique | PASS (7/7) | aucun | — | `a02c4dc` |
| FIC-09 | fichiers | Occupation facturée conforme à la taille des fichiers (aucun bloc orphelin) | PASS (5/7) | 20261208 21:25 FAIL : 9 Mio écrits : 505 blocs décomptés du quota (au plus 159 attendus) | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| PER-00 | node_lost_no_compromise | Fichiers écrits et dispersés, snapshot du Nœud publié | PASS (7/7) | aucun | — | `a02c4dc` |
| PER-01 | node_lost_no_compromise | Conteneur et disque détruits, machine neuve avec la seule phrase : restauration | PASS (5/7) | 20261208 21:38 FAIL : quota retrouvé : 10737418240 | `correctifs-proposes.patch` (`recovery.rs`, quota rétabli ; absent de `main`) | `a02c4dc` |
| PER-02 | node_lost_no_compromise | Le Connecteur reprend seul ; fichiers exacts ; écriture possible | PASS (5/7) | 20261208 21:38 NON EXÉCUTÉ : dépend de PER-01 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| IND-00 | node_temporarily_unavailable | Fichiers écrits et dispersés | PASS (7/7) | aucun | — | `a02c4dc` |
| IND-01 | node_temporarily_unavailable | Nœud gelé, cache vidé : lecture reconstruite chez les partenaires | PASS (6/7) | 20261208 21:38 ERREUR : ApiError: explorer_read → 400 Votre Nœud et ses partenaires sont injoignables, et ce fichier n'est pas sur cet… | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| IND-02 | node_temporarily_unavailable | Écritures pendant la panne acceptées et gardées localement | PASS (6/7) | 20261208 21:38 NON EXÉCUTÉ : dépend de IND-01 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| IND-03 | node_temporarily_unavailable | Connecteur tué pendant la panne : les écritures en attente survivent | PASS (6/7) | 20261208 21:38 NON EXÉCUTÉ : dépend de IND-02 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| IND-04 | node_temporarily_unavailable | Retour du Nœud : envoi automatique, lecture exacte depuis le réseau | PASS (5/7) | 20261208 21:38 NON EXÉCUTÉ : dépend de IND-02 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| URG-00 | node_unreachable_emergency_write | Fichiers écrits et dispersés | PASS (7/7) | aucun | — | `a02c4dc` |
| URG-01 | node_unreachable_emergency_write | Nœud débranché : dépôt d'urgence après 5 minutes, pas avant | PASS (7/7) | aucun | — | `a02c4dc` |
| URG-02 | node_unreachable_emergency_write | Second appareil déjà rattaché : lit les fichiers dispersés, Nœud toujours absent | PASS (6/7) | 20261208 21:38 FAIL : délai dépassé (300 s) : fichiers d'urgence visibles — dernier état : explorer_list → 400 bloc introuvable | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| URG-03 | node_unreachable_emergency_write | Retour du Nœud : réintégration puis libération du secours | PASS (7/7) | aucun | — | `a02c4dc` |
| FRA-00 | partner_fraud_pos | Fichiers écrits et dispersés | PASS (7/7) | aucun | — | `a02c4dc` |
| FRA-01 | partner_fraud_pos | Fragments altérés chez un partenaire : challenge en échec, fragments replacés | PASS (7/7) | aucun | — | `a02c4dc` |
| FRA-02 | partner_fraud_pos | Rupture : données gardées pour le fraudeur détruites, partenariat terminé | PASS (6/7) | 20261208 21:38 FAIL : délai dépassé (400 s) : fragments replacés ailleurs — dernier état : False | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| FRA-03 | partner_fraud_pos | La liste noire survit à un arrêt brutal du Nœud | PASS (7/7) | aucun | — | `a02c4dc` |
| FRA-04 | partner_fraud_pos | Fragments effacés chez un autre partenaire : perte, pas fraude | PASS (7/7) | aucun | — | `a02c4dc` |
| ABS-00 | partner_offline_timeout | Fichiers écrits et dispersés | PASS (8/8) | aucun | — | `a02c4dc` |
| ABS-01 | partner_offline_timeout | Un partenaire absent : ni liste noire, ni perte | PASS (8/8) | aucun | — | `a02c4dc` |
| ABS-02 | partner_offline_timeout | Neuf partenaires absents sur quinze : réparation chez ceux qui restent | PASS (8/8) | aucun | — | `a02c4dc` |
| ABS-03 | partner_offline_timeout | Nœud hôte gelé en plus : lecture depuis les seuls partenaires restants | PASS (6/8) | 20261208 23:33 FAIL : délai dépassé (400 s) : lecture possible par les partenaires restants — dernier état : explorer_read → 400 Vot… | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| RAT-00 | rotation_attachement | Fichiers dispersés, second appareil de la même identité | PASS (2/2) | aucun | — | `3cdd369` |
| RAT-01 | rotation_attachement | Renouvellement depuis l'écran « Identité et sécurité » : nouveau sel, fichiers intacts | PASS (2/2) | aucun | — | `3cdd369` |
| RAT-02 | rotation_attachement | Second appareil : suit seul (SaltRotated), voit les nouveaux fichiers | PASS (2/2) | aucun | — | `3cdd369` |
| RAT-03 | rotation_attachement | Message du Nœud « Clé d'attachement renouvelée » sur les appareils | PASS (2/2) | aucun | — | `3cdd369` |
| MIG-00 | voluntary_node_migration | Fichiers écrits et dispersés sur le premier Nœud | PASS (11/11) | aucun | — | `a02c4dc` |
| MIG-01 | voluntary_node_migration | Page « Changer de Nœud » : migration lancée puis annulée, identité restée sur l'ancien Nœud | PASS (9/11) | 20261209 19:24 FAIL : délai dépassé (300 s) : compte libéré chez le Nœud abandonné — dernier état : False | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| MIG-02 | voluntary_node_migration | Migration par la page : transfert, bascule automatique, fichiers retrouvés chez le nouveau Nœud | PASS (6/11) | 20261208 21:38 FAIL : délai dépassé (300 s) : connector rattaché à son Nœud — dernier état : False | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |
| MIG-03 | voluntary_node_migration | Ancien Nœud détruit : le nouveau détient réellement tout l'espace | PASS (6/11) | 20261208 21:38 NON EXÉCUTÉ : dépend de MIG-02 | `a02c4dc` ou `correctifs-proposes.patch` (attribution non vérifiée) | `a02c4dc` |

Non couvert par le banc : lecteur WinFsp et dossier synchronisé,
application de barre des tâches, navigateur, NAT réel et relais, saut
d'horloge, longue durée et gros volumes (`INTEGRATION_TEST_MANIFEST.md`).

### Campagne rejouée le 2026-12-16 (`main` + correctif intégré)

Correctif intégré sur la branche `fix/correctifs-campagne-e2e` (`ea3ed2d`,
`c24d6ac`, banc `0a7124b`), fusionnée dans `main` le 2026-12-16 (`1f106a3`). Images construites
depuis cette branche (`s3m-e2e:correctifs`) ; `main` seul : image
`s3m-e2e:main`. Preuve locale seulement (`tests/integration/resultats/`).

| Exécution | Code | Périmètre | Résultat |
|---|---|---|---|
| `20261216-164749` | `main` + correctif | campagne complète | 11 scénarios sur 14 : ROT-01 FAIL (« explorer_read → 400 introuvable »), FIC-00 ERREUR (banc), IND-01 FAIL (banc) |
| `20261216-180808` | `main` + correctif, banc `fichiers.py` corrigé | `compte`, `fichiers`, IND | `compte` 10/10, `fichiers` 10/10, IND 1/5 |
| `20261216-182634` | `main` seul | IND | 4/5 : **IND-04 FAIL** (« modifications envoyées au Nœud », délai 300 s) |
| `20261216-184036` | `main` + correctif sans la lecture parallèle de `rescue.rs` (diagnostic) | IND | 1/5 : même échec d'IND-01 qu'avec le correctif complet |
| `20261216-184449` | `main` + correctif, banc IND corrigé | IND | 5/5 |
| `20261216-184900` | `main` + correctif, banc corrigé (`0a7124b`) | campagne complète | **13 scénarios sur 14** ; ABS-03 FAIL (« lecture possible par les partenaires restants », délai 400 s) |
| `20261216-201756`, `20261216-202658` | idem, plus une attente « catalogue réparé republié » en fin d'ABS-02 (retirée ensuite) | `partner_offline_timeout` | 4/4 deux fois ; l'attente était déjà satisfaite (0 s) |

Défauts trouvés, tous du banc et non du produit :

- **FIC-00** : clés « total (octets) » et « utilisé (octets) » renommées en
  « … (octets, blocs) » par `9d7ff0f` (2026-12-11) ; banc mis à jour.
- **IND-01** : le témoin `/b.txt` pouvait rester en copie locale non
  dispersée, donc lisible tout de suite ; le test n'attendait plus que le
  Connecteur ait sondé les partenaires, et `/a.bin` était refusé. Témoin
  remplacé par `/a.bin`. Comportement du produit, aussi sur `main` : juste
  après la perte du Nœud, un fichier absent de l'appareil est refusé
  jusqu'au premier sondage des partenaires (quelques secondes). Corrigé le
  2026-12-30 : la première lecture doit réussir, et IND-01 le vérifie sans
  nouvel essai (3 exécutions sur 3).

Non résolus :

- **ROT-01** : un échec (« introuvable ») sur `164749`, puis `compte` 10/10
  sur `180808` ; déjà intermittent avant (10/11). Cause non établie.
- **ABS-03** : intermittent avant le correctif (6/8) comme après (1 échec,
  puis 2 réussites). Hypothèse examinée et non confirmée : catalogue réparé
  pas encore republié au gel du Nœud. Cause non établie.

Conclusion : le correctif est nécessaire (IND-04 échoue sans lui) ; avec
lui et le banc à jour, 13 scénarios sur 14 en une campagne, le 14ᵉ étant
intermittent. Aucun de ces essais ne vaut pour un réseau réel.

### Tests unitaires et d'intégration au 2026-12-16 (`cargo test`, Windows)

| Crate | Features | Réussis | Échoués | Ignorés |
|---|---|---|---|---|
| `impl/core` | — | 85 | 0 | 0 |
| `impl/core` | `vdf` (natif, DLL MPIR) | 102 | 0 | 0 |
| `impl/protocol` | — | 114 | 0 | 0 |
| `impl/protocol` | `vault` | 115 | 0 | 1 (`vault::the_system_store_keeps_the_phrase`) |
| `impl/node` | — | 190 | 0 | 2 (`upnp::the_box_is_found_from_the_lan_interface`, `upnp::list_the_box_port_mappings`) |
| `impl/connector` | — | 160 | 0 | 0 |
| `impl/connector` | `tray` (`mount` + `folder`) | 158 | **4** | 0 |
| `impl/node`, `impl/connector` | `vdf` | non exécutés (Docker arrêté) | | |

Échecs `tray` : `mass_change::a_held_change_is_not_sent_when_the_lock_is_only_lifted_and_can_be_undone`,
`mass_change::a_mass_change_is_held_by_the_other_devices_restored_then_approved`,
`mass_change::the_version_history_stays_readable_while_the_node_is_away`,
`rotation::devices_are_named_merged_and_shown_in_node_messages` — texte
système Windows « Nom d'objet déjà existant. (0xD0000035) » en transit
(SPEC_GAPS « deploiement.packaging — Texte système Windows en transit »).

Cause établie le même jour : montages réels et parallèles de `Z:` par les
tests (0xD0000035 = `STATUS_OBJECT_NAME_COLLISION`). Après les correctifs de
la branche `fix/montage-lecteur-erreurs` (fusionnée, `613bf95`) : `impl/connector`
163 réussis sans feature, 165 réussis et 0 échec avec `tray` ;
`impl/protocol` 114 réussis.

### Changement de Nœud sans donnée récupérable (2026-12-17)

Branche `feat/migration-rien-connector` (SPEC_GAPS « `protocols.migration-noeud`
— Changement de Nœud sans aucune donnée récupérable »). Images construites
depuis cette branche ; preuve locale seulement (`tests/integration/resultats/`).

| Exécution | Scénario | Résultat |
|---|---|---|
| `20261217-160602` | `migration_lost_old_node` | 4/5 : MPD-04 ERREUR du banc (chemin de la phrase) ; corrigé |
| `20261217-164129` | `migration_lost_old_node` | **5/5** : annulation et « Fermer » immédiats ; `NothingRecoverable` annoncé, jamais « terminé » ; choix après 1917 s ; 1 fichier entier repris, 1 perdu et absent |
| `20261217-171735` | `voluntary_node_migration` | **4/4** (non-régression) |

Tests unitaires (Windows) : `impl/protocol` 114, `impl/node` 191 (+2
ignorés), `impl/connector` 166, `impl/connector` `tray` 168 ; clippy sans
avertissement. Campagne complète non rejouée.

### Campagne complète du 2026-12-28

Preuve locale seulement (`tests/integration/resultats/`), un seul hôte.

| Exécution | Code | Périmètre | Résultat |
|---|---|---|---|
| `20261228-112154` | `18f3bf0` | campagne complète, 15 scénarios | **14 scénarios sur 15, 92 cas sur 93** ; seul échec CLI-01 (banc en retard : `s3m-connector` sans argument sert l'assistant), corrigé par `0108306` |
| `20261228-132046` | `18f3bf0`, banc corrigé | rejeu ciblé | `api_et_cli` réussi, `compte` réussi 2 fois sur 2, `partner_offline_timeout` réussi 2 fois sur 2 |
| `20261228-142321` | `b14c304` (`K_attach` hybride) | `api_et_cli`, `compte` | **22 cas sur 22** |
| `20261228-145705` | `9fc7a20` (post-quantique complet, identités neuves) | campagne complète, 15 scénarios | **14 scénarios sur 15, 92 cas sur 93** ; seul échec ADM-01 (banc en retard : il testait le sel du rattachement manuel, champ supprimé) |
| `20261228-165448` | `9fc7a20`, banc corrigé | `administration_noeud` | **10 cas sur 10** |

Tests unitaires et d'intégration sur le même code (`cargo test`, Windows) :
`impl/core` 91, `impl/protocol` 138, `impl/node` 281 (+2 ignorés),
`impl/connector` 202, aucun échec ; `impl/core` `vdf` vert sous Docker.
Variantes du Connecteur : `folder` 205, `tray` 205, aucun échec.

Après le socle du changement d'algorithme et les corrections du même jour
(rotation, appareil vide) : `impl/core` 91, `impl/protocol` 143, `impl/node`
284 (+2 ignorés), `impl/connector` 204, variantes `folder` et `tray` 207,
aucun échec. Campagne de bout en bout non rejouée sur ce code.

### Campagne complète du 2026-12-29

Même code que `main` au `3b5990b` : post-quantique, socle du changement
d'algorithme et IPv6. Preuve locale seulement (`tests/integration/resultats/`),
un seul hôte ; l'IPv6 n'a pas encore été essayée derrière une vraie box.

| Exécution | Code | Périmètre | Résultat |
|---|---|---|---|
| `20261229-092913` | `3b5990b` | campagne complète, 16 scénarios (`ipv6` compris) | **16 scénarios sur 16, 98 cas sur 98** |

`impl/core` avec la feature `vdf` (Docker) : 108 tests, aucun échec ; clippy
sans avertissement. Tests `protocol`, `node` et `connector` verts sur GitHub
(Windows et Linux, lancement `release` du même commit).

Exécution `20261229-213415`, branche `feat/protocols.partage` (invitations et
enveloppe de rotation hybrides) : `echanges`, `compte` et
`rotation_attachement`, 22 cas sur 22. Puis campagne complète sur `a59b481`
(`20261229-221103`) : **15 scénarios sur 16**, IND-01 en échec (« lectures de
secours comptées : 0 »). Défaut du banc : le Nœud était gelé avant que le
Connecteur sache ses blocs dispersés ; 51 copies locales restaient, et les
fichiers étaient lus sur l'appareil. Le banc attend maintenant ce signal :
`node_temporarily_unavailable` rejoué trois fois (`20261230-001144`,
`-001410`, `-001627`), 5 cas sur 5 à chaque fois. `impl/core` avec la feature
`vdf` (Docker) sur `a59b481` : 110 tests, aucun échec.

ROT-01 et ABS-03, intermittents en décembre, n'ont pas été reproduits. Leur
cause reste non établie.

### Refus de lecture en début de panne, et API S3 (2026-12-30)

| Exécution | Périmètre | Résultat |
|---|---|---|
| `20261230-111854`, `-113116`, `-113417`, `-113821` | lecture dès le début d'une panne (`61e43ab`) : `node_temporarily_unavailable` (3 fois), `node_unreachable_emergency_write`, `partner_offline_timeout`, `corrupted_block_detected`, `chaos`, `node_lost_no_compromise` | 8 exécutions sur 8, 35 cas sur 35 |
| `20261230-121949` | `api_s3`, 72 Mo de données | **échec** de S3-03 : « en attente de place », les partenaires neufs du banc n'acceptaient pas ce volume. S3-00 à S3-02 réussis |
| `20261230-124135` | `api_s3`, volumes réduits (20 Mo) | 5 cas sur 5 |
| `20261230-181459` | `3124392` (0.1.0-beta.10) : campagne complète, 17 scénarios | **17 scénarios sur 17, 103 cas sur 103** |

Accès distant à l'API S3 (même jour, après la beta.10) :

| Exécution | Périmètre | Résultat |
|---|---|---|
| `20261230-212648` | `api_s3` avec S3-05, sauvegarde depuis une autre machine | 5 cas sur 6 ; **échec** de S3-05, défaut du banc : restic 0.14 ignore `RESTIC_CACERT` |
| `20261230-213427` | le même, avec `restic --cacert` | 6 cas sur 6 |
| `20261230-231617` | `api_s3` avec S3-06, bucket posé sur un dossier et droits par clé ; seuls des libellés et le style ont changé ensuite | 7 cas sur 7 |
| `20261231-093511`, `-094351` | `api_s3`, premières versions de S3-05 pour la portée | 6 cas sur 7 ; **échecs** de S3-05, défauts du scénario : le banc a des adresses publiques, que « Réseau local » refuse comme prévu, puis une fonction appelée avant sa définition |
| `20261231-095156` | `api_s3` avec la portée (réseau local, Internet) et les droits en tableau ; deux traductions ajoutées ensuite | 7 cas sur 7 |

La campagne complète n'a pas été rejouée avec l'accès distant. Essai sur un seul
hôte Docker : ni pare-feu, ni box, ni logiciel sous Windows. Duplicati n'a pas été essayé.

### Durcissement des entrées et bibliothèques à jour (2026-12-31)

Branche `fix/durcissement-entrees`, `libp2p` 0.57.1. Trois
copies du banc menées en parallèle sur un même hôte, chacune sur son réseau.

| Exécution | Périmètre | Résultat |
|---|---|---|
| `20261231-185334` | campagne complète, 17 scénarios | **16 scénarios sur 17** ; **échec** de FIC-09 (226 blocs décomptés, 159 attendus), reproduit deux fois (168 et 194) |
| suffixe `-mixte` | `echanges`, 7 partenaires sur 16 Nœuds restés en `libp2p` 0.54.1 | réussi |

**FIC-09, défaut antérieur à cette branche, corrigé le même jour**
(`deploiement.packaging#explorateur`, branche `feat/deploiement-packaging-envoi`).
L'Explorateur écrivait un fichier morceau par morceau dans l'espace ; une
synchronisation qui passait pendant la copie envoyait le fichier incomplet, et
cette version restait décomptée du quota. Les envois environ 5 fois plus rapides
(8 Mio en 3 s au lieu de 17 s) rendaient le cas plus fréquent ; l'ancienne
version donnait le même excédent si la copie était lente (204 blocs au lieu de
148). Un fichier prend maintenant sa place d'un coup, une fois complet.

| Exécution, avec ce correctif | Périmètre | Résultat |
|---|---|---|
| `20261231-203554`, `-203555` | trois bancs démarrés ensemble : `fichiers` sur chacun, puis `echanges`, `api_et_cli`, `chaos`, `compte`, `api_s3` | FIC-09 réussi 3 fois sur 3 (150 blocs) ; `echanges`, `api_et_cli`, `chaos`, `compte` et `api_s3` réussis ; **échec** de FIC-04 3 fois sur 3 : 296 fragments, pas un multiple de 12 |
| `20261231-210041`, `-210517` | `fichiers` seul, deux fois | tous les cas réussis ; FIC-04 : 300 fragments, 25 groupes complets |

L'échec de FIC-04 n'apparaît que si les trois bancs démarrent ensemble. Il manque
4 fragments à un seul groupe, celui de l'instantané du Nœud. Cause probable, non
démontrée : 8 partenaires seulement étaient prêts à ce moment sur l'hôte chargé.

**Version 0.1.0-beta.11** (code de `eeae323`), trois bancs démarrés à 2 min 30
d'intervalle :

| Exécution | Périmètre | Résultat |
|---|---|---|
| `20261231-212642`, `-212912`, `-213732` | campagne complète, 17 scénarios | **17 scénarios sur 17, 105 cas sur 105** |
| `20261231-213143` | mise à jour sur place : 16 Nœuds et un Connecteur de la 0.1.0-beta.10 publiée, programmes remplacés puis relancés (scénario temporaire, hors du banc) | 3 cas sur 3 : mêmes identités, même quota, fichiers relus à l'octet près, nouvelle écriture dispersée |

**Suppression non enregistrée par le dossier synchronisé**
(`protocols.acces-applicatif`, présent dans la 0.1.0-beta.11 et avant, corrigé le
2027-01-01). C'était une perte, pas un retard, et elle ne dépendait pas que de la
charge du PC. Deux causes :

- un fichier supprimé mais encore tenu ouvert par un autre programme était cru
  présent, et la suppression oubliée ;
- une mise à jour des dossiers ouverts (envoi d'un autre appareil) faite pendant
  la suppression recréait des fichiers : Windows s'arrêtait sur « Le répertoire
  n'est pas vide ».

| Essai | Avant | Après |
|---|---|---|
| `cloud_folder::a_file_deleted_while_held_open_does_not_come_back` | échec | réussi |
| `cloud_folder::a_folder_deleted_during_a_refresh_is_not_recreated` | échec, 3 passages sur 3 | réussi, 3 passages sur 3 |
| `cloud_folder::a_folder_deleted_elsewhere_leaves_the_disk_and_comes_back_when_undone`, PC très chargé (charge différente avant et après) | 37 passages réussis sur 40 | 40 sur 40 |

**Changement fait pendant une panne du Nœud** (même page, corrigé le 2027-01-01) :
si l'enregistrement demandait un bloc absent de l'appareil, il était oublié, même
après le retour du Nœud. Un dossier créé dans ce cas était en plus marqué
synchronisé, comme s'il existait dans l'espace.

| Essai | Avant | Après |
|---|---|---|
| `cloud_folder::a_file_deleted_while_the_node_is_down_is_recorded_later` | échec | réussi |
| `cloud_folder::a_file_changed_while_the_node_is_down_is_recorded_later` | échec | réussi |
| `cloud_folder::a_folder_created_while_the_node_is_down_is_kept_and_recorded` | échec | réussi |

**Changements faits pendant que S3m est fermé** (même page, corrigé le
2027-01-01) : une modification restait sur le disque sans être enregistrée, un
élément supprimé revenait, un renommage était annulé.

| Essai | Avant | Après |
|---|---|---|
| `cloud_folder::changes_made_while_closed_are_recorded_when_reopened` | échec | réussi |
| `cloud_folder::changes_made_on_both_sides_while_closed_are_both_kept` | échec | réussi |
| `cloud_folder::changes_made_while_closed_wait_for_the_node` | échec | réussi |
| `cloud_folder::a_folder_lost_while_closed_does_not_empty_the_space` (garde-fou) | réussi | réussi |

**Version 0.1.0-beta.12** (code de `c271549`), trois bancs démarrés à 2 min 30
d'intervalle :

| Exécution | Périmètre | Résultat |
|---|---|---|
| `20270101-093552`, `-093822`, `-094052` | campagne complète, 17 scénarios | **17 scénarios sur 17, 105 cas sur 105** |

Ce banc est sous Linux : le dossier synchronisé de Windows est couvert par les
tests `cloud_folder` et par des essais manuels dans l'Explorateur Windows.

**Boutons S3 sans effet depuis la page** (`protocols.api-s3`, de la 0.1.0-beta.10
à la 0.1.0-beta.12, corrigé le 2027-01-01) : « Révoquer » une clé et « Retirer »
un bucket n'indiquaient pas l'élément visé. La clé restait active alors que la
page annonçait « Clé révoquée ». Les essais précédents appelaient le moteur sans
passer par la page.

| Essai | Avant | Après |
|---|---|---|
| `dashboard_shared::row_buttons_send_what_they_target` | échec | réussi |
| clic dans un navigateur sur « Révoquer », « Retirer », « Retirer de la liste » | « Clé inconnue » (vu par l'utilisateur sur « Révoquer ») | élément visé envoyé, 3 sur 3 |

**Version 0.1.0-beta.13** (code de `b780dc7`), trois bancs démarrés à 2 min 30
d'intervalle :

| Exécution | Périmètre | Résultat |
|---|---|---|
| `20270102-090301`, `-090531`, `-090801` | campagne complète, 17 scénarios | **17 scénarios sur 17, 105 cas sur 105** |

Hors du banc, qui n'a ni écran ni caméra : la page a été parcourue dans Chrome (phrase
de récupération, contacts, QR code animé et GIF), et le QR code animé lu par une vraie
caméra le 2027-01-01. Restent à essayer en usage réel : la demande du code ou de
l'empreinte Windows, et l'image GIF.

## 10. Parcours débutant (mode simple)

À mener avec une personne qui découvre S3m, sans aide, en mode simple ;
noter les hésitations, les messages incompris et le temps passé.

| ID | Priorité | Scénario | Résultat attendu | Couverture |
|---|---|---|---|---|
| ERG-01 | P1 | Installer S3m, créer une identité, noter la phrase, voir « Tout est à jour » | Parcours compris sans aide en moins de 10 minutes ; l'attente de la preuve d'identité est expliquée | ❌ |
| ERG-02 | P1 | Retrouver un fichier supprimé par erreur hier | « Mes fichiers » → « Revenir en arrière » → restauration, sans aide | ❌ |
| ERG-03 | P1 | Rançongiciel simulé (fichiers chiffrés) : suspension, puis retour de tout l'espace à une date | La personne comprend l'alerte et ne reprend pas la synchronisation | ❌ |
| ERG-04 | P1 | Phrase compromise : changer d'identité, noter la nouvelle phrase, tout rechiffrer | Phrase notée, éléments 🔓 compris et rechiffrés | ❌ |
| ERG-05 | P2 | Opérateur : voyant rouge « Disques », remplacer le disque en suivant la marche à suivre | Aucune perte, aucune aide | ❌ |
| ERG-06 | P2 | Passer en mode expert puis revenir au mode simple | Choix retenu, aucun écran perdu | ✅ `daemon` (écrans et actions du mode simple) |
