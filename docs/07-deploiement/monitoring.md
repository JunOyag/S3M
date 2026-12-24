---
id: deploiement.monitoring
kind: narrative
title: "Monitoring du Nœud et seuils d'alerte"
section: "§7.3"
status: draft
verified_by: []
---

# Monitoring du Nœud et seuils d'alerte

Ajout du 2026-12-23. Le Nœud relève l'usage de sa machine (processeur, mémoire,
disques, réseau), en garde 24 h et prévient l'opérateur quand un seuil est
dépassé. L'écran « Monitoring » est dans Système, en **mode expert seulement**
([organisation des écrans](packaging.md#organisation)).

Ces mesures portent sur la **machine**. Les flux de S3m par Utilisateur et par
partenaire relèvent de
[`protocols.mesures-flux`](../04-protocols/mesures-flux.md).

## Mesures {: #mesures }

| Panneau | Mesure | Unité | Par tranche |
|---|---|---|---|
| Processeur | utilisation, toute la machine | % | moyenne, maximum |
| Processeur | part de S3m | % | moyenne, maximum |
| Température | processeur | °C ou °F | moyenne, maximum |
| Mémoire | occupée | Gio / Mio / Kio | dernière valeur |
| Mémoire | occupée | % | moyenne, maximum |
| Mémoire | part de S3m | Gio / Mio / Kio | dernière valeur |
| Disque (un par disque) | occupé | Gio / Mio / Kio | dernière valeur |
| Disque | occupé | % | dernière valeur |
| Disque | débit moyen, lecture et écriture | Mio/s | moyenne |
| Disque | débit maximal, lecture et écriture | Mio/s | maximum des relevés |
| Disque | volume lu, volume écrit | Gio / Mio / Kio | somme |
| Réseau | débit reçu et envoyé | Mio/s | moyenne, maximum |

- **100 % de processeur** : tous les cœurs occupés.
- **Disques suivis** : ceux qui portent un volume du Nœud ou son répertoire de
  données. Deux volumes sur un même disque donnent une seule ligne, qui les
  cite.
- **Disque occupé** : par tout ce qu'il contient, pas seulement par S3m.
- **Part de S3m** : le processus du Nœud seulement, sans l'application ni les
  lecteurs montés qui tournent sur la même machine.
- **Réseau** : toutes les interfaces sauf la boucle locale.
- **Conteneur** : si une limite de mémoire plus basse que celle de la machine
  s'applique, le pourcentage se calcule sur cette limite.
- **Mesure indisponible** : « non disponible », avec la raison, jamais « 0 ».
  C'est souvent le cas de la température sous Windows, qui n'offre pas d'accès
  standard sans pilote, et dans une machine virtuelle. S3m n'installe aucun
  pilote et ne demande aucun droit d'administrateur pour l'obtenir.
- **Date estimée de disque plein** : prolongement linéaire de l'occupation des
  24 dernières heures. Affichée à partir de 6 h de relevés, si l'occupation
  augmente et si l'échéance est à moins d'un an ; sinon « stable ».

## Relevé et conservation {: #releve }

- **Rythme** : un relevé toutes les 5 s, mesuré sur le temps réellement écoulé
  et non sur l'heure système. Une horloge corrigée ne crée ni trou ni pic : les
  relevés faits depuis le démarrage sont redatés du même écart.
- **Conservation** : 24 h glissantes, soit 17 280 relevés, dans le répertoire de
  données : un fichier par heure, 20 Mio au plus en tout. Au-delà, les heures
  les plus anciennes sont retirées.
- **Écriture** : toutes les 5 min, les nouveaux relevés seulement. Un arrêt
  brutal perd au plus 5 min.
- **Nœud arrêté ou machine en veille** : période sans mesure, affichée comme un
  trou grisé, jamais comme zéro.
- **Fichier illisible ou disque plein** : l'historique est incomplet, l'écran le
  dit, et le Nœud continue de fonctionner.

## Écran {: #ecran }

Un seul graphe, fait de panneaux superposés : un par unité, car des %, des °C
et des Gio ne se lisent pas sur un même axe. Tous partagent l'axe du temps, le
zoom et le curseur.

- **Fenêtre** : 24 h par défaut. Le zoom se fait en sélectionnant une période
  sur le graphe, ou par les boutons 24 h, 6 h, 2 h, 30 min et 5 min. « Tout
  afficher » revient à 24 h.
- **Tranche** : 1 h, 15 min, 5 min, 1 min ou 5 s. Elle suit la fenêtre, sauf
  choix de l'opérateur. Une réponse contient au plus 1 500 tranches par
  mesure : 5 s n'est proposé que pour une fenêtre de 2 h au plus.
- **Curseur** : valeurs de toutes les mesures à l'instant survolé, avec la
  moyenne et le maximum de la tranche.
- **Température** : interrupteur °C / °F, mémorisé dans le navigateur. Les
  relevés sont gardés en °C.
- **Tailles** : l'unité (Kio, Mio, Gio) suit la valeur.
- **Seuils** : une ligne horizontale sur le panneau concerné, si le seuil est
  actif.
- **Disques** : chacun peut être masqué.
- **Accessibilité** : les courbes se distinguent aussi par leur trait, et un
  tableau exportable en CSV donne les mêmes valeurs sans le graphe.
- **En direct** : l'écran se met à jour toutes les 5 s sans perdre le zoom.

Les mesures ne contiennent aucun identifiant d'Utilisateur ou de partenaire.
L'écran est donc aussi servi par
l'[administration à distance](appairage-admin.md#administration).

## Seuils d'alerte {: #seuils }

Réglés sur cet écran, section « Seuils d'alerte », et appliqués immédiatement.
L'écran Alertes y renvoie.

| Seuil | Condition | Par défaut |
|---|---|---|
| Processeur | moyenne de toute la machine > n % pendant x min | 90 %, 15 min, **désactivé** |
| Mémoire | moyenne > n % pendant x min | 90 %, 5 min, **désactivé** |
| Disque | occupation > n %, pour chaque disque suivi | 90 %, **activé** |

- **Bornes** : n de 10 à 99 ; x de 1 min à 24 h.
- **Durée** : la moyenne porte sur les x dernières minutes, dont 90 % au moins
  des relevés doivent exister. Après un démarrage ou une veille, l'alerte ne
  peut donc pas partir avant x minutes.
- **Fin de l'alerte** : quand la même mesure repasse sous n − 5 points. Une
  valeur qui oscille autour du seuil n'envoie qu'une alerte.
- **Envoi** : par les [canaux existants](packaging.md#alertes), à l'apparition,
  puis de nouveau si l'alerte disparaît et revient. Chaque disque a sa propre
  alerte.
- **Texte** : mesure, valeur, seuil et durée ; pour un disque, son chemin et la
  part occupée par S3m.
- **Disque plein par conception** : l'espace promis aux partenaires est rempli
  à l'avance
  ([remplissage](../02-schemas/node/PartnerAccount.md#remplissage)). Un disque
  dédié à S3m peut donc dépasser 90 % sans anomalie : relever alors son seuil,
  réglable disque par disque.
- **Mesure indisponible** : le seuil ne se déclenche pas, et l'écran le signale.
- **Sauvegarde** : les seuils font partie de la
  [configuration publiée](configuration-noeud.md#publication), sauf ceux propres
  à un disque, liés à la machine.

<!-- GENERATED:BACKLINKS:START (ne pas éditer, voir gen_docs.py) -->

## Référencé par

*(généré automatiquement au build)*

<!-- GENERATED:BACKLINKS:END -->
