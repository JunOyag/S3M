# Conception — écran « Planification » du Nœud

Comportement attendu : `docs/07-deploiement/packaging.md#planification` (source
de vérité, non recopiée ici). Ce document ne porte que les choix de réalisation.

## But

Demande de l'utilisateur (2026-12-22) : voir dans le temps tous les traitements
que le Nœud lance de lui-même, pour diagnostiquer et pour comprendre ou montrer
son fonctionnement.

**À éviter** : un second Journal ; des heures futures présentées comme
certaines ; un relevé qui ralentit ou bloque un traitement.

**Hors périmètre** : lancer une tâche à la main, changer les rythmes, écran
équivalent du Connecteur, administration à distance.

## Approches

| Approche | Pour | Contre |
|---|---|---|
| **Relever à la source (retenue)** | exact : durées, succès, raisons d'attente ; alimente « En direct » et l'historique | touche plusieurs modules du Nœud |
| Déduire du Journal | peu de code | ni durées, ni challenges réussis, ni raisons d'attente |

Présentation retenue : « En direct » au-dessus d'une frise, elle-même au-dessus
d'un tableau. Écartés : tableau seul (enchaînement invisible) et fil
d'événements (redite du Journal).

## État actuel du code

- Boucle principale dans `impl/node/src/daemon.rs` ; `CycleMark` ne donne que
  l'heure de début du tour, et s'arrête avant les traitements de fin de tour.
- `PartneringReport`, `UpkeepReport` et `CycleReport` ont déjà les compteurs ;
  seul le dernier de chacun est gardé, sans durée.
- Échéances calculables depuis l'état : `last_discovery`, `last_probe`,
  `last_analysis`, `last_scrub`, `reconciled`, `published_at`, `next_republish`.
- Successeurs, partenaires silencieux et espace de secours sont cadencés par le
  compteur de tours : leur échéance se déduit de ce compteur.

## Réalisation

1. **Module `impl/node/src/schedule.rs`** : liste fixe des traitements, passage
   (début, durée, résultat, compteurs, raison), étape en cours, regroupement,
   résumé horaire, fichier borné. Logique pure, horloge injectée.
2. **Relevé** : un verrou propre, jamais tenu pendant une attente réseau ou une
   écriture disque, jamais pris avec celui du service. Une étape abandonnée
   (erreur, retour anticipé) est close à la libération de sa marque, comme
   `CycleMark`.
3. **Branchements** : `daemon.rs` pour les étapes et les boucles hors du tour ;
   `partnering.rs`, `upkeep.rs`, `dispersal_engine.rs` pour les lignes plus
   fines et l'avancement. Aucun changement de rythme ni d'ordre.
4. **API locale** : une lecture séparée de l'état général, pour ne pas alourdir
   celui-ci. Elle répond pendant un tour, sans attendre l'état de dispersion.
5. **Écran** : page en cadre, comme `flux.html` ; « En direct » relu toutes les
   2 s et l'historique toutes les 30 s, seulement si l'écran est visible.
6. **Langues** : textes au catalogue, dans les trois langues. Le catalogue touche
   `impl/protocol` et `impl/connector/dashboard/i18n` : tâche et commit séparés
   (`AGENTS.md` §4).

## Tests attendus

- Un passage sans travail est compté et n'est pas dessiné.
- Une étape interrompue par une erreur est close, en échec.
- L'échéance n'est jamais annoncée avant la fin de l'attente entre deux tours.
- Chaque raison d'attente de la spec est produite par le cas qui lui correspond.
- Après un redémarrage, l'historique est relu et l'arrêt apparaît.
- Fichier illisible ou écriture impossible : le tour se termine normalement.
- La taille maximale est respectée, y compris horloge douteuse.
- L'API répond pendant qu'un tour garde l'état de dispersion.
- Aucun identifiant complet, clé ou nom de fichier dans le relevé.
- L'écran est absent du mode simple ; aucun texte français non converti.

## Choix faits sans l'utilisateur, à relire

- Limite de 10 Mio ; retard à partir de deux tours.
- Administration à distance exclue de cette version.
- Placement et publication dans une même étape « Dispersion » : le code les
  enchaîne Utilisateur par Utilisateur.

## Laissé au réalisateur

Format du fichier, chemin de l'API, dessin précis de la frise, largeur des
intervalles de regroupement.
