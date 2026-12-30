# Tests de bout en bout (`tests/integration/`)

Binaires réels du Nœud et du Connecteur dans Docker, pannes injectées, état
final vérifié par l'API locale **et** sur les disques.

## Lancer

Prérequis : Docker (8 Gio de mémoire suffisent), Python 3.10 ou plus. Depuis
`tests/integration` :

```bash
python run_scenario.py --build                # images s3m-node:e2e et s3m-e2e:latest
python run_scenario.py                        # liste des scénarios
python run_scenario.py fichiers chaos         # quelques scénarios
python run_scenario.py --all                  # campagne complète (environ 1 h 30)
python run_scenario.py fichiers --keep        # garde les conteneurs pour inspection
S3M_E2E_IMAGE=s3m-e2e:fix python run_scenario.py --all   # autre image (comparer deux versions)
```

Résultats : `resultats/<date>/<scenario>.json` ; en cas d'échec, journaux et
état de chaque conteneur dans `resultats/<date>/<scenario>/`. Ne pas modifier
le banc pendant une campagne.

## Verdicts

| Verdict | Sens |
|---|---|
| PASS | toutes les vérifications du cas ont réussi |
| FAIL | invariant rompu, ou refus inattendu du produit |
| ERREUR | défaut du banc ou de l'environnement |
| NON EXÉCUTÉ | dépend d'un cas qui n'a pas réussi |

## Architecture

- `docker-compose.test.yml` : 16 Nœuds et 3 Connecteurs sur un réseau Docker
  `internal`, sans accès à Internet ni à un Nœud d'amorçage public.
- `docker-compose.ipv6.yml` : second réseau isolé, en IPv6 seule, ajouté pour
  le scénario `ipv6` (Docker Engine 27.3 et Compose 2.33 au moins).
- `Dockerfile.e2e` : ajoute rclone et restic, clients réels du scénario `api_s3`.
- `harness.py` : pilotage par l'API locale (jeton du tableau de bord), pannes
  (arrêt, gel, débranchement, corruption ou effacement sur disque), lecture
  des blocs sur disque avec hash recalculé.
- `run_scenario.py` : pile neuve par scénario, cas et dépendances, nettoyage.
- `scenarios/*.py` : `SPEC_REF`, `EXPECTED`, puis les cas (`@case`).

## Non couvert

Lecteur Windows (WinFsp) et dossier synchronisé, application de barre des
tâches, interface web dans un navigateur, NAT réel et relais, administration à
distance et appairage complets, saut d'horloge, longue durée et gros volumes.
