# S3M — votre stockage en essaim, déjà prêt pour l'ère quantique

> **Volé aujourd'hui, déchiffré demain ? S3M prend les devants.** Son chiffrement hybride associe la
> cryptographie éprouvée (X25519, Ed25519) à ses successeurs post-quantiques (ML-KEM-768, ML-DSA-65) :
> il faut casser **les deux** pour en venir à bout.

S3M est un stockage de fichiers décentralisé, pour ceux qui font déjà tourner un NAS, un VPS ou un
Raspberry Pi. Vos fichiers sont chiffrés sur votre poste (le **Connecteur**), gardés en entier par une
machine de votre choix (le **Nœud**), puis dispersés chez des Nœuds partenaires (l'**essaim**).

**[Présentation illustrée](docs/PRESENTATION.md)** · **[Spécification](docs/index.md)** ·
[Spécification en un seul document](ST-S3M-2026-V3.md) · [Compiler et lancer](#développement)

## Idées directrices

- **Post-quantique hybride** : la clé partagée avec votre Nœud et les signatures combinent chacune un
  algorithme classique et un post-quantique. Ce n'est pas une option : c'est le
  [seul mode accepté](docs/08-agilite-crypto/tag-hybride.md).
- **Zero-knowledge** : ni votre Nœud ni ses partenaires ne peuvent lire vos fichiers. Les clés viennent
  d'une phrase de 24 mots que vous seul détenez.
- **Souveraineté** : pas de compte ni d'hébergeur imposé. Vous pouvez changer de Nœud en gardant votre
  identité.
- **Résilience** : 4 blocs de données donnent 12 fragments, chez 12 partenaires distincts. 4 fragments
  suffisent à tout reconstruire, même si le Nœud est détruit.
- **Troc** : pas de facture au Go. Vous hébergez pour les autres environ 3 fois ce que vous protégez.

## Limites à connaître

- **Projet jeune** (version 0.1.0-beta.7) : gardez une autre copie de vos données.
- **Démarrage lent** : il faut 12 partenaires, et leur confiance se gagne en semaines.
- **Aucune récupération** si vous perdez la phrase et tous vos appareils.
- **Métadonnées visibles** : votre Nœud voit volumes, horaires et adresse IP ; l'adresse des Nœuds est
  publique. Un poste infecté voit tout ce que vous ouvrez.
- **Post-quantique, pas encore partout** : le transport (Noise, QUIC) et les invitations de partage
  restent classiques. Vos fichiers sont chiffrés avant l'envoi, mais un dossier **partagé** n'est pas
  mieux protégé que son invitation ([détail](docs/08-agilite-crypto/k-attach-kem.md#limites)).
- **C'est vous l'administrateur** : NAT, disques, alertes, mises à jour.
- **Pas d'API compatible S3**. Le lecteur existe sous Windows et Linux, le dossier synchronisé sous
  Windows seulement ; ailleurs, l'accès se fait par la page web locale.

Le détail est dans [Threat model et limites](docs/PRESENTATION.md#annexe-f).

## Nouveautés

- **Configuration du Nœud** : secrets [chiffrés sur le disque](docs/07-deploiement/configuration-noeud.md)
  (SMTP, webhook, MFA) et configuration sauvegardée, chiffrée, dans l'annuaire.
- **Monitoring du Nœud** : [processeur, mémoire, disques et réseau](docs/07-deploiement/monitoring.md) sur
  24 h, avec des seuils d'alerte.
- **MFA** : [clés de sécurité FIDO2](docs/05-securite/mfa.md) en plus du code à 6 chiffres, ou à sa place,
  sur le Nœud et le Connecteur ; code du Nœud indépendant de sa phrase de 24 mots.

Les tableaux de bord sont servis sous `http://localhost:<port>` et non plus `http://127.0.0.1:<port>` :
rouvrez-les une fois depuis S3m ou l'URL de la console, puis refaites vos favoris.

## Par où commencer

| Vous voulez… | Lisez |
|---|---|
| Comprendre le principe | [Principes directeurs](docs/PRESENTATION.md#partie-1) |
| Installer un Nœud | [Quickstart Nœud](docs/PRESENTATION.md#partie-2) |
| Y ranger vos fichiers | [Quickstart Utilisateur](docs/PRESENTATION.md#partie-3) |
| Comprendre un réglage | Mode expert du [Nœud](docs/PRESENTATION.md#annexe-a) et du [Connecteur](docs/PRESENTATION.md#annexe-b) |
| Réagir à une panne ou à un vol | [Pannes](docs/PRESENTATION.md#annexe-c), [compromission et MFA](docs/PRESENTATION.md#annexe-d) |
| Connaître les règles exactes du protocole | [Spécification](docs/index.md) |

## Développement

Le code est en Rust, dans quatre crates : `impl/core` (cryptographie), `impl/protocol` (formats et
échanges), `impl/node` (Nœud) et `impl/connector` (Connecteur et application Windows `S3m.exe`).

### Prérequis

Rust stable (version de référence : 1.100), plus de quoi compiler `chiavdf`, la bibliothèque C++ de la
preuve d'identité :

| Système | À installer |
|---|---|
| Debian, Ubuntu (x86, ARM) | `cmake`, `libgmp-dev`, `libclang-dev` |
| macOS | `brew install gmp cmake`, avec `CPATH` et `LIBRARY_PATH` vers le préfixe de `gmp` |
| Windows | Visual Studio (MSVC), CMake, LLVM ; WinFsp pour monter le lecteur |

MinGW n'est pas pris en charge. Détails et versions : [`impl/TECH_STACK.md`](impl/TECH_STACK.md).

### Compiler

**Windows**, les trois exécutables et leurs DLL dans `impl\dist\windows` :

```powershell
powershell -ExecutionPolicy Bypass -File .\impl\package-windows.ps1
```

**Linux, macOS**, dans `impl/target/release` :

```bash
(cd impl/node && cargo build --release --features vdf --bin s3m-node)
(cd impl/connector && cargo build --release --features "vdf tray" --bins)
```

Sous Linux, `tray` ajoute l'application de bureau `S3m` et le lecteur, qui demande le paquet `fuse3` à
l'exécution. Sous macOS, remplacez la seconde ligne par `--features vdf --bin s3m-connector`.
`bash impl/package-linux.sh` fabrique l'archive Linux complète, avec son `installer.sh`.

**Image Docker du Nœud** :

```bash
docker build -f impl/node/Dockerfile -t s3m-node impl
```

Sans la feature `vdf`, le code compile sans dépendance C++, mais le Nœud ne peut pas calculer sa preuve
d'identité : réservez ce mode aux tests.

### Premier lancement

Utilisez `--net testnet` pour vos essais : ce réseau est séparé du réseau principal (`mainnet`, par
défaut).

1. **Démarrer un Nœud** (exemple Linux ; sous Windows, `s3m-node.exe` prend les mêmes arguments) :

   ```bash
   impl/target/release/s3m-node --net testnet init ~/s3m-noeud
   impl/target/release/s3m-node --net testnet --lang fr ~/s3m-noeud/node.json
   ```

   Ouvrez l'URL affichée dans la console. Elle contient un jeton d'accès : ne la partagez pas.
   → [Installer avec le binaire](docs/PRESENTATION.md#installer-avec-le-binaire) ou
   [avec Docker](docs/PRESENTATION.md#installer-avec-docker-hôte-linux)

2. **Créer son identité, puis ajouter un disque**.
   → [Premier lancement](docs/PRESENTATION.md#premier-lancement--une-identité-temporaire),
   [Ajouter un disque](docs/PRESENTATION.md#ajouter-un-disque)

3. **Ouvrir le Nœud aux inscriptions** : le rattachement automatique est désactivé par défaut.
   → [Accueillir des utilisateurs](docs/PRESENTATION.md#accueillir-des-utilisateurs-à-commencer-par-vous)

4. **Lancer un Connecteur**. Un assistant s'ouvre dans le navigateur : phrase de 24 mots, choix du Nœud,
   accès aux fichiers. Lancez l'application `S3m` avec `--net testnet` sous Windows (`S3m.exe`) et sur un bureau Linux
   (`impl/target/release/S3m`). Sur un serveur Linux et sous macOS :

   ```bash
   impl/target/release/s3m-connector --net testnet --lang fr
   ```

   Relancez la même commande pour redémarrer ensuite. Sur une machine sans écran, la console donne la
   commande `ssh -L` à lancer depuis votre ordinateur. Sous Linux, vos fichiers apparaissent dans `~/S3m` si
   le paquet `fuse3` est installé, sinon dans le tableau de bord ; sous macOS, dans le tableau de bord.

   → [Lancer S3m.exe](docs/PRESENTATION.md#lancer-s3mexe),
   [Rattachement au Nœud](docs/PRESENTATION.md#rattachement-au-nœud)

Un Nœud seul garde vos fichiers, mais ne les disperse pas : il lui faut des partenaires. En cas de
blocage : [Dépannage](docs/PRESENTATION.md#annexe-e) et
[Être joignable depuis Internet](docs/PRESENTATION.md#être-joignable-depuis-internet).

### Tester

```bash
(cd impl/core && cargo test && cargo clippy -- -D warnings)   # de même dans protocol, node, connector
bash impl/docker-test.sh                                      # impl/core avec la preuve VDF, sous Docker
```

Essais de bout en bout : [`INTEGRATION_TEST_MANIFEST.md`](INTEGRATION_TEST_MANIFEST.md). Couverture :
[`impl/CAHIER_DE_TESTS.md`](impl/CAHIER_DE_TESTS.md).

### Contribuer

Lisez d'abord [`AGENTS.md`](AGENTS.md) : périmètre d'une tâche, ordre d'implémentation
([`impl/layers.yml`](impl/layers.yml)), définition de « terminé ». L'avancement est dans
[`impl/status.yml`](impl/status.yml). Une ambiguïté de la spécification se signale dans
[`impl/SPEC_GAPS.md`](impl/SPEC_GAPS.md), sans improviser.

## Documentation

La spécification suit une règle : **un fait n'est écrit qu'à un seul endroit**. Son organisation est
décrite dans [`docs/index.md`](docs/index.md).

```bash
python -m venv .venv
.venv/bin/pip install -r requirements.txt        # Windows : .venv\Scripts\pip
.venv/bin/mkdocs serve                           # http://127.0.0.1:8000
.venv/bin/mkdocs build --strict                  # à garder vert
```

> **Sécurité** : si un message pousse à installer le paquet `properdocs` pendant la construction, ne le
> faites pas. Il a été relevé dans un environnement de build de ce projet et jugé malveillant.
> Reconstruisez l'environnement depuis `requirements.txt`.

### Conventions

- **Structures de données** : modifiez les `.fbs` de `schemas/`, jamais les tableaux des pages, qui en
  sont générés. Une table FlatBuffers = une page.
- **Plan et liens** : [`manifest.yml`](manifest.yml) porte l'identifiant, le chemin et les références de
  chaque page. Les sections « Référencé par » sont calculées à la construction.
- **Tests liés** : le champ `verified_by` de `manifest.yml` cite les tests qui couvrent la page.
- **Document consolidé** : `ST-S3M-2026-V3.md` est généré, ne le modifiez pas.

Pour ajouter une page : une entrée dans `manifest.yml`, `python scripts/scaffold.py` pour créer le
gabarit, la rédaction, puis `mkdocs build --strict`.

### Fichiers pivots

À prendre comme modèles :

| Page | Modèle pour |
|---|---|
| [`DispersalManifest`](docs/02-schemas/dispersal/DispersalManifest.md) | Un schéma riche, avec diagramme |
| [`Partner`](docs/02-schemas/dispersal/Partner.md) | Un schéma minimal |
| [`k-attach`](docs/03-crypto/k-attach.md) | Une page de cryptographie |
| [`dispersion-transactionnelle`](docs/04-protocols/dispersion-transactionnelle.md) | Un protocole, étape par étape |
| [`reference-consolidee`](docs/06-procedures-secours/reference-consolidee.md) | Une page de liens, sans redite |

## Licence

Code source sous licence [MIT](LICENSE). Les exécutables Windows du Connecteur sont sous GPL-3.0 : voir
[Licences](LICENCES.md).
