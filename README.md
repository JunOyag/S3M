# S3M — votre stockage en essaim, déjà prêt pour l'ère quantique

**Votre NAS peut brûler. Pas vos fichiers.**

S3M chiffre vos fichiers sur votre ordinateur, en garde une copie complète sur votre serveur (NAS, VPS ou
Raspberry Pi), puis en disperse des fragments illisibles sur 12 autres serveurs, tenus par d'autres
utilisateurs. Perdez le vôtre et 8 de ces 12 serveurs : tout se reconstruit, avec 24 mots que vous seul
détenez. Et parce qu'une donnée volée aujourd'hui peut être déchiffrée demain, la protection de vos fichiers
est **déjà post-quantique**. Pas de compte, pas d'abonnement : vous prêtez de l'espace disque, l'essaim
protège vos données.

**[Présentation illustrée](docs/PRESENTATION.md)** · **[Spécification](docs/index.md)** ·
[Spécification en un seul document](ST-S3M-2026-V3.md) · [Compiler et lancer](#développement)

## Points forts

- **Résiste au pire** : incendie, vol, disque mort. Chaque groupe de 4 blocs donne 12 fragments, répartis
  sur 12 serveurs différents. 4 fragments suffisent à le reconstruire, même sans votre serveur.
- **Illisible pour les autres** : vos fichiers sont chiffrés avant de quitter votre ordinateur. Ni votre
  serveur ni les autres ne peuvent les lire.
- **Souverain** : aucun fournisseur cloud ne détient à la fois vos fichiers et leurs clés. Une demande fondée
  sur le Cloud Act, ou sur une loi équivalente, adressée à un hébergeur n'obtiendrait que des données
  chiffrées.
- **Post-quantique dès maintenant** : les algorithmes ML-KEM et ML-DSA s'ajoutent aux classiques X25519 et
  Ed25519. Il faudrait casser les deux familles. Ce [mode hybride](docs/08-agilite-crypto/tag-hybride.md)
  est toujours actif, sans rien à régler.
- **Sans datacenter dédié** : l'essaim utilise l'espace disque de serveurs déjà allumés, chez des utilisateurs
  comme vous. Aucun site central à construire, à saisir ou à faire tomber.
- **Du troc, pas de facture** : pour 1 Go protégé, vous hébergez environ 3 Go de fragments pour les autres.
- **IPv4 et IPv6** : votre serveur utilise les deux, sans réglage. Avec une adresse IPv6 publique, il est
  joignable directement même quand votre opérateur partage votre IPv4, à condition d'autoriser son port dans le
  pare-feu de la box.
- **Aucun verrouillage** : ni compte, ni hébergeur imposé. Vous changez de serveur en gardant votre identité.
- **Continue sans votre serveur** : s'il tombe en panne, vos modifications sont déposées, chiffrées, sur des
  [serveurs de secours](docs/04-protocols/espace-secours.md) jusqu'à son retour.

**Vocabulaire** : dans la suite, l'application sur votre ordinateur s'appelle le **Connecteur**, votre serveur
est un **Nœud**, les serveurs qui gardent vos fragments sont vos **partenaires**, et l'ensemble forme
l'**essaim**.

## Limites à connaître

- **Projet jeune** (version 0.1.0-beta.13) : gardez une autre copie de vos données.
- **Démarrage lent** : il faut 12 partenaires, et leur confiance se gagne en semaines.
- **Aucune récupération** si vous perdez la phrase et tous vos appareils.
- **Métadonnées visibles** : votre Nœud voit volumes, horaires et adresse IP ; l'adresse des Nœuds est
  publique. Un poste infecté voit tout ce que vous ouvrez.
- **Post-quantique, pas encore partout** : le transport (Noise, QUIC) reste classique. Vos fichiers sont
  chiffrés avant l'envoi ; ce sont les métadonnées d'un trafic enregistré aujourd'hui qui restent exposées
  ([détail](docs/08-agilite-crypto/k-attach-kem.md#limites)).
- **C'est vous l'administrateur** : NAT, disques, alertes, mises à jour.
- **API compatible S3 locale seulement** : elle sert les logiciels de votre ordinateur, pas un serveur ni une
  application distante ([ce qu'elle accepte](docs/04-protocols/api-s3.md)). Le lecteur existe sous Windows et Linux, le dossier synchronisé sous
  Windows seulement ; ailleurs, l'accès se fait par la page web locale.

Le détail est dans [Threat model et limites](docs/PRESENTATION.md#annexe-f).

## Nouveautés

> **Vous venez de la 0.1.0-beta.7 ?** Le post-quantique a changé les formats, sans conversion : la beta.13 refuse
> les identités et les données des versions précédentes. Copiez d'abord vos fichiers hors de S3M, puis
> réinstallez à neuf vos Nœuds **et** vos Connecteurs.

- **Phrase de récupération** : [masquée, vérifiée, puis plus jamais affichée](docs/07-deploiement/packaging.md),
  avec un historique des affichages et une fiche à imprimer (beta.13).
- **Contacts** : [QR code animé](docs/04-protocols/partage.md), lisible par une caméra ordinaire, ou en image à
  envoyer (beta.13).
- **API compatible S3** : restic, rclone et d'autres logiciels de
  sauvegarde peuvent [écrire dans S3M](docs/04-protocols/api-s3.md) depuis votre ordinateur. À activer dans le
  Connecteur, en mode expert, page « API S3 ». Depuis la beta.11, elle s'ouvre aussi, au choix,
  au [réseau local ou à Internet](docs/04-protocols/api-s3.md#portee), en HTTPS, et
  un bucket peut désigner [n'importe quel dossier](docs/04-protocols/api-s3.md#buckets-relies), avec des droits par clé.
- **IPv6** : [connexions directes en IPv6](docs/01-network-dht/traversee-nat.md#ipv6) entre Nœuds et depuis le
  Connecteur. L'adresse n'est publiée qu'après la connexion réussie d'un autre Nœud. Essayé sous Docker, pas
  encore derrière une vraie box.
- **Post-quantique** : [clés et signatures hybrides](docs/08-agilite-crypto/tag-hybride.md), seul format accepté.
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
