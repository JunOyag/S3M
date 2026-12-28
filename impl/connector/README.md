# impl/connector — Connecteur (Rust natif)

Moteur client de l'Utilisateur : chiffre, envoie et relit les fichiers. Lie
`impl/core` et `impl/protocol`. Deux exécutables : `s3m-connector` (ligne de
commande) et `S3m` (application de bureau, option `tray`).

- **Quoi lire** : l'en-tête `//!` de chaque fichier de `src/` nomme l'id de
  spec qu'il réalise ; l'avancement par id est dans `impl/status.yml`.
- **Tableau de bord** : `dashboard/`, embarqué dans l'exécutable. Les textes se
  modifient dans `dashboard/i18n/`, puis `build.py` régénère `i18n.js` ici et
  dans `impl/node`.
- **Installation et réglages** : `docs/07-deploiement/packaging.md`.

| Option | Ajoute |
|---|---|
| `mount` | lecteur monté (WinFsp sous Windows, FUSE sous Linux) |
| `folder` | dossier synchronisé sous Windows |
| `tray` | application `S3m` (Windows, Linux), avec `mount` et `folder` |
| `vdf` | preuve de travail réelle |

Tests : `cargo test` (démarre des Nœuds réels de `impl/node` sur 127.0.0.1).
Dépendances de compilation : `impl/TECH_STACK.md`.
