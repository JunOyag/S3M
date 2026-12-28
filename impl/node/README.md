# impl/node — Nœud (Rust natif)

Exécutable `s3m-node` : stocke les blocs, les disperse chez des partenaires et
sert les Connecteurs. Lie `impl/core` et `impl/protocol`.

- **Quoi lire** : l'en-tête `//!` de chaque fichier de `src/` nomme l'id de
  spec qu'il réalise ; l'avancement par id est dans `impl/status.yml`.
- **Tableau de bord** : `dashboard/`, embarqué dans l'exécutable. `i18n.js` est
  généré par `impl/connector/dashboard/i18n/build.py`.
- **Installation et réglages** : `docs/07-deploiement/packaging.md`.

Tests : `cargo test`. Option `vdf` : preuve de travail réelle (dépendances de
compilation dans `impl/TECH_STACK.md`).
