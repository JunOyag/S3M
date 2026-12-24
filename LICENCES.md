# Licences de S3M

Le **code source** de ce dépôt est sous licence [MIT](LICENSE). Les **exécutables Windows** embarquent des
composants tiers, qui changent la licence de certains d'entre eux :

| Fichier distribué | Licence | Raison |
|---|---|---|
| `s3m-node.exe` | MIT | Aucun composant GPL |
| `S3m.exe`, `s3m-connector.exe` | [GPL-3.0](licenses/GPL-3.0.txt) | Incluent `winfsp-rs` (GPL-3.0) pour le lecteur monté |
| `mpir*.dll` | [LGPL-3.0](licenses/LGPL-3.0.txt) ou ultérieure | Bibliothèque MPIR, livrée sans modification par chiavdf |

Un Connecteur compilé sans les features `mount` et `tray` n'inclut pas `winfsp-rs` et reste sous MIT.

## Sources correspondantes

- **S3M** : <https://github.com/JunOyag/S3M>, au tag de la version distribuée. Les versions exactes des
  dépendances sont dans les fichiers `Cargo.lock` ; la fabrication est décrite par
  [`impl/package-windows.ps1`](impl/package-windows.ps1).
- **winfsp-rs** : <https://crates.io/crates/winfsp>.
- **MPIR** : <https://github.com/wbhart/mpir>, DLL fournies par la crate <https://crates.io/crates/chiavdf>.
  Elles sont chargées dynamiquement : vous pouvez les remplacer par votre propre version compatible.

## Attributions

> WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos
> <https://github.com/winfsp/winfsp>

WinFsp lui-même n'est pas distribué avec S3M : il s'installe séparément.

Les licences des autres bibliothèques Rust sont réunies dans `LICENCES-TIERCES.txt`, généré à côté des
exécutables par `impl/package-windows.ps1`.
