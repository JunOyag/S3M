# CLAUDE.md — Instructions pour Claude Code sur ce dépôt

Ce dépôt combine deux sous-projets qui doivent être fusionnés côte à côte :
- `s3m-docs/` (spec pilotée par le code : `docs/`, `schemas/`, `manifest.yml`,
  `impl/layers.yml`, `impl/status.yml`, `impl/TECH_STACK.md`, `AGENTS.md`) — déjà fourni.
- `impl/core/`, `impl/protocol/`, `impl/node/`, `impl/connector/` — code Rust à faire
  croître phase par phase (voir `impl/TECH_STACK.md`).

**Avant toute action, lis `AGENTS.md` en entier.** Ce fichier CLAUDE.md ne le duplique pas
(principe du projet : aucun fait à deux endroits) — il ne fait que rappeler les points sur
lesquels une session Claude Code se trompe le plus souvent.

## Règles non négociables (résumé — la source de vérité reste `AGENTS.md`)

1. **Périmètre** : une session ne touche que le sous-répertoire correspondant au
   `component` de l'id assigné (`core` / `protocol` / `node` / `connector`), plus sa propre entrée dans
   `impl/status.yml` et le champ `verified_by` de sa page dans `manifest.yml`. Jamais autre
   chose. Un id `node+connector` = deux tâches séparées, pas une session qui touche les deux
   répertoires.
2. **Contexte minimal** : pour un id `X`, lire uniquement `docs/<chemin de X>.md`, ses `refs`
   déclarées dans `manifest.yml`, le `.fbs` source si `X` est un schéma, et la section de
   `impl/layers.yml` où `X` apparaît. Ne pas parcourir tout `impl/` en cours de construction
   par d'autres sessions.
3. **Ordre d'implémentation** : `impl/layers.yml`, phase par phase — jamais l'ordre des
   `refs` de `manifest.yml` (cyclique, informatif seulement). Vérifier
   `python3 scripts/plan.py --graph schema` pour l'ordre de codegen FlatBuffers.
4. **Ambiguïté ou incohérence de spec** : ne jamais improviser. Ajouter une entrée dans
   `impl/SPEC_GAPS.md` (format imposé dans ce fichier) et attendre arbitrage — voir
   `AGENTS.md` §5.
5. **Ne pas réimplémenter depuis zéro** : le VDF de Wesolowski (lier `chiavdf` via FFI) et
   Reed-Solomon (`reed-solomon-erasure`) sont des bibliothèques auditées à *lier*, jamais du
   code maison — voir `impl/TECH_STACK.md`, section "Bibliothèques à ne PAS réimplémenter".
6. **Définition de "terminé"** pour un id : voir `AGENTS.md` §3 (code conforme à la page +
   tests des invariants explicites + `impl/status.yml` à `done` + `verified_by` renseigné +
   `mkdocs build --strict` toujours vert). Ne jamais marquer `done` sans ces 5 conditions.

## État actuel (2026-12-16)

- **Orchestration** : Claude Code est la seule IA du projet, orchestrateur compris.
- **Spec V3 intégrée** (entrée « Spec V3 » de `impl/SPEC_GAPS.md`).
- **Avancement par id** : `impl/status.yml` (source unique ; ne pas le recopier ici).
  Questions de spec encore ouvertes : liste en tête de `impl/SPEC_GAPS.md`.
  Couverture et campagnes d'essais : `impl/CAHIER_DE_TESTS.md`.
- **Changement d'algorithme** : socle fait, aucune transition ouverte
  (`docs/08-agilite-crypto/migration-vehicule.md`).
- **Phase 7 (post-quantique) faite** : mode hybride (tag 2) seul accepté
  (`docs/08-agilite-crypto/tag-hybride.md`).
- Builds : `cargo test` en local (Windows) ; lecteur : `--features mount` (WinFsp + LLVM) ;
  dossier synchronisé : `--features folder` ; application `S3m` (Windows, Linux) : `--features tray` ;
  VDF natif Windows : `--features vdf` (MSVC + CMake + LLVM, DLL MPIR dans le PATH, par
  exemple `impl/dist/windows`) ; exécutables : `powershell -ExecutionPolicy Bypass -File
  .\impl\package-windows.ps1` ; tests `--features vdf` via `bash impl/docker-test.sh` ;
  types FlatBuffers via `bash impl/protocol/gen.sh` ; essais de bout en bout :
  `tests/integration/` (`INTEGRATION_TEST_MANIFEST.md`).
- Documentation : utiliser l'environnement `.venv` du dépôt (`python3` système absent sous
  Windows), par exemple `.venv/Scripts/python.exe -m mkdocs build --strict`.

## Commandes utiles

```bash
cd impl/core && cargo test              # tests Phase 0
cd impl/core && cargo clippy -- -D warnings
python3 scripts/plan.py --graph schema --json impl/schema-order.json
python3 scripts/status.py               # cohérence docs/ vs impl/status.yml
mkdocs build --strict                   # ne doit jamais casser après un commit de code
```
