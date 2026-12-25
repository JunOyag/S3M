#!/usr/bin/env bash
# Exécutables Linux de S3m (deploiement.packaging) : Nœud, Connecteur et
# application de bureau S3m en release, avec preuve VDF ; lecteur FUSE.
#
# Prérequis : Rust, cmake, un compilateur C++, libgmp-dev, libclang-dev.
# À l'exécution : libgmp10, et fuse3 pour le lecteur (sinon, accès par la page
# web locale). Licences des binaires : LICENCES.md, copié avec eux.
#
# Usage, depuis la racine du dépôt :  bash impl/package-linux.sh
# Résultat : impl/dist/linux-<x64|arm64>/
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(dirname "$here")"
case "$(uname -m)" in
  x86_64) arch=x64 ;;
  aarch64) arch=arm64 ;;
  *) echo "architecture non prévue : $(uname -m)" >&2; exit 1 ;;
esac
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
target="${CARGO_TARGET_DIR:-$here/target}"

# Chemins de cette machine masqués dans les binaires (Rust, puis C++ de
# chiavdf). La dernière règle applicable l'emporte : de la plus générale à la
# plus précise.
sep=$'\x1f'
flags="${CARGO_ENCODED_RUSTFLAGS:-}"
[ -n "$flags" ] && flags+="$sep"
for m in "$HOME=/home" "$root=/s3m" "$cargo_home=/cargo"; do
  flags+="--remap-path-prefix=$m$sep"
  export CFLAGS="${CFLAGS:-} -ffile-prefix-map=$m" CXXFLAGS="${CXXFLAGS:-} -ffile-prefix-map=$m"
done
export CARGO_ENCODED_RUSTFLAGS="${flags%"$sep"}"

features() { if [ "$1" = connector ]; then echo "vdf tray"; else echo vdf; fi; }
for c in node connector; do
  echo "== $c ($(features "$c"))"
  (cd "$here/$c" && cargo build --release --locked --features "$(features "$c")" --bins)
done
programs=(s3m-node s3m-connector S3m)

dist="$here/dist/linux-$arch"
rm -rf "${dist:?}"
mkdir -p "$dist"
for p in "${programs[@]}"; do
  install -m 755 "$target/release/$p" "$dist/"
  strip "$dist/$p"
done
install -m 755 "$here/linux/installer.sh" "$dist/"
install -m 644 "$here/linux/s3m.png" "$dist/"
cp "$root/LICENSE" "$root/LICENCES.md" "$dist/"
cp -r "$root/licenses" "$dist/"

# Licences des bibliothèques Rust embarquées.
crates="$(for c in node connector; do
  cargo tree --locked --manifest-path "$here/$c/Cargo.toml" --features "$(features "$c")" -e normal --prefix none --format '{p}|{l}|{r}'
done)"
{
  echo "Bibliothèques Rust incluses dans les exécutables S3M, avec leurs licences."
  sed 's/ (\*)$//' <<<"$crates" | sort -u | while IFS='|' read -r id licence url; do
    read -r name version _ <<<"$id"
    case "$name" in '' | s3m-*) continue ;; esac
    dir="$(compgen -G "$cargo_home/registry/src/*/$name-${version#v}" | head -1)" || true
    [ -n "$dir" ] || { echo "sources de $name introuvables : licence non vérifiable" >&2; exit 1; }
    printf '\n%s\n%s %s\nLicence : %s\nSource : %s\n' "$(printf '=%.0s' {1..78})" "$name" "$version" "$licence" "$url"
    find "$dir" -maxdepth 1 -type f | sort | while read -r t; do
      if [[ "$(basename "$t" | tr '[:upper:]' '[:lower:]')" =~ ^(licen[cs]e|copying|notice|copyright) ]]; then
        printf '\n--- %s\n' "$(basename "$t")"
        cat "$t"
        echo
      fi
    done
  done
} >"$dist/LICENCES-TIERCES.txt"

# Contrôles : aucun chemin de cette machine, exécutables qui démarrent.
for f in "${programs[@]}"; do
  for p in "$HOME/" "$root/" "$cargo_home/"; do
    if grep -qaF -- "$p" "$dist/$f"; then
      echo "$f contient le chemin $p : ne pas distribuer." >&2
      exit 1
    fi
  done
  "$dist/$f" --version
done
echo "Exécutables dans $dist"
