#!/usr/bin/env bash
# Ajoute S3m au menu des applications, pour ce compte seulement et sans droit
# d'administration (deploiement.packaging, « Application de bureau (Linux) »).
# Facultatif : les programmes fonctionnent aussi depuis ce dossier.
#
#   ./installer.sh             installe ou met à jour
#   ./installer.sh --retirer   retire (--remove), sans toucher aux identités
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${HOME:?}"
# Un chemin relatif est à ignorer (spécification XDG).
data="${XDG_DATA_HOME:-}"; [[ "$data" == /* ]] || data="$HOME/.local/share"
config="${XDG_CONFIG_HOME:-}"; [[ "$config" == /* ]] || config="$HOME/.config"
bin="$HOME/.local/bin"
entry="$data/applications/s3m.desktop"
icon="$data/icons/hicolor/256x256/apps/s3m.png"
programs=(S3m s3m-connector s3m-node)

say() { case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in fr*) echo "$1" ;; *) echo "$2" ;; esac; }

case "${1:-}" in
  '') ;;
  --retirer | --remove)
    for p in "${programs[@]}"; do rm -f -- "$bin/$p"; done
    rm -f -- "$entry" "$icon" "$config/autostart/s3m.desktop" "$config/autostart/s3m-testnet.desktop"
    say "S3m est retiré. Vos identités restent dans $data/S3m." \
      "S3m is removed. Your identities remain in $data/S3m."
    exit 0
    ;;
  *)
    say "usage : $0 [--retirer]" "usage: $0 [--remove]" >&2
    exit 2
    ;;
esac

for p in "${programs[@]}"; do
  if [ ! -f "$here/$p" ]; then
    say "$p est introuvable à côté de ce script : décompressez toute l'archive." \
      "$p is missing next to this script: extract the whole archive." >&2
    exit 1
  fi
done
mkdir -p "$bin" "$(dirname "$entry")" "$(dirname "$icon")"
# `install` remplace le fichier : un programme en cours d'exécution continue.
for p in "${programs[@]}"; do install -m 755 "$here/$p" "$bin/$p"; done
install -m 644 "$here/s3m.png" "$icon"

# Exec : argument entre guillemets, puis chaque « \ » doublé dans le fichier.
exe="$(sed -e 's/[\\"`$]/\\&/g' -e 's/%/%%/g' -e 's/\\/\\\\/g' <<<"$bin/S3m")"
cat >"$entry" <<EOF
[Desktop Entry]
Type=Application
Name=S3m
Comment=Encrypted storage shared between trusted computers
Comment[fr]=Stockage chiffré réparti entre ordinateurs de confiance
Exec="$exe"
Icon=s3m
Terminal=false
Categories=Network;FileTransfer;
EOF

say "S3m est installé : cherchez « S3m » dans le menu des applications." \
  "S3m is installed: look for “S3m” in the applications menu."
command -v fusermount3 >/dev/null || say \
  "Le paquet fuse3 manque : sans lui, vos fichiers restent accessibles dans le navigateur, pas dans un dossier." \
  "The fuse3 package is missing: without it, your files are available in the browser, not in a folder."
