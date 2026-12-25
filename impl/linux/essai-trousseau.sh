#!/bin/bash
# Essai du trousseau du bureau avec un vrai GNOME Keyring, dans une session et
# un trousseau jetables (paquets : gnome-keyring, dbus, libglib2.0-bin).
set -euo pipefail
cd "$(dirname "$0")/../protocol"
export HOME_ESSAI; HOME_ESSAI="$(mktemp -d)"
trap 'rm -rf "${HOME_ESSAI:?}"' EXIT
exec_essai='printf essai | gnome-keyring-daemon --unlock --components=secrets >/dev/null; "$@"'
cargo test --locked --features secret-service --test keyring --no-run
timeout 300 env XDG_DATA_HOME="$HOME_ESSAI" XDG_RUNTIME_DIR="$HOME_ESSAI" DISPLAY=:98 S3M_ESSAI_TROUSSEAU=1 \
  dbus-run-session -- bash -c "$exec_essai" essai \
  cargo test --locked --features secret-service --test keyring
