#!/bin/bash
# Démarrage du Nœud en conteneur (deploiement.packaging#image-docker) :
# configuration créée au premier lancement, compte du NAS respecté.
#
#   PUID, PGID   compte et groupe propriétaires du dossier /data (10001)
#   S3M_NET      mainnet (défaut) ou testnet
#   S3M_LANG     langue de la console : en (défaut), fr ou ko
#
# Sans argument : lance /data/node.json. Avec arguments : `s3m-node <arguments>`.
set -euo pipefail
options=()
[ -n "${S3M_NET:-}" ] && options+=(--net "$S3M_NET")
[ -n "${S3M_LANG:-}" ] && options+=(--lang "$S3M_LANG")

en_tant_que=()
if [ "$(id -u)" = 0 ]; then
  uid="${PUID:-10001}" gid="${PGID:-10001}"
  case "$uid$gid" in *[!0-9]*) echo "PUID et PGID : nombres attendus" >&2; exit 2 ;; esac
  if [ "$uid" = 0 ]; then echo "PUID=0 refusé : le Nœud ne tourne pas en root" >&2; exit 2; fi
  # Dossier vide créé par Docker (root, ou compte de l'image) : remis au
  # compte demandé. Tout autre dossier est laissé tel quel.
  case "$(stat -c %u /data)" in
    0 | 10001) if [ -z "$(ls -A /data)" ]; then chown "$uid:$gid" /data; fi ;;
  esac
  en_tant_que=(setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs)
fi
export HOME=/data

if [ $# -gt 0 ]; then
  exec "${en_tant_que[@]}" s3m-node "${options[@]}" "$@"
fi
if ! "${en_tant_que[@]}" test -w /data; then
  echo "/data n'est pas accessible en écriture au compte ${uid:-$(id -u)}:${gid:-$(id -g)}." >&2
  echo "Il appartient à $(stat -c %u:%g /data) : indiquez ces nombres dans PUID et PGID." >&2
  echo "/data is not writable by this account: set PUID and PGID to its owner, shown above." >&2
  exit 2
fi
if ! "${en_tant_que[@]}" test -e /data/node.json; then
  "${en_tant_que[@]}" s3m-node "${options[@]}" init /data
fi
exec "${en_tant_que[@]}" s3m-node "${options[@]}" /data/node.json
