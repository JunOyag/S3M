#!/bin/bash
# Contrôle de santé : le tableau de bord du Nœud répond (il n'écoute que
# 127.0.0.1, et reste ouvert quand le Nœud attend d'être configuré ou
# déverrouillé).
set -eu
f=/data/data/${S3M_NET:-mainnet}/dashboard.json
port="$(sed -n 's/.*"port"[^0-9]*\([0-9]\{1,5\}\).*/\1/p' "$f" | head -1)"
exec 3<>"/dev/tcp/127.0.0.1/$port"
printf 'GET /logo.png HTTP/1.0\r\nHost: localhost:%s\r\n\r\n' "$port" >&3
read -r -t 5 _ code _ <&3
[ "$code" = 200 ]
