#!/usr/bin/env bash
# Exécutables Windows depuis Git Bash : appelle package-windows.ps1, seule
# version de la fabrication (chemins masqués, licences, contrôle final).
# Usage, depuis la racine du dépôt :  bash impl/package-windows.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
exec powershell -ExecutionPolicy Bypass -File "$(cygpath -w "$here/package-windows.ps1")"
