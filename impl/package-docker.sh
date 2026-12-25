#!/usr/bin/env bash
# Image Docker du Nœud (deploiement.packaging#image-docker), à partir des
# exécutables de package-linux.sh, essayée puis enregistrée dans un fichier à
# importer sur le NAS (`docker load`).
#
# Usage, depuis la racine du dépôt :  bash impl/package-docker.sh
# Prérequis : Docker, et impl/dist/linux-<x64|arm64>/ de cette machine.
# Résultat : impl/dist/S3m-<version>-docker-<arch>.tar.gz et S3m-<version>-compose.yaml
set -euo pipefail
cd "$(dirname "$0")"
case "$(uname -m)" in
  x86_64) arch=x64 ;;
  aarch64) arch=arm64 ;;
  *) echo "architecture non prévue : $(uname -m)" >&2; exit 1 ;;
esac
version="$(sed -n 's/^version = "\(.*\)"\r\{0,1\}$/\1/p' node/Cargo.toml | head -1)"
image="s3m-node:$version"
docker build -q -f node/Dockerfile --build-arg PROGRAMME=dist --build-arg "DIST=dist/linux-$arch" -t "$image" .

# Essai : premier lancement sur un dossier vide, sous un compte de NAS.
nom="s3m-essai-$$"
fin() { docker rm -f "$nom" >/dev/null 2>&1 || true; docker volume rm "$nom" "$nom-r" >/dev/null 2>&1 || true; }
trap fin EXIT
echec() { echo "essai de l'image : $1" >&2; docker logs "$nom" >&2 || true; exit 1; }
sain() {
  for _ in $(seq 40); do docker exec "$nom" s3m-etat 2>/dev/null && return; sleep 0.5; done
  echec "le tableau de bord ne répond pas"
}
docker run --rm "$image" --version | grep -F "s3m-node $version " >/dev/null || echec "version"
docker run -d --name "$nom" -e PUID=1026 -e PGID=100 -e S3M_NET=testnet -v "$nom:/data" "$image" >/dev/null
sain
[ "$(docker exec "$nom" stat -c %u:%g /proc/1 /data /data/node.json | sort -u)" = 1026:100 ] || echec "compte du Nœud ou des fichiers"
docker exec "$nom" sh -c 'grep -q "^CapEff:.0*$" /proc/1/status' || echec "privilèges conservés"
avant="$(docker exec "$nom" cat /data/node.json | sha256sum)"
debut=$SECONDS
docker restart -t 30 "$nom" >/dev/null
[ $((SECONDS - debut)) -lt 15 ] || echec "arrêt trop lent"
sain
[ "$avant" = "$(docker exec "$nom" cat /data/node.json | sha256sum)" ] || echec "configuration changée au redémarrage"
# Dossier d'un autre compte : refus expliqué, rien n'est modifié.
docker run --rm -v "$nom-r:/data" --entrypoint sh "$image" -c 'touch /data/x; chown 1:1 /data; chmod 700 /data'
if docker run --rm -v "$nom-r:/data" "$image" >/dev/null 2>&1; then echec "dossier d'un autre compte accepté"; fi

mkdir -p dist
docker save "$image" | gzip -9 >"dist/S3m-$version-docker-$arch.tar.gz"
sed "s/VERSION/$version/g" docker/compose.yaml >"dist/S3m-$version-compose.yaml"
ls -l "dist/S3m-$version-docker-$arch.tar.gz"
