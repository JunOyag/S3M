# Image du Nœud S3m (deploiement.packaging#image-docker). Utilisation :
# docker/compose.yaml.
#
# Depuis les sources, à la racine du dépôt :
#   docker build -f impl/node/Dockerfile -t s3m-node impl
# Depuis les exécutables déjà fabriqués (images publiées, impl/package-docker.sh) :
#   docker build -f impl/node/Dockerfile --build-arg PROGRAMME=dist \
#     --build-arg DIST=dist/linux-x64 -t s3m-node impl
ARG PROGRAMME=sources

FROM rust:1-bookworm AS compilation
RUN apt-get update -qq && apt-get install -y -qq cmake libgmp-dev libclang-dev >/dev/null
WORKDIR /src
COPY core core
COPY protocol protocol
COPY node node
RUN cd node && cargo build --release --locked --features vdf --bin s3m-node

FROM scratch AS sources
COPY --from=compilation /src/node/target/release/s3m-node /bin/

FROM scratch AS dist
ARG DIST=dist/linux-x64
COPY ${DIST}/s3m-node /bin/
COPY ${DIST}/LICENSE ${DIST}/LICENCES.md ${DIST}/LICENCES-TIERCES.txt /share/doc/s3m/
COPY ${DIST}/licenses /share/doc/s3m/licenses/

FROM ${PROGRAMME} AS programme

FROM debian:bookworm-slim
LABEL org.opencontainers.image.title="S3m Node" \
      org.opencontainers.image.source="https://github.com/JunOyag/S3M" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends libgmp10 ca-certificates >/dev/null \
    && rm -rf /var/lib/apt/lists/* /var/log/* \
    && useradd --system --home /data --uid 10001 --user-group p2p && mkdir -p /data && chown p2p:p2p /data
COPY --from=programme / /usr/local/
COPY --chmod=755 docker/demarrer.sh /usr/local/bin/s3m-demarrer
COPY --chmod=755 docker/etat.sh /usr/local/bin/s3m-etat
VOLUME /data
EXPOSE 4001 4001/udp 4003
HEALTHCHECK --interval=60s --timeout=10s --start-period=60s CMD ["s3m-etat"]
# Démarré en root pour prendre le compte PUID:PGID ; le Nœud, lui, n'est
# jamais root.
ENTRYPOINT ["s3m-demarrer"]
