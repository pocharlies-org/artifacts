# artifacts-dex image: Dex v2.46.1 built from pinned source on a digest-pinned Go builder and a
# digest-pinned distroless static base. Only cmd/dex is built: no docker-entrypoint, no
# gomplate, no entrypoint script and no shell in the final image. Chart and compose pass an
# already-rendered config to the binary (`dex serve /etc/dex/config.yaml`).
#
# Build from the repository root (the root .dockerignore lets only dex/dependencies.patch into
# the context; dex/README.md has the rebuild and dependency-bump procedure):
#   docker build --platform linux/amd64 --provenance=false --sbom=false \
#     --build-arg REVISION="$(git rev-parse HEAD)" \
#     --build-arg SOURCE="https://github.com/pocharlies-org/artifacts" \
#     -f dex/Dockerfile -t artifacts-dex:dev .
# Run as the numeric non-root user below with a read-only root filesystem (Dex with memory
# storage writes no file):
#   docker run --read-only --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges \
#     -v "$PWD/dex-config.yaml:/etc/dex/config.yaml:ro" artifacts-dex:dev
# Published images: .github/workflows/publish.yml (README, "Dex image").

# Go 1.27.5 (digest-pinned): the next 1.27.x patch after the 1.27.3 builder upstream v2.46.1
# uses; 1.27.3 trips trivy with fixed Go stdlib HIGHs (CVE-2026-97044, CVE-2026-97048,
# CVE-2026-97049, CVE-2026-97050, CVE-2026-97053) fixed in 1.27.5. Bump only together with
# dex/README.md and a new trivy scan.
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder

# Pinned Dex source: commit 75eb19238e10fc4750e7efb05a4031b254b04029 (tag v2.46.1). The build
# fails unless HEAD is that commit and carries that tag.
ARG DEX_COMMIT=75eb19238e10fc4750e7efb05a4031b254b04029
ARG DEX_TAG=v2.46.1

# git for the clone and `git apply`; gcc/musl-dev for the static cgo binary (go-sqlite3);
# ca-certificates for the runtime CA bundle copied into the final stage.
RUN apk add --no-cache git gcc musl-dev ca-certificates && git version

RUN git clone https://github.com/dexidp/dex.git /src/dex \
 && cd /src/dex \
 && git checkout --detach "$DEX_COMMIT" \
 && [ "$(git rev-parse HEAD)" = "$DEX_COMMIT" ] \
 && git tag --points-at HEAD | grep -qx "$DEX_TAG"

WORKDIR /src/dex

# Dependency version bumps only (dex/dependencies.patch; see dex/README.md). Fails if the patch
# no longer applies to the pinned commit. Sum database verification stays on; go mod verify runs
# before the build.
COPY dex/dependencies.patch /tmp/dex/dependencies.patch
RUN git apply --check /tmp/dex/dependencies.patch && git apply /tmp/dex/dependencies.patch \
 && go mod verify

ENV CGO_ENABLED=1
RUN go build -trimpath \
      -ldflags '-w -X main.version=v2.46.1 -linkmode external -extldflags "-static"' \
      -o /out/dex ./cmd/dex
RUN mkdir -p /out/etc/dex

FROM gcr.io/distroless/static-debian13:nonroot@sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3 AS final

# REVISION is the 40-hex commit the image is built from; the workflows set it.
ARG REVISION=""
ARG SOURCE="https://github.com/pocharlies-org/artifacts"
LABEL org.opencontainers.image.source="${SOURCE}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.version="v2.46.1" \
      org.opencontainers.image.title="artifacts-dex" \
      org.opencontainers.image.description="Dex v2.46.1 OpenID Connect broker for an artifacts host" \
      org.opencontainers.image.licenses="Apache-2.0"

# The chart runs `command: ["dex", "serve", "/etc/dex/config.yaml"]`, which resolves `dex`
# from PATH; compose uses the absolute entrypoint /usr/local/bin/dex.
ENV PATH=/usr/local/bin

# Root-owned and read-only for everyone. The CA bundle from the builder (apk's ca-certificates,
# current at build time) is copied over the base's copy so outbound TLS to the connectors uses
# fresh roots. `web/` is copied to /srv/dex/web for a config that sets frontend.dir; the default
# frontend assets are embedded in the binary.
COPY --from=builder /out/dex /usr/local/bin/dex
COPY --from=builder /src/dex/web /srv/dex/web
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# Empty mount point for the config directory volume (the chart mounts the rendered config
# there); existing in the image so a bind mount writes nothing to the layer.
COPY --from=builder /out/etc/dex /etc/dex

# Numeric uid/gid of the distroless nonroot user; the chart runs the pod as 65532:65532.
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/dex"]
CMD ["serve", "/etc/dex/config.yaml"]

# Dex web listener (web.http: 0.0.0.0:5556).
EXPOSE 5556
