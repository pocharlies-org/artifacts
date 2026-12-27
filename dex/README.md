# Dex image

`dex/Dockerfile` builds our own Dex image from source and replaces the upstream Dex image in
production (the upstream images fail the image vulnerability gate):

- **Source**: Dex `v2.46.1`, pinned by commit `75eb19238e10fc4750e7efb05a4031b254b04029`. The
  builder clones `github.com/dexidp/dex` and fails unless `git rev-parse HEAD` equals that commit
  and `git tag --points-at HEAD` includes `v2.46.1`.
- **Builder**: `golang:1.27.5-alpine3.24`, digest-pinned
  (`sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868`). The upstream
  `v2.46.1` Dockerfile uses Go `1.27.3`; trivy reports fixed Go stdlib HIGHs against `1.27.3`
  (CVE-2026-97044, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, CVE-2026-97053), fixed in
  `1.27.5`. The builder installs `git`, `gcc`, `musl-dev` and `ca-certificates` explicitly.
- **Dependency patch**: `dex/dependencies.patch` is applied with `git apply --check && git apply`
  (the build fails if it no longer applies to the pinned commit) before `go mod verify` and the
  build.
- **Build**: only `cmd/dex` is built, as a static musl binary with
  `-trimpath -ldflags '-w -X main.version=v2.46.1 -linkmode external -extldflags "-static"'`.
  There is no `docker-entrypoint`, no `gomplate`, no entrypoint script and no shell in the image:
  the chart and the compose stack pass an already-rendered config directly to
  `dex serve /etc/dex/config.yaml` (Kubernetes `command: ["dex", "serve", "/etc/dex/config.yaml"]`
  resolves `dex` from `PATH`; compose overrides the entrypoint to `/usr/local/bin/dex` and passes
  `serve /dex/config.yaml`).
- **Runtime**: `gcr.io/distroless/static-debian13:nonroot`, digest-pinned
  (`sha256:e2e927ec666bae08560abb3c55d0659eceabb657f56b6782ab500a9fc7f555e3`), carrying only the
  `dex` binary at `/usr/local/bin/dex`, the `web/` assets at `/srv/dex/web` (the default frontend
  assets are also embedded in the binary) and the builder's CA bundle at
  `/etc/ssl/certs/ca-certificates.crt`. Numeric non-root `USER 65532:65532`, `PATH` includes
  `/usr/local/bin`, `ENTRYPOINT ["/usr/local/bin/dex"]`, `CMD ["serve", "/etc/dex/config.yaml"]`,
  `EXPOSE 5556`. It runs with a read-only root filesystem: Dex with memory storage writes no
  file, reads the config and assets, and logs to stdout.
- **Labels**: `org.opencontainers.image.source`, `org.opencontainers.image.revision` (the 40-hex
  commit the image is built from), `org.opencontainers.image.version=v2.46.1`,
  `org.opencontainers.image.title=artifacts-dex`, `org.opencontainers.image.licenses=Apache-2.0`.
- **Published image**: every commit on `main` is built, smoke-tested, pushed and attested by
  `.github/workflows/publish.yml` as
  `ghcr.io/pocharlies-org/artifacts-dex:<40-hex commit>` (`linux/amd64`), with a signed SLSA
  build provenance attestation. Branch and pull-request runs build, smoke-test and scan the image
  in CI and never push it. Verify a digest with:

```bash
sha=<40-hex commit on main>
digest=$(docker buildx imagetools inspect "ghcr.io/pocharlies-org/artifacts-dex:$sha" \
           --format '{{json .Manifest}}' | jq -r .digest)        # or: crane digest <image>:<sha>
gh attestation verify "oci://ghcr.io/pocharlies-org/artifacts-dex@$digest" \
  -R pocharlies-org/artifacts \
  --signer-workflow pocharlies-org/artifacts/.github/workflows/publish.yml \
  --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners
```

Copy the image by digest into the deployment registry and pin it by digest in the chart values;
the chart runs the pod as `dex.runAsUser`/`dex.runAsGroup` `65532`, matching the image user.

**Build and check it yourself** (from the repository root; the root `.dockerignore` lets only
`gate/{gate,s3client,panel,lifecycle}.py` and `dex/dependencies.patch` into the build context):

```bash
docker build --platform linux/amd64 --provenance=false --sbom=false \
  --build-arg REVISION="$(git rev-parse HEAD)" \
  --build-arg SOURCE="https://github.com/pocharlies-org/artifacts" \
  -f dex/Dockerfile -t artifacts-dex:dev .
docker run --rm --entrypoint /usr/local/bin/dex artifacts-dex:dev version
tests/dex_image_smoke.sh artifacts-dex:dev "$(git rev-parse HEAD)"
trivy image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 artifacts-dex:dev
```

The image gate is `trivy image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1`: 0
CRITICAL and 0 HIGH with a fix, with no target excluded.

## Dependency bump procedure

`dex/dependencies.patch` is limited to version bumps of modules already present in upstream
`go.mod`/`go.sum` (plus the `go.sum` entries those bumps require). Every bump has a header line
naming the module, the version change (`from -> to`) and the advisory/CVE it fixes (or the bumped
module that requires it for a CVE). The patch must not add `replace`, `exclude` or `retract`
directives, must not patch source code, must not change the `go` directive, and must not disable
the checksum database (`GOSUMDB` stays on; `go mod verify` runs in the build). Every new version
must be an official upstream release of that module.

To add or update a bump:

1. Make a scratch checkout of the pinned commit
   (`75eb19238e10fc4750e7efb05a4031b254b04029`) with the builder's Go version.
2. `go get <module>@<version>` for each module to bump (this also raises modules that the new
   version requires by minimal version selection; list them with their own header lines).
3. `go mod tidy`.
4. `git diff -- go.mod go.sum` regenerates the patch body; keep the header block at the top and
   add or update one header line per bumped module.
5. `go mod verify` must print `all modules verified`.
6. Rebuild the image, run `tests/dex_image_smoke.sh`, and run the trivy gate above.
7. Submit the new `dex/dependencies.patch` together with the trivy output for the security
   review; a patch without that review is not merged or pinned.

## Rebuild procedure for a new Dex release or a CVE

1. Pin the new Dex release in `dex/Dockerfile`: update `DEX_COMMIT` and `DEX_TAG` (and the
   `main.version` ldflags plus the `org.opencontainers.image.version` label) to the new release
   commit and tag. The build itself asserts `git rev-parse HEAD` equals the commit and
   `git tag --points-at HEAD` includes the tag, so a wrong or floating reference fails.
2. Re-review and regenerate `dex/dependencies.patch` under the dependency bump procedure above
   for the new release's `go.mod`/`go.sum`.
3. Bump the Go `1.27.x` builder patch and the distroless base by digest if needed (never a
   floating tag), and rebuild the image in `publish.yml` so the new digest carries a build
   provenance attestation for `refs/heads/main`.
4. Run the trivy gate (`trivy image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1`) and
   the smoke test on the new image: 0 CRITICAL, 0 HIGH with a fix, no target excluded.
5. Copy the image by digest into the deployment registry and bump `dex.image` in the deployment
   values (`values-core.yaml`) through a reviewed pull request in the deployment repository,
   together with `dex.runAsUser`/`dex.runAsGroup` if the image user changed.
6. Record the new attestation check, the digest and the trivy output for the security review
   before the digest is pinned.

## Tracking cadence

The image is scanned at least monthly and on any Dex security release: run
`trivy image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1` against the pinned
registry digest (and the published digest), and watch upstream Dex releases and advisories. Any
fixable CRITICAL/HIGH finding or Dex security release opens a rebuild ticket (fixed within the
sprint); an unfixable finding is a security ruling, never a silent exception.
