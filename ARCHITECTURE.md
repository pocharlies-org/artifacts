# Architecture

## What it is
Per-artifact authorization for static artifacts in an S3 bucket: a reverse proxy asks the gate
(forwardAuth), the gate asks oauth2-proxy who the visitor is (Dex brokers Microsoft and Google)
and decides against the `.acl.json` at the artifact root.

## Clients
- Gate pages (request access, share panel): `gate/`, Python 3.12 stdlib, server-rendered HTML.
- Publisher CLI: `cli/publish.sh`, `cli/render.py`.
- Publisher MCP server (stdio): `mcp/server.py`, `mcp` Python SDK.
- Plugins: any service calling `POST /_gate/plugin/authz` (`docs/plugins.md`).
- External publishers that write the object layout directly.
Shared base of all of them: the object layout and `.acl.json` format (`CONTRACTS.yaml`) and the
single decision `decide()`. No client re-implements the decision.

## Dependencies
- Needs: an S3 store (MinIO in the bundled chart, or any S3 endpoint), oauth2-proxy v7.15.6,
  Dex v2.46.1 (built here from pinned source, `dex/`), Traefik 3.5 or later (chart) or Caddy 2
  (compose), a secret store through external-secrets.
- Reads, read-only, `lan/index.json`, the index the LAN publisher writes (`url`, `title`,
  `publishedAt`, `expiresAt`), for the older list in `/admin`; the gate's S3 user needs read on it.
- Depended on by: deployments of the chart, publishers and plugins.

## Stack and shared components
- `gate/gate.py`: HTTP handler and authorization decision. `gate/s3client.py`: SigV4 and S3 calls.
- `gate/panel.py`: share panel (who opens an artifact, how long it lasts, its address), only for
  `GATE_ADMINS`; it gets the S3 client and the ACL rules passed in and does not import the gate.
  For an authorized administrator's top-level `/<name>` visit, forwardAuth selects the gate
  backend with `X-Artifact-View: admin`. Traefik routes the rewritten `u/<name>/index.html`
  there with the session intact. The public listener rechecks identity and ACL, streams the
  object with the original sandbox CSP and appends a shadow DOM link to `/<name>/admin` to
  HTML only. Everyone else stays on the ordinary object backend. No forms in the artifact.
- `gate/lifecycle.py`: second container on 127.0.0.1 with its own S3 user; it only adds `ttl-Nd`
  rules.
- Stdlib only: no pip install in the gate image.
- `helm/artifacts`, `deploy/compose`.

## How things are built here
- Every new chart value and env var keeps today's behaviour by default.
- Identity comes only from the login proxy's answer; everything fails closed.
- ACL writes are conditional (`If-Match`).
- The internet-facing process holds no bucket-wide permission.
- A new module is added to the Dockerfile, `.dockerignore`, compose and the ConfigMap command.

## Tests
`python3 -I -m unittest discover -s tests` and `-p 'e2e_*.py'`; `tests/check_*.py`;
`tests/gate_image_smoke.sh`, `tests/dex_image_smoke.sh`; `helm lint` and `helm template`.

## CI/CD
GitHub Actions on hosted runners: `ci.yml` tests; `publish.yml` pushes the gate and Dex images to
ghcr.io on `main`. Deployments pin images by digest.

## Decisions and traps
- Artifacts are served with CSP `sandbox` without `allow-same-origin`: they share the host with
  the login cookie and the panel.
- The chart's bootstrap Job removes every lifecycle rule of the bucket: disable it on a bucket
  you do not own entirely.
- One gate replica, `Recreate`: write locks are in process.
- Measured on OVH (`tests/ovh/probe.py`, 2026-12-26): a copy does not drop a tag (use
  `DELETE ?tagging`), a conditional copy answers 501, a copy without tagging keeps the source's
  tags, and the house bucket is versioned: a delete only adds a marker. Its rules
  `noncurrent-u-7d` and `expired-markers-u` drop old versions of `u/` after 7 days, so what is
  deleted or expired stays recoverable that long.
