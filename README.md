# artifacts

Self-hostable artifact hosting: publish a file (or an HTML report) behind your OIDC
login, hand out a link, and let the **gate** decide who opens it — per-artifact ACLs
(owner / users / groups / expiry), anonymous `pub/` reads while your host is not
publicly exposed, request-access links with one-click approve/deny, and automatic
expiry. Plugins (a live canvas, …) mount on the same host under `/_<name>/` and ask the
gate for every access decision.

No vendor lock-in: everything is config (hostnames, OIDC issuer, bucket, credentials),
the gate is one stdlib-only Python file, and the whole stack runs on plain Kubernetes
(Helm) or on your laptop with Docker Compose.

## How it works

```
 visitor ──HTTPS── reverse proxy (Traefik / Caddy)
                     ├── /artifacts/**  reads ──forwardAuth──> gate :8081 /_gate/auth ──> oauth2-proxy /auth
                     │        │ allowed ──> MinIO, signed by the gate   denied ──> 302 /oauth2/sign_in
                     │        └ every response: CSP `sandbox allow-scripts allow-downloads` (opaque origin), nosniff, no-referrer
                     ├── POST /artifacts/** ──> gate :8080  (request-access, approve, deny)
                     ├── /_gate/** (except auth, healthz, plugin/) ──> gate :8080
                     ├── /oauth2/{sign_in,start,callback,sign_out,static/*} ──> oauth2-proxy (allow-list; rest 404)
                     ├── /dex/{auth,auth/<id>,callback,static/*,theme/*} ──> Dex login broker :5556
                     │        (browser allow-list on both faces, GET/HEAD; operational paths internal only)
                     ├── /_<plugin>/** ──> plugin service        (plugin → gate :8081 /_gate/plugin/authz)
                     └── in-cluster: oauth2-proxy ──> Dex issuer https://<artifactsHost>/dex
                              (discovery/keys/token/userinfo via internal-only dex-internal-routes)
```

- **Identity**: oauth2-proxy signs visitors in through the **Dex login broker** on the same
  host (issuer `https://<artifactsHost>/dex` and connector callback
  `https://<artifactsHost>/dex/callback`, both derived from `artifactsHost`; no new hostname
  or certificate). Dex brokers a Microsoft connector (fixed single-tenant directory GUID,
  `groupNameFormat: id`) and, when `googleDomains` is non-empty or `googleAnyAccount` is
  true, one Google connector (`hostedDomains` = that exact list, none with `googleAnyAccount`;
  no groups/service account). The gate authenticates by
  calling oauth2-proxy's `/auth` with the visitor's cookie and never trusts client-supplied
  `X-Auth-Request-*` headers. It derives the provider and verified email only from that 202
  answer: the `Authorization: Bearer <id_token>` payload's
  `federated_claims.connector_id`, mapped through the closed connector map
  (`GATE_DEX_CONNECTOR_MICROSOFT` / `GATE_DEX_CONNECTOR_GOOGLE`), its `email` ASCII-equal to
  `X-Auth-Request-Email`, `email_verified` true, a valid ASCII address and a domain in that
  provider's configured list (`GATE_MICROSOFT_DOMAINS`, `GATE_GOOGLE_DOMAINS`; not checked for
  Google with `GATE_GOOGLE_ANY_ACCOUNT`). Anything
  missing, unknown, mismatched or malformed fails closed (uniform 403, reason code in the
  gate log); it never defaults to Microsoft, and no visitor header or ACL entry sets the
  provider. A Microsoft session's identity is the ASCII-lowercased verified email (the Entra
  UPN; every existing `.acl.json` entry keeps matching). A Google session's identity is
  exactly `google:<ascii-lowercased-verified-email>`, which never matches a bare UPN,
  `owner`, `groups`, `pub/` or a `g/<slug>/` artifact. A `Bearer` id_token is passed on too,
  but it counts only where oauth2-proxy runs with `--skip-jwt-bearer-tokens`: the compose
  stack (its e2e reads with a broker id_token obtained through the test flow), never the
  chart, which refuses that flag.
- **Authorization**: one `decide()` in `gate/gate.py` — one ACL file per artifact, at its
  root: `u/<run>/.acl.json`, `g/<slug>/<run>/.acl.json` (`owner`, `users`, `groups`,
  `expires`; an ACL whose `owner` is set but not a string, whose `users` or `groups` is
  set but not a list, or whose `expires` is set but not a date the gate can read (`YYYY-MM-DD`
  or an ISO 8601 date-time), or whose `public` is present and not a boolean, is unusable like
  one that is not JSON: it lets nobody in). `"public": true` on a `u/` artifact opens it to
  anyone, without a session, until it expires. A Google account listed in `GATE_ADMINS` reads
  every `u/` artifact until it expires, and gets 404 for a `u/` object that does not exist. A
  denied page says which account is signed in and offers **Use another account**. Every file of the artifact, at any depth, answers to it (a zip with
  subfolders is one artifact); an `.acl.json` below the root is never read or served, and
  an approval only ever updates the root one. Denied whatever ACL objects exist: a key
  directly under `u/` or `g/<slug>/` (no artifact root), `acl/…`, and anything outside
  `pub/`, `u/` and `g/`. `pub/`: no ACL → open to everyone, anonymous visitors included
  (anonymous read by design, see "Anonymous `pub/`" below). Its root is
  `pub/<run>/` for a CLI run (`pub/<run>/.acl.json`, at any depth) and `pub/` itself for a
  single file published directly under it by the MCP (`pub/.acl.json`); an ACL there,
  which the publishers never write, is honoured at that root like any other. The same
  function and the same ACL lookup answer forwardAuth and the plugin authz API.
- **Guest identities**: an identity containing `#EXT#` (a directory guest's UPN) is refused
  on every gate endpoint, whatever the ACLs say. Defence in depth: the gate sees the login
  proxy's email claim, which for a guest is usually the guest's own address, so restrict
  the login proxy (`oauth2Proxy.emailDomains`, `--allowed-group` in `oauth2Proxy.extraArgs`)
  as the control.
- **Signed upstream reads**: the bucket has no anonymous read policy outside `pub/`. On
  allow (unless `GATE_UPSTREAM_SIGNING=false`), the gate answers forwardAuth with SigV4 headers (`Authorization`, `X-Amz-Date`,
  `X-Amz-Content-Sha256`) for that exact method, host, path and query, signed with a
  **dedicated read-signing S3 user** (`GATE_READ_ACCESS_KEY`: `s3:GetObject` on the bucket,
  explicit Deny on `_gate/*`, `_plugins/*` and every `.acl.json`, nothing else); the proxy
  copies them onto the MinIO request (Traefik `authResponseHeaders`, Caddy `copy_headers`).
  The gate's other S3 user (`MINIO_ACCESS_KEY`) does the ACL/state work and never signs a
  forwarded read; neither is MinIO root.
- **No query strings, no client S3 headers**: the query allow-list is empty, so any `?` on
  an artifact read (`?acl`, `?lambdaArn=`, `?versionId`, `response-*`, even `?v=2` or a bare
  `?`) answers 404 and is never signed. The one exception is `?raw=1`, exactly: it is signed
  and served as the plain page (the opt-out of the default plugin view, below, accepted with or
  without one; the store ignores it). A forwarded read carrying any `x-amz-*` or
  `x-minio-*` request header is refused with 400 before the gate signs anything.
- **Request access**: unless `GATE_REQUEST_ACCESS=false`, a denied visitor can ask the artifact's owner, who gets a one-click
  approve/deny link (Slack DM). An approval covers the whole artifact, not only the file that
  was asked for (the owner's message, the confirm page and the requester's message name the
  artifact root); a key with no artifact root offers no request (there is no owner to ask),
  and neither a request nor an approval is ever taken for a path the gate would not serve
  (dot segments, an `.acl.json`, `_gate/`, a listing) or one without an artifact root.
  `pub/` takes no requests at all: it is anonymous-readable by design, so its deny page
  offers none, a request for it is refused, and the gate never writes a `pub/` ACL (its S3
  policy refuses that write too).
  Requests are capped, and the page is the same whether or not the artifact exists: per
  requester and object key (`GATE_RATE_LIMIT_MAX`, 5 a day), counted on the decoded key, so
  `…/index.html` and `…/%69ndex.html` are one artifact (the request record and the owner's
  message carry that one name too); per requester across all artifacts
  (`GATE_REQUESTER_RATE_LIMIT_MAX`, 20 a day); and per owner, at most
  `GATE_OWNER_PENDING_MAX` (10) open requests sent at a time: above it a request is recorded
  and logged, but the owner is not messaged about it, then or later; the requester sees the
  same page and can ask again later, once the owner has decided an open request or its links
  have expired (7 days). A message that cannot be sent holds no place.
  The approval adds the requester to the root ACL with a conditional write: the gate reads
  the ACL with its ETag and writes it back with `If-Match`, so a change made by anyone else in
  between is never overwritten (the store answers `412`; the gate reads again and retries
  once, then gives up). Everything else in the ACL (`owner`,
  `groups`, `expires`, unknown fields) and the ACL's tags (its `ttl`) are kept. A write that
  fails is never reported as approved: the requester is told nothing, the owner sees that
  access was not granted, and the request stays open. When the store may have applied the
  write anyway (its reply was lost, or it answered with a 5xx server error), the gate reads
  the ACL once more: the requester listed means approved; otherwise the owner is told the
  access list may or may not have been updated, to use the same link again (it never adds
  anyone twice), and that Deny does not take back an access already added. "Nothing was
  changed" is said only when that is known (a refusal before the write, or a 4xx). The
  approval writes the ACL first and records the decision second, so a failure between the
  two (a lost reply, a gate stopped in between) leaves the request open with the access
  already granted, never recorded as approved without it; the same link then closes it.
  An approval of an artifact whose `expires` has passed writes nothing and tells the owner
  the artifact has expired. The result pages say the requester was notified only when the
  message went out. Your store must honour `If-Match` on `PutObject` (MinIO does; a store that ignores
  it brings back the lost-update race).
- **Two listeners, one process**: `:8080` public (request-access pages, approve/deny
  links, health) and `:8081` internal (decision endpoints only: `/_gate/auth`,
  `/_gate/pub-auth`, `/_gate/plugin/authz`). The public routes never reach the decision
  listener.
- **Anonymous `pub/`**: `pub/` is anonymous read by design, for a host reachable on a
  private network only (the chart refuses `artifactsGate.anonymousPubEnabled` together with
  `publicExposure`). `/_gate/auth` never answers `200` without a session on `pub/`; the anonymous
  decision is `GET /_gate/pub-auth`, which asks no identity and allows a read only when the
  object exists and its pub root has no ACL. Any `pub/` key that, decoded once, contains
  `..`, `//`, `\`, `;`, `%`, `#`, `?` or a control character is refused before the store is
  read. Everything it refuses (a missing key, a key with an ACL, a listing, an `.acl.json`, a
  malformed path, a write) gets one answer: the same `404` page, status, headers and body, for
  `GET` and `HEAD`, never a login redirect. Whether the route asks it is a chart value, see
  [Helm](#helm-helmartifactsvaluesyaml).
- **Expiry**: objects carry a `ttl` tag (`1|7|14|30` days), ILM expires by tag, and a
  catch-all (90 days) takes everything untagged — including `_plugins/`.
- **Never served**: directory listings, `.acl.json` (at the root or nested), `_gate/` (gate
  state), `_plugins/` (plugin storage), `_mcp/` (an MCP publisher's bookkeeping), and any
  path with a `.`/`..` segment, an empty segment (`//`) or a NUL.
- **Default plugin view** (off by default; `plugins[].defaultView`, docs/plugins.md §6): once a
  read is allowed, a signed-in visitor's top-level navigation (`GET`, `Sec-Fetch-Dest: document`,
  `Sec-Fetch-Mode: navigate`) to an `.html`/`.htm` artifact under `u/`, `g/` or `pub/` on
  `PUBLIC_HOST`, with no query, gets a `302` to that plugin's page for the artifact
  (`https://<PUBLIC_HOST><prefix><bucket>/<key>`) instead of the file, while the plugin answers
  `GET <prefix>healthz` on its Service (probed every 5 s by a background thread, 1 s deadline;
  a request only reads the last result; down or unknown means the plain page). Iframes,
  subresources, `HEAD`, clients without `Sec-Fetch-*`, other files, anonymous visitors and reads of a public `u/` artifact are
  served as before, every refusal is the same answer as without it, and `?raw=1` opens the
  plain page. `pub/` served straight from MinIO never reaches the gate, so it opens plain.

## Quick start (laptop, Docker Compose)

```bash
git clone https://github.com/pocharlies-org/artifacts.git && cd artifacts
cd deploy/compose
python3 -m venv .venv && .venv/bin/pip install markdown   # publisher renders .md inputs
export PATH="$PWD/.venv/bin:$PATH"   # (a plain `pip install` works too; e2e.sh does this itself)
docker compose up -d          # MinIO + Dex broker + dex-idp test upstream + oauth2-proxy + gate + Caddy
docker compose up bootstrap   # bucket, ILM rules, anonymous pub/ policy, gate S3 users
./e2e.sh                      # publishes with the real CLI, checks reads and negatives
```

Then open <http://127.0.0.1:8080/artifacts/pub/<run>/index.html> — anonymous `pub/`
reads work; gated reads (`/artifacts/u/...`) redirect to the login. `pub/` is served straight
from MinIO by default; `ARTIFACTS_PUB_MODE=gate docker compose up -d` sends every `pub/` read
to the gate's anonymous decision first (the chart's `artifactsGate.anonymousPubThroughGate`),
and `./e2e.sh` then also checks that path.
The compose stack runs Dex as the login broker on the production path (memory storage, no
password DB, no local connector, one static client for oauth2-proxy, `skipApprovalScreen: true`,
two connectors with ids `microsoft` and `google`, so the chooser page offers a Microsoft link
and a Google link). The connectors point at `dex-idp`, a second Dex instance (the same image as
the broker) with a local password DB and three example users:
`test@example.com` / `test-password`, `test2@example.com` / `test2-password` and
`test3@example.com` / `test3-password` (the extra two let plugins test sharing and refusals),
with the display names *Test One*, *Test Two* and *Test Three* (the id_token `name` claim that
the plugin authz answer carries as `user.name`; the ACLs use the e-mails). The broker
publishes `127.0.0.1:5556` and the test upstream `127.0.0.1:5557` (both loopback only); the
gate maps the connector ids through `GATE_DEX_CONNECTOR_MICROSOFT=microsoft` and
`GATE_DEX_CONNECTOR_GOOGLE=google` and enforces the reserved example domains in
`GATE_MICROSOFT_DOMAINS` / `GATE_GOOGLE_DOMAINS`. The chart's real `microsoft`/`google`
connector types are proven by `helm template` in the chart tests.
Both Dex services default to the upstream `dexidp/dex:v2.41.1` image **for local dev only**
(never deployed); `DEX_IMAGE=artifacts-dex:<40-hex commit> docker compose up -d` runs the built
in-house image (see [Dex image](#dex-image)) for both the broker and `dex-idp`. Both services set
`entrypoint: ["/usr/local/bin/dex"]` and `command: ["serve", "/dex/config.yaml"]`, which exists in
both images and bypasses the upstream `docker-entrypoint`/`gomplate` template step in dev too
(compose `command` overrides the image `CMD`, so the entrypoint override is required for the
in-house image); the healthcheck is `dex version` (run directly, not through the entrypoint;
the distroless image has no `wget`); and `restart: on-failure` retries a Dex boot that starts
before the upstream test IdP answers. `e2e.sh` waits for HTTP readiness on the broker healthz
and the test upstream's OIDC discovery before its assertions.
Publish your own:

```bash
ARTIFACTS_ACCESS_KEY=minioadmin ARTIFACTS_SECRET_KEY=minioadmin \
ARTIFACTS_WRITE_BASE=http://127.0.0.1:9000 ARTIFACTS_READ_BASE=http://127.0.0.1:8080 \
../../cli/publish.sh -g pub -t 7 -a me -s demo ../../examples/report.html
```

> The compose stack is a **dev/demo** stack with fixed low-entropy dev secrets — never
> expose it beyond localhost (all ports bind `127.0.0.1`). The gate runs with the two
> non-root users `bootstrap.sh` creates (`artifact-gate`, `artifact-reader`); it also creates
> `artifact-publisher` / `artifact-publisher-dev-password` (the chart's publisher policy, no
> `_gate/` or `_plugins/` writes). MinIO root (`minioadmin`) is used only by `bootstrap.sh`
> and by the example publisher commands. MinIO runs from
> `bitnamilegacy/minio` (digest-pinned): a **frozen legacy mirror**, because the
> original `minio/minio`/`minio/mc` RELEASE tags were removed from Docker Hub; it
> bundles the `mc` client at `/opt/bitnami/minio-client/bin/mc`.

### Plugins in the compose stack

A plugin joins this stack **without editing it**: its own compose file `include:`s
`deploy/compose/docker-compose.yml`, adds its service, and sets the stack's plugin
variables (empty by default):

| Variable | Effect |
|---|---|
| `ARTIFACTS_CADDY_PLUGINS` | Caddy lines, one per plugin: `import plugin /_<name>/ <service>:<port>` — routes the whole prefix (WebSockets included) to the plugin, like the chart's plugin routes |
| `ARTIFACTS_PLUGIN_USERS` | `<name>:<secret>[,…]` — `bootstrap.sh` creates S3 user `plugin-<name>` with the policy of docs/plugins.md §3 (`_plugins/<name>/*` only) |
| `GATE_ACL_CACHE_SECONDS` | the gate's ACL cache (default 15 s); lower it to see revocations quickly |
| `ARTIFACTS_DEFAULT_VIEW_PREFIX` | the route prefix of the plugin that opens HTML artifacts by default (`/_<name>/`; empty = off), docs/plugins.md §6; the redirect is `http://` on this stack |
| `ARTIFACTS_DEFAULT_VIEW_HEALTH_URL` | that plugin's health URL, required with the prefix: `http://<service>:<port><prefix>healthz` (e.g. `http://canvas:8080/_canvas/healthz`) |

The plugin asks the real gate (`http://gate:8081/_gate/plugin/authz`) and uses the real
MinIO (`http://minio:9000`). `e2e.sh` keeps passing with plugins enabled (run it from this
directory; it finds the running project by name). The canvas plugin ships such a file:
[`pocharlies-org/artifacts-canvas`](https://github.com/pocharlies-org/artifacts-canvas),
`deploy/compose/compose.yml` — with both repos cloned side by side:

```bash
git clone https://github.com/pocharlies-org/artifacts.git
git clone https://github.com/pocharlies-org/artifacts-canvas.git
cd artifacts-canvas/deploy/compose
docker compose up -d --build --wait     # core + canvas (bootstrap included)
# open http://127.0.0.1:8080/_canvas/artifacts/<key> (the CLI prints the link)
```

## Quick start (Kubernetes)

```bash
helm upgrade --install artifacts ./helm/artifacts \
  --namespace sso --create-namespace \
  --set artifactsHost=artifacts.example.com \
  --set 'oauth2Proxy.emailDomains={example.com}' \
  --set 'googleDomains={example.com,example.org}' \
  --set dex.image=registry.example.com/dexidp/dex:v2.41.1@sha256:<64-hex-digest> \
  --set dex.staticClientID=<static-client-id> \
  --set dex.secretStore.name=<secret-store-name> \
  --set dex.secrets.microsoftClientSecretItem=<item-name> \
  --set dex.secrets.googleClientSecretItem=<item-name> \
  --set dex.secrets.staticClientSecretItem=<item-name> \
  --set dex.connectors.microsoft.tenant=<single-tenant-guid> \
  --set dex.connectors.microsoft.clientID=<client-id> \
  --set dex.connectors.google.clientID=<google-client-id> \
  --set dex.runAsUser=<uid> --set dex.runAsGroup=<gid>
```

Prerequisites and what the chart does:

- The oauth2-proxy secret (`.Values.secretName`, keys `client-id`, `client-secret`,
  `cookie-secret`; the client id/secret are the Dex static client) and the Dex secrets: the
  chart renders ExternalSecret `dex-secrets` from your secret store (`dex.secretStore.kind`
  default `ClusterSecretStore`, `.name` required), mapping the Microsoft connector client
  secret (unless that connector is disabled), the static client secret and (only when Google is
  enabled) the Google
  connector client secret from the item names in `dex.secrets.*Item`. No secret value goes in
  values or git: `dex-secrets` renders the whole Dex `config.yaml` (with `{{ .microsoft_client_secret }}`,
  `{{ .google_client_secret }}`, `{{ .static_client_secret }}` substituted by External
  Secrets) as its single key, mounted as a read-only directory at `/etc/dex` (`defaultMode:
  0400`, no `subPath`, no env/`secretKeyRef`). MinIO root credentials are in
  `.Values.bootstrap.adminSecretName`.
- The gate code ships in one of two ways (`gate.bakedImage`):
  - **ConfigMap** (default): a stock Python image plus the code mounted from a ConfigMap
    you create from this repo (`kubectl -n sso create configmap artifact-gate-code
    --from-file=gate/gate.py --from-file=gate/s3client.py \
    --from-file=gate/panel.py --from-file=gate/lifecycle.py --dry-run=client -o yaml | kubectl apply -f -`), same cadence
    as the chart.
  - **Gate image** (`--set gate.bakedImage=true --set gate.bakedImageDigest=sha256:…`): the
    code is inside the image, referenced by digest; no ConfigMap. See [Gate image](#gate-image).
- The bootstrap Job (helm hook) creates the bucket, the ILM rules, the anonymous `pub/`
  policy, and the least-privilege S3 users: `artifact-gate` (GetObject + GetObjectTagging
  on `artifacts/*`, PutObject and PutObjectTagging only on the artifact-root ACLs
  `u/*/.acl.json` and `g/*/*/.acl.json`, with an explicit Deny one level deeper, PutObject on
  `_gate/*`; ACL/state work),
  `artifact-gate-read` (GetObject on `artifacts/*` with an explicit Deny on `_gate/*`,
  `_plugins/*` and every `.acl.json`; signs the forwarded reads only),
  `artifact-publisher` (optional; Put/Get/tagging on `artifacts/*` including `.acl.json`,
  ListBucket, explicit Deny on `_gate/*` and `_plugins/*`), and one `plugin-<name>` per
  declared plugin.
- Gate secrets (`artifact-gate-s3`, `artifact-gate-read-s3`, keys `access-key` /
  `secret-key`, two **different** users; optional `artifact-gate-slack`) are created out of
  band — nothing secret goes through git. The S3 ones are needed in the gate's namespace
  (`namespaces.sso`) and in the bootstrap Job's (`minio.namespace`).
- Namespaces: the gate, the login proxy and the middlewares go to `namespaces.sso`; the
  routes and the bootstrap Job go to `minio.namespace`. Set both to the same value to run
  everything in one namespace (CI checks that such a render has no cross-namespace reference).
- Who may sign in: oauth2-proxy gets one `--email-domain` per entry of the deduplicated
  union of `oauth2Proxy.emailDomains` and `googleDomains` (an empty union is refused;
  `googleAnyAccount` replaces the union with `--email-domain=*`). The gate enforces the same lists per provider
  through `GATE_MICROSOFT_DOMAINS` (from `oauth2Proxy.emailDomains`) and `GATE_GOOGLE_DOMAINS`
  (from `googleDomains`), and gets the closed connector map from `dex.connectors.*.id`. To
  admit only members of some groups, add one `--allowed-group=<id>` per group to
  `oauth2Proxy.extraArgs` (the only flag it accepts). `oidcIssuer` is removed and refused:
  the issuer is always the Dex broker at `https://<artifactsHost>/dex`. Dex browser endpoints
  (`/dex/auth`, `/dex/auth/<connector id>`, `/dex/callback`, `/dex/static/*`, `/dex/theme/*`)
  are routed GET/HEAD only on both faces; the operational endpoints (`/dex/.well-known/
  openid-configuration`, `/dex/keys`, `/dex/token`, `/dex/userinfo`) live in the
  internal-only IngressRoute `dex-internal-routes` (dropped from the public render, 404
  publicly).
- A Traefik that only watches one ingress class: put the class on every route with
  `ingressRouteAnnotations` (`kubernetes.io/ingress.class: <class>`).

## Gate image

`gate/Dockerfile` puts `gate/{gate,s3client,panel,lifecycle}.py` on a digest-pinned `python:3.12-slim` and nothing else:
stdlib only (no pip install, no added package, no tests; pending Debian updates are applied at
build time, so re-running the publish job at the same commit picks up new base fixes), code at
`/app/gate.py` (the same path and command as
the ConfigMap mode), numeric non-root user `1000:1000`, `PYTHONDONTWRITEBYTECODE=1`, and no
file written at runtime, so it runs with a read-only root filesystem. It carries the labels
`org.opencontainers.image.source` and `org.opencontainers.image.revision` (the commit).

Every commit on `main` is published by `.github/workflows/publish.yml` (and only there:
branches and pull requests build and smoke-test the image in CI, never push it) as
`ghcr.io/pocharlies-org/artifacts-gate:<40-hex commit>` for `linux/amd64`, with a signed
build provenance attestation. The tag is only for finding the image; deploy and verify the
**digest**:

```bash
sha=<40-hex commit on main>
digest=$(docker buildx imagetools inspect "ghcr.io/pocharlies-org/artifacts-gate:$sha" \
           --format '{{json .Manifest}}' | jq -r .digest)        # or: crane digest <image>:<sha>
gh attestation verify "oci://ghcr.io/pocharlies-org/artifacts-gate@$digest" \
  -R pocharlies-org/artifacts \
  --signer-workflow pocharlies-org/artifacts/.github/workflows/publish.yml \
  --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners
```

`--source-digest` binds the attestation to that commit; without it any commit built by the
workflow would pass.

**Helm**: no ConfigMap to create. If you copy the image into your own registry, copy it by
digest and point `gate.bakedImageRepository` at the copy (the digest stays the same).

```bash
helm upgrade --install artifacts ./helm/artifacts --namespace sso \
  --set gate.bakedImage=true --set gate.bakedImageDigest="$digest"     # plus your other values
# copied into your own registry? add: --set gate.bakedImageRepository=registry.example.com/mirror/artifacts-gate
```

The chart renders `<gate.bakedImageRepository>@<gate.bakedImageDigest>` and refuses a missing
or malformed digest, a repository with a tag or with any character other than lowercase
letters, digits and `. / : _ -`, and a non-boolean `gate.bakedImage`.

**Docker** (same settings as the [gate configuration](#gate-gategatepy); the HMAC key file
must be readable by uid 1000):

```bash
docker run --rm --read-only --user 1000:1000 --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
  -e MINIO_ENDPOINT=http://minio:9000 \
  -e MINIO_ACCESS_KEY=… -e MINIO_SECRET_KEY=… \
  -e GATE_READ_ACCESS_KEY=… -e GATE_READ_SECRET_KEY=… \
  -e OAUTH2_AUTH_URL=http://oauth2-proxy:4180/oauth2/auth \
  -v "$PWD/hmac-key:/secrets/hmac-key:ro" \
  "ghcr.io/pocharlies-org/artifacts-gate@$digest"
curl -s http://127.0.0.1:8080/_gate/healthz        # ok
```

**Build and check it yourself** (from the repository root; the root `.dockerignore` lets only
`gate/{gate,s3client,panel,lifecycle}.py` into the build context):

```bash
docker build -f gate/Dockerfile --build-arg REVISION="$(git rev-parse HEAD)" -t artifacts-gate:dev .
tests/gate_image_smoke.sh artifacts-gate:dev "$(git rev-parse HEAD)"
```

The compose stack keeps the stock Python image with `gate/{gate,s3client,panel,lifecycle}.py` mounted, so edits to the
gate show up without a rebuild.

## Dex image

`dex/Dockerfile` builds our own Dex image and replaces the upstream Dex image in production
(the upstream images fail the vulnerability gate): Dex `v2.46.1` compiled from the pinned commit
`75eb19238e10fc4750e7efb05a4031b254b04029` (tag `v2.46.1`, asserted at build time) on a
digest-pinned Go `1.27.5` builder (`golang:1.27.5-alpine3.24`) and a digest-pinned
`gcr.io/distroless/static-debian13:nonroot` base, with `dex/dependencies.patch` (module version
bumps only, one header line per bump naming the module, version change and advisory; no
`replace`/`exclude`/`retract`, no code patches, checksum database on, `go mod verify`). Only
`cmd/dex` is built: the image has no `docker-entrypoint`, no `gomplate` and no entrypoint
templating; the chart and compose pass an already-rendered config to `dex serve`. The runtime is
numeric non-root `65532:65532`, runs with a read-only root filesystem, and carries the labels
`org.opencontainers.image.source`, `org.opencontainers.image.revision`,
`org.opencontainers.image.version=v2.46.1` and `org.opencontainers.image.title=artifacts-dex`.

Every commit on `main` is published by `.github/workflows/publish.yml` (branches and pull
requests build, smoke-test and trivy-scan it in CI, never push it) as
`ghcr.io/pocharlies-org/artifacts-dex:<40-hex commit>` for `linux/amd64`, with a signed build
provenance attestation. Reference the **digest**:

```bash
sha=<40-hex commit on main>
digest=$(docker buildx imagetools inspect "ghcr.io/pocharlies-org/artifacts-dex:$sha" \
           --format '{{json .Manifest}}' | jq -r .digest)
gh attestation verify "oci://ghcr.io/pocharlies-org/artifacts-dex@$digest" \
  -R pocharlies-org/artifacts \
  --signer-workflow pocharlies-org/artifacts/.github/workflows/publish.yml \
  --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners
```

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

The smoke test runs the image read-only as `65532:65532` with no capabilities, serves
`/dex/healthz` 200 from a minimal mounted config and checks no file is written.
`dex/README.md` documents the dependency bump procedure and the full rebuild procedure for a new
Dex release or CVE.

## Share panel

With `GATE_ADMINS` set, the public listener serves `/admin` (every artifact under `u/`, and the
older ones listed in `lan/index.json`) and `/<name>/admin`: who opens an artifact (only the
administrator, a list of Google emails, or anyone), how long it lasts, and its address. Server
pages without JavaScript; every change is a POST from the panel's own origin with a CSRF token,
and ACL writes are conditional. A change of access takes up to 30 seconds to be seen.
An administrator opening `/<name>` sees the HTML artifact itself, with a floating status and
Manage link to `/<name>/admin`. The artifact keeps its sandbox CSP. `/<name>?raw=1` opts out.

- Route `/admin` and `/<name>/admin` to the gate (8080), POST included. For short URLs, rewrite
  `/<name>` to `/<bucket>/u/<name>/index.html` before forwardAuth. Include `X-Artifact-View` in
  `authResponseHeaders`. After forwardAuth, route `X-Artifact-View: admin` to the gate (8080)
  with the rewritten path, original host, browser fetch metadata and cookie. It authenticates
  the read again. Keep the usual credential stripping and object backend for all other reads.
  A forwardAuth-only proxy cannot add the link: it discards successful auth response bodies.
- The gate's S3 user also needs to list `u/`, copy, delete and untag objects under it, and to
  read `lan/index.json` for the older list (read only).
- A number of days needs `gate.lifecycle.enabled=true` (`GATE_LIFECYCLE_URL`): a second container
  with its own S3 user that only adds the rule `ttl-Nd`. It counts from the change.
- Renaming copies every object and then deletes the old ones; the old address stops opening. A
  failure halfway keeps both and the panel offers to finish.
- Nothing is promised to be erased at once: on a versioned bucket, what was deleted or expired can
  be recovered until the bucket's own rules drop the old versions.

## Publishing

**CLI** — `cli/publish.sh` (bash + curl, SigV4): renders an `index.html` around your
files (audience banner, provenance), writes the ACL **before** the objects for gated
runs, verifies the link anonymously, and prints the artifact link plus one link per
enabled plugin.

```bash
publish.sh -u alice@example.com -t 14 -a build -s 42 examples/report.html   # gated (u/<run>/)
publish.sh -g pub -t 7 examples/report.html                                 # anonymous pub/
publish.sh -g <group-slug> -t 7 examples/report.html                        # group-gated
```

A group slug (a key of `ARTIFACTS_GROUPS`) is one path segment, `g/<slug>/<run>/`:
lowercase letters, digits and inner `-` only; the CLI refuses anything else before it writes.

**MCP** — `mcp/server.py` (Python, `mcp` SDK, stdio) for agent sessions:
`publish_html`, `publish_file`, `list_artifacts`, `delete_artifact`. Same ACL-before-
object ordering, same plugin links.

```json
{"mcpServers": {"artifacts": {"command": "python3",
  "args": ["/path/to/artifacts/mcp/server.py"], "env": { "…see below…": "" }}}}
```

## Configuration reference

Everything is environment-driven; nothing is hardcoded.

### Gate (`gate/gate.py`)

| Variable | Default | Meaning |
|---|---|---|
| `GATE_BUCKET` | `artifacts` | bucket served; an S3 bucket name (`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`), the gate refuses to start otherwise |
| `MINIO_ENDPOINT` | — | S3 endpoint (path-style) |
| `MINIO_ACCESS_KEY` / `MINIO_SECRET_KEY` | required | least-privilege gate user (ACL + `_gate/` state work) |
| `GATE_READ_ACCESS_KEY` / `GATE_READ_SECRET_KEY` | required | read-signing user: signs forwarded reads only; must differ from the gate user (the gate refuses to start otherwise); not needed with `GATE_UPSTREAM_SIGNING=false` |
| `GATE_UPSTREAM_SIGNING` | `true` | `false`: an allowed read is answered without S3 signature headers, for an upstream that needs none; `x-amz-*`/`x-minio-*` headers, never-served keys and query strings are still refused |
| `GATE_S3_REGION` | `us-east-1` | SigV4 region of every signature |
| `GATE_GOOGLE_ANY_ACCOUNT` | `false` | `true`: a verified Google account of any domain gets a session (`GATE_GOOGLE_DOMAINS` is not consulted) |
| `GATE_ADMINS` | empty | comma-separated emails: those Google accounts read every `u/` artifact until it expires; a value that is not a list of emails stops the gate |
| `GATE_SHORT_URLS` | `false` | `true`: a `u/` read without a session is a 302 to `sign_in` coming back to `/<name>` (`u/<name>/index.html`) or `/<name>/<file>`, which your route must serve |
| `GATE_REQUEST_ACCESS` | `true` | `false`: no access requests: `/_gate/request`, `/_gate/approve`, `/_gate/deny` are 404 and the deny page has no button |

Boolean variables take `true` or `false`; the gate refuses to start on anything else.

| Variable | Default | Meaning |
|---|---|---|
| `OAUTH2_AUTH_URL` | required | oauth2-proxy `/auth` URL |
| `HMAC_KEY_B64` / `HMAC_KEY_FILE` | `/secrets/hmac-key` | signs approve/deny tokens |
| `PUBLIC_HOST` | `artifacts.example.com` | host used in generated links |
| `SLACK_BOT_TOKEN` | empty | optional DM notification on access requests |
| `GATE_PUB_PREFIXES` | `pub/` | comma list of anonymous-read prefixes: a key there without an ACL is open to everyone, anonymous visitors included; each entry ends in `/` (one that does not has no artifact root: denied) |
| `GATE_ANONYMOUS_PUB_ENABLED` | `false` | anonymous reads of `pub/` (plugin authz and `/_gate/pub-auth`); must stay false on public hosts |
| `GATE_STATE_PREFIX` | `_gate` | gate state prefix (never served) |
| `GATE_PLUGIN_PREFIX` | `_plugins` | plugin storage prefix (never served) |
| `GATE_RATE_LIMIT_MAX` / `GATE_RATE_LIMIT_WINDOW_SECONDS` | `5` / `86400` | access requests per requester and object key (decoded: every spelling of one key counts once), per window |
| `GATE_REQUESTER_RATE_LIMIT_MAX` | `20` | access requests per requester across all artifacts, per the same window; a whole number from 1 to 999999 (the gate refuses to start otherwise) |
| `GATE_OWNER_PENDING_MAX` | `10` | open requests an owner is sent at a time; above it a request is recorded and logged but the owner is never messaged about it (the requester can ask again once the owner has decided one or its links have expired); a whole number from 1 to 999999 |
| `GATE_TOKEN_TTL_SECONDS` / `GATE_CSRF_TTL_SECONDS` | `604800` / `3600` | approve/deny link, CSRF |
| `GATE_ACL_CACHE_SECONDS` | `15` | ACL cache: how long an entry is used |
| `GATE_ACL_CACHE_MAX_ENTRIES` | `10000` | ACL cache: most entries kept (least recently used evicted first) |
| `GATE_PORT` / `GATE_AUTH_PORT` | `8080` / `8081` | public / decision listeners |
| `GATE_DEFAULT_VIEW_PREFIX` | empty (off) | route prefix of the default plugin view (docs/plugins.md §6), e.g. `/_canvas/`: `^/_[a-z0-9_-]+(/[a-z0-9_-]+)*/$`, never `/_gate/`, `/_plugins/` or `/oauth2-artifacts/`; with it set, `PUBLIC_HOST` must be a lowercase host name with an optional port (the gate refuses to start otherwise) |
| `GATE_DEFAULT_VIEW_HEALTH_URL` | empty | the default view's plugin health URL, required with `GATE_DEFAULT_VIEW_PREFIX` and refused without it: exactly `http://<DNS name>:<port><prefix>healthz` (no IP literal, no userinfo, no query); probed every 5 s from start, and the gate redirects only while its last answer, under 15 s old, was 2xx (docs/plugins.md §6) |
| `GATE_PUBLIC_SCHEME` | `https` | scheme of the default view's redirect: `https` or `http` (a plain-HTTP local stack only) |
| `GATE_MICROSOFT_DOMAINS` | `oauth2Proxy.emailDomains` joined | comma-separated lowercase domains allowed for Microsoft sessions; empty refuses every Microsoft session; rendered by the chart from `oauth2Proxy.emailDomains` |
| `GATE_GOOGLE_DOMAINS` | `googleDomains` joined | comma-separated lowercase exact domains allowed for Google sessions; empty/unset disables Google identities; malformed, empty item, wildcard or non-domain stops the gate at startup; rendered from `googleDomains` |
| `GATE_DEX_CONNECTOR_MICROSOFT` | `dex.connectors.microsoft.id` | connector id mapped to provider `microsoft` (`^[a-z0-9][a-z0-9-]{0,31}$`, distinct); a missing/unknown connector never defaults to Microsoft |
| `GATE_DEX_CONNECTOR_GOOGLE` | `dex.connectors.google.id` (only when Google enabled) | connector id mapped to provider `google`; rendered only when Google is enabled (`googleDomains` or `googleAnyAccount`) |

### Publisher CLI (`cli/publish.sh`)

`ARTIFACTS_WRITE_BASE` (S3 write host), `ARTIFACTS_READ_BASE` (link host),
`ARTIFACTS_BUCKET` (`artifacts`), `ARTIFACTS_REGION` (`us-east-1`),
`ARTIFACTS_ACCESS_KEY` / `ARTIFACTS_SECRET_KEY` (required), `ARTIFACTS_OWNER`,
`ARTIFACTS_GROUPS` (`slug=<id>;…` for `-g <slug>`), `ARTIFACTS_PLUGINS`
(`canvas=/_canvas/;…`). Env wins over the config file
(`~/.config/artifacts/publish.conf`, `KEY=VALUE` lines, `ARTIFACTS_CONFIG` to relocate).

### MCP (`mcp/server.py`)

`ARTIFACTS_ENDPOINT`, `ARTIFACTS_BUCKET`, `ARTIFACTS_REGION`,
`ARTIFACTS_ACCESS_KEY` / `ARTIFACTS_SECRET_KEY`, `ARTIFACTS_READ_BASE`,
`ARTIFACTS_PLUGINS`, `ARTIFACTS_OWNER`, `ARTIFACTS_PUBLISHER`.

### Helm (`helm/artifacts/values.yaml`)

`secretName`, `artifactsHost` / `artifactsExtraHosts`, `publicExposure`
(must be `true` only for real public hosts), `artifactsGate.anonymousPubEnabled`
(chart refuses `true` together with `publicExposure`), `googleDomains`, `dex.*`, `minio.*`,
`gate.*`, `bootstrap.*`, and `plugins: []` — see `docs/plugins.md`. `gate.s3SecretName` /
`gate.readS3SecretName` name the gate user and the read-signing user secrets. `oidcIssuer` is
removed: the login issuer is always the Dex broker derived from `artifactsHost`
(`https://<artifactsHost>/dex`, connector callback `https://<artifactsHost>/dex/callback`,
static client callback `https://<artifactsHost>/oauth2-artifacts/callback`), and the chart
refuses to render if the old key is still set.
`gate.bakedImage` (default `false`) switches from the ConfigMap mode (`gate.image` + ConfigMap
`artifact-gate-code`) to the gate image `gate.bakedImageRepository@gate.bakedImageDigest`
(see [Gate image](#gate-image)). Plugin
names must be DNS-1123 labels (`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`), plugin prefixes
`/_<segment>/[<segment>/...]` of `[a-z0-9_-]`, `artifactsHost` / `artifactsExtraHosts`
lowercase DNS names (no port, no wildcard), and `minio.bucket` an S3 bucket name
(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`, as a string): they are written into Traefik rules, and
the chart refuses anything else.

| Value | Default | Meaning |
|---|---|---|
| `googleAnyAccount` | `false` | any verified Google account may sign in: `--email-domain=*`, a Google connector without `hostedDomains` and with `promptType: select_account`, `offline_access` added to `--scope` (Dex sends the prompt only then), `GATE_GOOGLE_ANY_ACCOUNT`; refused together with `googleDomains` |
| `dex.connectors.microsoft.enabled` | `true` | `false`: no Microsoft connector, secret or route; needs `googleDomains` or `googleAnyAccount` |
| `dex.secrets.microsoftClientSecretProperty` / `.googleClientSecretProperty` / `.staticClientSecretProperty` | unset | `remoteRef.property` of that secret, for stores whose items hold several fields |
| `gate.s3Endpoint` / `gate.s3Region` | empty | an S3 store outside the chart (`http(s)://<host>[:port]`) and its SigV4 region; empty: the `minio` Service, `us-east-1`. Set `bootstrap.enabled=false` with it: the bootstrap Job is for the MinIO service and replaces the bucket's lifecycle rules |
| `gate.upstreamSigning` | `true` | `false`: `GATE_UPSTREAM_SIGNING=false`, and `gate.readS3SecretName` is not used |
| `gate.admins` / `gate.shortUrls` / `gate.requestAccess` | `[]` / `false` / `true` | `GATE_ADMINS` / `GATE_SHORT_URLS` / `GATE_REQUEST_ACCESS` |
| `nodeSelector` / `imagePullSecrets` | `{}` / `[]` | on every workload of the chart |
| `routes.enabled` | `true` | `false`: no IngressRoute is rendered |
| `ingressRouteAnnotations` | `{}` | annotations on every IngressRoute (artifacts host and plugin routes), e.g. `kubernetes.io/ingress.class: traefik-internal` |
| `gate.requestCaps.perRequester` / `gate.requestCaps.ownerPending` | `20` / `10` | `GATE_REQUESTER_RATE_LIMIT_MAX` / `GATE_OWNER_PENDING_MAX` of the gate (see the gate table); whole numbers from 1 to 999999, anything else is refused |
| `plugins[].defaultView` | `false` | a boolean, `true` on at most one plugin: the gate redirects a signed-in visitor's top-level navigation to an HTML artifact to that plugin's page for it while the plugin answers `GET <prefix>healthz`, `?raw=1` keeps the plain page (docs/plugins.md §6); renders the gate's `GATE_DEFAULT_VIEW_PREFIX` and `GATE_DEFAULT_VIEW_HEALTH_URL` (`http://<service>.<namespace>.svc.cluster.local:<port><pathPrefix>healthz`, from the same entry), nothing when absent or `false` |
| `gate.trustForwardHeader` | `false` | `trustForwardHeader` of the `gate-auth` forwardAuth middleware; `false` makes Traefik set the `X-Forwarded-*` headers the gate decides on from the request itself |
| `artifactsGate.anonymousPubThroughGate` | `false` | with `artifactsGate.anonymousPubEnabled`: `false` serves `pub/` straight from MinIO (rule 2, `.acl.json` and listings kept off it); `true` makes rule 2 ask the gate's anonymous decision first (middleware `gate-pub-auth`, `/_gate/pub-auth`, `trustForwardHeader` always `false`), so a missing key, a key with an ACL, a listing and an `.acl.json` get the gate's one `404` page and never MinIO's error. `gate-pub-auth` is rendered whenever anonymous `pub/` is on, so turning this on changes routes only; the chart refuses `true` without anonymous `pub/` |
| `oauth2Proxy.emailDomains` | `[example.com]` (example) | one `--email-domain` per entry of the deduplicated union with `googleDomains`; `--email-domain=*` is rendered only with `googleAnyAccount` and an empty union is refused; an entry `*` is refused; also `GATE_MICROSOFT_DOMAINS` |
| `googleDomains` | `[]` | lowercase exact Google domains allowed to sign in through Dex (`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`, no wildcard, duplicates removed). Empty (default) disables the Google connector and every Google identity unless `googleAnyAccount` is true; non-empty renders the Google connector with `hostedDomains` = this list, adds the domains to the `--email-domain` union and renders `GATE_GOOGLE_DOMAINS` + `GATE_DEX_CONNECTOR_GOOGLE` |
| `dex.image` | example digest-pinned `ghcr.io/pocharlies-org/artifacts-dex:v2.46.1` | required; refused without `@sha256:<64 lowercase hex>` (no tag-only or floating image); the image is built by `dex/Dockerfile` (see [Dex image](#dex-image)) |
| `dex.connectors.microsoft.id` / `.name` / `.tenant` / `.clientID` | `microsoft` / `Microsoft` / example GUID / example id | Microsoft connector: id `^[a-z0-9][a-z0-9-]{0,31}$` required and distinct from the Google id; name displayed; `tenant` a fixed single-tenant directory GUID (`common`, `organizations`, `consumers` refused); `groupNameFormat: id` hard-coded; no `emailToLowercase`; `promptType: select_account`; no explicit scopes |
| `dex.connectors.google.id` / `.name` / `.clientID` | `google` / `Google` / example id | required only when Google is enabled: one Google connector with `hostedDomains` = `googleDomains` (none with `googleAnyAccount`), derived callback redirect URI, no groups/service account/`domainToAdminEmail`, `promptType` only with `googleAnyAccount`, no explicit scopes |
| `dex.staticClientID` | example id | required; the single static client (oauth2-proxy) whose redirect URI is `https://<artifactsHost>/oauth2-artifacts/callback` and whose secret comes from `dex.secrets.staticClientSecretItem` |
| `dex.secretStore.kind` / `.name` | `ClusterSecretStore` / example name | kind is `ClusterSecretStore` (default) or `SecretStore`; name required |
| `dex.secrets.microsoftClientSecretItem` / `.staticClientSecretItem` / `.googleClientSecretItem` | example item names | secret store item names only (never values); static required, Microsoft required unless its connector is disabled, Google required only when Google is enabled; mapped to template keys `microsoft_client_secret` / `static_client_secret` / `google_client_secret` in the ExternalSecret `dex-secrets` (`creationPolicy: Owner`, `mergePolicy: Replace`, label `velero.io/exclude-from-backup: "true"`, single `config.yaml` key) |
| `dex.runAsUser` / `dex.runAsGroup` | `1001` / `1001` (example) | required whole numbers > 0 (from the pinned image config); explicit non-root `runAsUser`/`runAsGroup` (and `fsGroup`) of the Dex pod |
| `dex.resources` | example requests/limits | required `requests` and `limits` with `cpu`, `memory` and `ephemeral-storage`; applied to the Dex Deployment alongside the pod hardening (`automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, no privilege escalation, drop ALL, seccomp `RuntimeDefault`, internal `/dex/healthz` probes only, directory Secret mount `/etc/dex` mode `0400`, no `subPath`/env/ConfigMap) |
| `oauth2Proxy.trustedProxyIPs` | `[]` | one `--trusted-proxy-ip` per IP or CIDR (proxies allowed to set `X-Forwarded-*`); the flag exists from oauth2-proxy v7.15.2 (v7.15.5 or newer recommended; the example `image` is v7.15.6), so keep `image` at such a release |
| `oauth2Proxy.extraArgs` | `[]` | only `--allowed-group=<id>` (non-empty id, one entry per group), appended last; any other flag is refused (`--email-domain` and `--trusted-proxy-ip` have their own values) |
| `gate.resources`, `oauth2Proxy.resources`, `bootstrap.resources` | today's requests and limits | container resources; add `ephemeral-storage` under `requests` and `limits` to bound local disk |

The chart's Dex broker runs one replica (`strategy: Recreate`), `storage: memory`,
`enablePasswordDB: false`, no local connector or `staticPasswords`, `grantTypes:
[authorization_code]`/`responseTypes: [code]`, `skipApprovalScreen: true`, `expiry: {idTokens:
24h, authRequests: 1h, signingKeys: 6h}`, `web.http: "0.0.0.0:5556"` and no debug/pprof,
metrics or gRPC listener. The Dex browser rule has priority 350 (GET/HEAD only) on the
artifacts host and renders for both faces; `dex-internal-routes` (priority 350, no method
restriction, `/dex/.well-known/openid-configuration`, `/dex/keys`, `/dex/token`,
`/dex/userinfo`) is internal only and is not in the public render. The oauth2-proxy cookie and
session flags are unchanged.

The `artifacts-csp` middleware sends `Content-Security-Policy: sandbox allow-scripts allow-downloads`,
`X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer` on every artifact read
(nosniff makes the browser keep the stored `Content-Type`, so publish scripts and styles with
their real types). A page of an artifact can start downloads (a link to a zip or csv saves the
file), and it still has no same-origin access (no cookies, storage or same-origin requests), no
popups and no top navigation.

## Security notes

- **SigV4 replay window**: the headers the gate hands to the proxy are a normal SigV4
  signature over one read (method, Host, path, empty query). MinIO accepts a signature
  for about **15 minutes** around its `X-Amz-Date`, so anyone who captures that header
  set can replay that exact read in that window. They never reach the visitor; keep it
  that way:
  - keep proxy access logs from recording request headers. Traefik's default
    `accessLog.fields.headers.defaultMode: drop` is correct; do not switch it to `keep`
    (or `keep` `Authorization`), and do not log forwardAuth responses at debug level in
    production. Caddy redacts `Authorization` in access logs unless `log_credentials`
    is enabled; leave it off.
  - the read-signing user can only `GetObject` outside `_gate/`, `_plugins/` and the
    ACLs, so a replayed signature reads at most the artifact it was issued for.
- **Edge before MinIO**: query strings and client `x-amz-*` / `x-minio-*` headers never
  reach MinIO on a gated read (see "How it works"). By default the anonymous `pub/` rule
  serves straight from MinIO without the gate: there the anonymous bucket policy is the only
  authority, `.acl.json` / trailing-slash paths are refused at the proxy, and a missing key
  answers with MinIO's own `NoSuchKey`, which tells a prober which keys exist. With
  `artifactsGate.anonymousPubThroughGate: true` every `pub/` read is decided and signed by
  the gate, with the same edge rules as a gated read and one answer for everything it
  refuses.
- **Never MinIO root at runtime**: the gate uses two least-privilege users; root is
  only for the bootstrap.
- **Request bodies before login**: only the gate's four POST endpoints (`/_gate/request`,
  `/_gate/approve`, `/_gate/deny`, `/_gate/plugin/authz`) read a body, and only with a
  `Content-Length` of at most 16 KiB. A chunked body (`411`), a larger one (`413`), a missing
  or invalid length, and a body on any other request are refused without being read, and the
  connection is closed. Slow clients are cut off by total deadlines, not per-read timeouts,
  so sending one byte at a time extends neither: a request line and its headers must
  arrive within 30 s (on a kept-alive connection counted from the previous answer, so an
  idle connection is also closed after 30 s; closed without an answer), and a POST body
  within 10 s of its headers (`408`, then the connection is closed).
- **Gate pages and logs**: every answer with a header block that the gate writes, its own
  pages and the error pages of its HTTP layer (an unsupported method such as `PROPFIND`, a
  malformed request line, a request line or header block too long) alike, sends
  `frame-ancestors 'none'` and `X-Frame-Options: DENY` (it cannot be framed),
  `Cache-Control: no-store` and no Python version in `Server`. The one exception is a request
  line whose HTTP version cannot be read (or `HTTP/2.0`): Python's `http.server` answers it
  the HTTP/0.9 way, with no header block at all. The access
  log carries paths without query strings, so approve/deny tokens never reach a log line, and
  control characters in any logged value are written as escapes (no forged lines). The
  approve link of a visitor without a session still passes through oauth2-proxy's sign-in as
  `rd=`, so keep oauth2-proxy's request log as private as the gate's.
- **Dex login broker**: only the Dex browser endpoints (`/dex/auth`, `/dex/auth/<configured
  id>`, `/dex/callback`, `/dex/static/*`, `/dex/theme/*`, GET/HEAD) are routed on the artifacts
  host; `/dex/.well-known/openid-configuration`, `/dex/keys`, `/dex/token`, `/dex/userinfo`,
  `/dex/healthz`, `/dex/metrics`, `/dex/approval` and everything else under `/dex/` are never
  public (they exist only in the internal-only `dex-internal-routes`, dropped from the public
  render). Dex runs with memory storage, one replica `Recreate`, no password DB/local
  connector/`staticPasswords`, one static client and no debug/metrics/gRPC; its three secrets
  live only in the `dex-secrets` Secret mounted read-only as a directory (`defaultMode: 0400`,
  no `subPath`, no env/`secretKeyRef`). The domain lists and closed connector-id map are
  validated configuration: an empty list disables its provider, a malformed value stops the
  gate at startup, and `googleDomains` has no domain baked into the chart.
- **Forwarded headers**: `gate-auth` renders `trustForwardHeader: false` by default, so the
  method, host and URI the gate authorizes are the ones Traefik received, never a client's
  `X-Forwarded-Uri`. The login proxy runs with `--reverse-proxy=true`; list your ingress
  proxies in `oauth2Proxy.trustedProxyIPs` so only they can set `X-Forwarded-*` there (unset,
  oauth2-proxy trusts every source; the flag needs oauth2-proxy v7.15.2, v7.15.5 or newer
  recommended, and the example `image` is v7.15.6). `oauth2Proxy.emailDomains` and
  `oauth2Proxy.trustedProxyIPs` are a boundary only on such an image: malformed email claims
  pass `--email-domain` before v7.15.2 (GHSA-c5c4-8r6x-56w3), and spoofed client-IP headers
  bypass authentication before v7.15.5 (GHSA-wr5q-7wxw-x568).

## Plugins

The plugin contract (authz API, routes, storage prefixes, expiry, discovery) is the
public API other plugins build against: **[docs/plugins.md](docs/plugins.md)**.

## Tests

```bash
python3 -I -m unittest discover -s tests              # unit (gate + mcp lib)
python3 -I -m unittest discover -s tests -p 'e2e_*.py' # e2e vs fake MinIO + fake proxy
helm lint helm/artifacts && helm template t helm/artifacts -f helm/artifacts/values.yaml
helm template t helm/artifacts -f helm/artifacts/values.yaml | python3 -I tests/check_oauth2_routes.py
python3 -I tests/check_gate_modes.py                   # chart: ConfigMap mode vs gate image mode
python3 -I tests/check_chart_values.py                 # chart: annotations, forwardAuth trust, Dex broker, login flags, headers, resources
python3 -I tests/check_single_namespace.py             # chart: one namespace for every object
python3 -I tests/check_gate_policy.py                  # chart + compose: gate writes only root ACLs
docker build -f gate/Dockerfile -t artifacts-gate:dev . && tests/gate_image_smoke.sh artifacts-gate:dev
docker build -f dex/Dockerfile -t artifacts-dex:dev . && tests/dex_image_smoke.sh artifacts-dex:dev
cd deploy/compose && docker compose up -d && docker compose up bootstrap && ./e2e.sh  # full stack (Docker required)
```

## Layout

```
gate/gate.py          the gate (stdlib only, two listeners)
gate/s3client.py      SigV4 signing and the S3 client
gate/panel.py         the share panel (/admin, /<name>/admin)
gate/lifecycle.py     second container: adds the expiry rules ttl-Nd
gate/Dockerfile       the gate image (digest-pinned base, non-root, read-only root filesystem)
dex/Dockerfile        the Dex image (pinned source, Go builder and distroless base, dependency patch)
dex/README.md         Dex image rebuild and dependency bump procedure
helm/artifacts/       chart: Dex login broker + gate + oauth2-proxy + routes + plugin routes + bootstrap Job
cli/                  publisher (publish.sh + render.py)
mcp/                  MCP server (server.py + artifacts_lib.py)
deploy/compose/       local dev stack (MinIO + Dex broker + dex-idp test upstream + oauth2-proxy + gate + Caddy) + e2e.sh
tests/                unit + e2e suites
docs/plugins.md       the plugin contract
.github/workflows/    ci.yml (tests, chart checks, gate and Dex image smoke/scan), publish.yml (gate and Dex images, main only)
```

## License

Apache-2.0 — see [LICENSE](LICENSE). Copyright 2026 Daniel Ibáñez (see NOTICE).
