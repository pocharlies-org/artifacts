#!/usr/bin/env python3
"""Render the chart with its defaults and with every option set, and assert what each value
does (needs helm).

    python3 -I tests/check_chart_values.py      # HELM=/path/to/helm to pick another binary

Covered values: ingressRouteAnnotations (on every IngressRoute, plugin routes included),
gate.trustForwardHeader (gate-auth forwardAuth, default false), oauth2Proxy.emailDomains,
oauth2Proxy.trustedProxyIPs and oauth2Proxy.extraArgs (login proxy flags; no
--email-domain=* once a domain list is set; extraArgs accepts only a non-empty
--allowed-group), the artifacts-csp response headers (its sandbox tokens are checked in
every successful render), the container resources of the gate, the login proxy and the
bootstrap Job (ephemeral-storage from values), the route that keeps /_gate/plugin/ off the
public gate listener, and the
example login-proxy image (digest-pinned, v7.15.5 or newer, the same image the compose stack
runs), the Dex login broker (digest-pinned image, issuer/redirect derivation, the two
connector config shapes and guards, pod hardening, the single-config ExternalSecret
dex-secrets with mergePolicy Replace and directory mount, internal-only dex-internal-routes,
the browser route allow-list on artifacts-routes, gate per-provider domain/connector env,
--email-domain union (`*` only with googleAnyAccount), cookie/session flags unchanged, oidcIssuer removed and
refused), the names written into Traefik rules: artifactsHost, artifactsExtraHosts and
plugins[].pathPrefix (a safe charset only, so a backtick can never rewrite a rule),
minio.bucket (an S3 bucket name only, for the same reason), the gate's request-access
caps (gate.requestCaps, whole numbers only), and plugins[].defaultView (a boolean on at most
one plugin; it renders the gate's GATE_DEFAULT_VIEW_PREFIX and GATE_DEFAULT_VIEW_HEALTH_URL,
the plugin Service's healthz, nothing when absent or false, and the compose stack leaves it
off). Every refusal the chart makes for these values is exercised
too. Stdlib only.
"""
import json
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import check_oauth2_routes as routing  # noqa: E402  (Traefik rule parser and evaluator)

ROOT = os.path.dirname(HERE)
CHART = os.path.join(ROOT, "helm", "artifacts")
VALUES = os.path.join(CHART, "values.yaml")
COMPOSE = os.path.join(ROOT, "deploy", "compose", "docker-compose.yml")
HELM = os.environ.get("HELM", "helm")
TMP = tempfile.mkdtemp(prefix="chart-values-")


def render(values=None):
    args = [HELM, "template", "t", CHART, "-f", VALUES]
    if values is not None:
        path = os.path.join(TMP, "values-%d.yaml" % len(os.listdir(TMP)))
        with open(path, "w") as f:
            json.dump(values, f)          # JSON is YAML: no YAML library needed
        args += ["-f", path]
    p = subprocess.run(args, capture_output=True, text=True)
    if p.returncode == 0:
        check_sandbox(p.stdout)
    return p.returncode, p.stdout, p.stderr


def ok_render(values=None):
    rc, out, err = render(values)
    if rc != 0:
        sys.exit("FAIL: helm template with %s exited %d: %s" % (json.dumps(values), rc, err.strip()))
    return out


def check(cond, msg):
    if not cond:
        sys.exit("FAIL: " + msg)
    print("ok:", msg)


def documents(text):
    """{(kind, name): document text} for every rendered object."""
    out = {}
    for d in text.split("\n---\n"):
        kind = next((ln[6:].strip() for ln in d.splitlines() if ln.startswith("kind: ")), None)
        name = next((ln[8:].strip() for ln in d.splitlines() if ln.startswith("  name: ")), None)
        if kind:
            out[(kind, name)] = d
    return out


def block(doc, key, indent):
    """The lines nested under the first `<indent spaces><key>:` line of doc."""
    lines = doc.splitlines()
    head = " " * indent + key + ":"
    for i, ln in enumerate(lines):
        if ln.rstrip() == head:
            body = []
            for nxt in lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= indent:
                    break
                body.append(nxt)
            return body
    return None


SANDBOX_TOKENS = ["allow-downloads", "allow-scripts"]   # the whole sandbox policy, nothing more
csp_renders = 0


def check_sandbox(text):
    """Token ratchet, run on every render that succeeds: the artifacts-csp sandbox policy has
    exactly the tokens in SANDBOX_TOKENS. The exact string is checked below. This check also
    fails when a token such as allow-popups is added to the policy and the exact list is
    edited to match it."""
    global csp_renders
    doc = documents(text).get(("Middleware", "artifacts-csp"))
    if doc is None:
        sys.exit("FAIL: a render has no Middleware artifacts-csp")
    lines = block(doc, "customResponseHeaders", 4) or []
    csp = [ln.strip()[len("Content-Security-Policy:"):].strip() for ln in lines
           if ln.strip().startswith("Content-Security-Policy:")]
    if len(csp) != 1:
        sys.exit("FAIL: artifacts-csp has %d Content-Security-Policy headers, want 1" % len(csp))
    tokens = csp[0].split()
    if not tokens or tokens[0] != "sandbox":
        sys.exit("FAIL: artifacts-csp Content-Security-Policy is not a sandbox policy: %r" % csp[0])
    policy = tokens[1:]
    if sorted(policy) != SANDBOX_TOKENS:
        extra = [t for t in policy if t not in SANDBOX_TOKENS]
        missing = [t for t in SANDBOX_TOKENS if t not in policy]
        sys.exit("FAIL: artifacts-csp sandbox tokens are %r, want exactly %r "
                 "(unexpected: %s; missing: %s)"
                 % (policy, SANDBOX_TOKENS, ", ".join(extra) or "none", ", ".join(missing) or "none"))
    csp_renders += 1


def annotations(doc):
    body = block(doc, "annotations", 2)
    if body is None:
        return None
    out = {}
    for ln in body:
        k, v = ln.strip().split(": ", 1)
        out[k] = json.loads(v) if v.startswith('"') else v
    return out


def proxy_args(text):
    doc = documents(text)[("Deployment", "oauth2-proxy-artifacts")]
    out = []
    for ln in block(doc, "args", 10):
        s = ln.strip()
        if s.startswith("- "):
            v = s[2:]
            out.append(json.loads(v) if v.startswith('"') else v)
    return out


def resources(doc):
    """{'limits': {...}, 'requests': {...}} of the only container of doc."""
    out, cur = {}, None
    for ln in block(doc, "resources", 10):
        s = ln.strip()
        if s.endswith(":"):
            cur = out.setdefault(s[:-1], {})
        else:
            k, v = s.split(": ", 1)
            cur[k] = v
    return out


def gate_env(doc):
    """{name: value} of the gate container's plain env entries (`- name:` + `value:` lines)."""
    out, name = {}, None
    for ln in doc.splitlines():
        s = ln.strip()
        if s.startswith("- name: "):
            name = s[len("- name: "):]
        elif s.startswith("value: ") and name is not None:
            v = s[len("value: "):]
            out[name] = json.loads(v) if v.startswith('"') else v
            name = None
        else:
            name = None
    return out


def winner(text, path):
    """Service names of the rule Traefik picks for a GET of path on the artifacts host."""
    rs = sorted(((p, m, s, routing.parse(m)) for p, m, s in routing.routes(text)),
                key=lambda r: (-r[0], -len(r[1])))
    for _p, _m, svc, tree in rs:
        if routing.ev(tree, path):
            return svc
    return []


def winner_in(doc, path):
    """Service names of the rule Traefik picks for a GET of path inside one rendered object."""
    return winner(doc, path)


INGRESS_ROUTES = ("artifacts-routes", "dex-internal-routes", "artifacts-plugin-canvas")
PLUGIN = [{"name": "canvas", "pathPrefix": "/_canvas/", "service": "artifact-canvas", "port": 8080}]
GATE_RES = {"limits": {"cpu": "200m", "memory": "128Mi"}, "requests": {"cpu": "25m", "memory": "64Mi"}}
JOB_RES = {"limits": {"cpu": "200m", "memory": "128Mi"}, "requests": {"cpu": "10m", "memory": "32Mi"}}
EPH = {"requests": {"ephemeral-storage": "16Mi"}, "limits": {"ephemeral-storage": "64Mi"}}


def with_eph(res):
    return {k: dict(v, **EPH[k]) for k, v in res.items()}


# ---- defaults: today's behaviour except the two hardening defaults ----------------------
default = ok_render({"plugins": PLUGIN})
docs = documents(default)
for name in INGRESS_ROUTES:
    check(annotations(docs[("IngressRoute", name)]) is None,
          "default: IngressRoute %s has no annotations" % name)
check("    trustForwardHeader: false\n" in docs[("Middleware", "gate-auth")],
      "default: gate-auth trustForwardHeader is false")
csp = block(docs[("Middleware", "artifacts-csp")], "customResponseHeaders", 4)
check([ln.strip() for ln in csp if not ln.strip().startswith("#")]
      == ["Content-Security-Policy: sandbox allow-scripts allow-downloads",
          "X-Content-Type-Options: nosniff", "Referrer-Policy: no-referrer"],
      "artifacts-csp sends exactly the sandbox CSP, nosniff and no-referrer")
args = proxy_args(default)
check([a for a in args if a.startswith("--email-domain")] == ["--email-domain=example.com"],
      "default: login proxy renders --email-domain from the configured domain list, never *")
check("--oidc-issuer-url=https://artifacts.example.com/dex" in args,
      "default: login proxy issuer is the Dex broker derived from artifactsHost")
check("--oidc-email-claim=email" in args, "default: login proxy reads the email claim from Dex")
check("--scope=openid email profile groups federated:id" in args,
      "default: login proxy requests groups and federated:id (connector claim)")
check(not [a for a in args if a.startswith(("--trusted-proxy-ip", "--trusted-ip"))],
      "default: no --trusted-proxy-ip and no --trusted-ip (trusted proxies are set by value only)")
check(args[-1] == "--silence-ping-logging=true", "default: no extra args after the chart's flags")
# the example image: the release that has --trusted-proxy-ip and the fixes emailDomains and
# trustedProxyIPs rely on (README, "Forwarded headers"), by digest; compose runs the same one
img = next(ln.split("image: ", 1)[1] for ln in docs[("Deployment", "oauth2-proxy-artifacts")].splitlines()
           if ln.strip().startswith("image: "))
m = re.fullmatch(r"quay\.io/oauth2-proxy/oauth2-proxy:v(\d+)\.(\d+)\.(\d+)@sha256:[0-9a-f]{64}", img)
check(m is not None and tuple(map(int, m.groups())) >= (7, 15, 5),
      "default: login proxy image is oauth2-proxy v7.15.5 or newer, pinned by digest (%s)" % img)
with open(COMPOSE) as f:
    compose_imgs = [ln.split("image: ", 1)[1].split("#")[0].strip()
                    for ln in f if ln.strip().startswith("image: quay.io/oauth2-proxy/")]
check(compose_imgs == [img], "compose stack runs the chart's login proxy image")
check(resources(docs[("Deployment", "artifact-gate")]) == GATE_RES,
      "default: gate resources unchanged (25m/64Mi requests, 200m/128Mi limits)")
check(resources(docs[("Deployment", "oauth2-proxy-artifacts")]) == GATE_RES,
      "default: login proxy resources unchanged (25m/64Mi requests, 200m/128Mi limits)")
check(resources(docs[("Job", "artifacts-bootstrap")]) == JOB_RES,
      "default: bootstrap Job resources unchanged (10m/32Mi requests, 200m/128Mi limits)")
check(all("ephemeral-storage" not in json.dumps(resources(documents(default)[(k, n)]))
          for k, n in (("Deployment", "artifact-gate"),
                       ("Deployment", "oauth2-proxy-artifacts"),
                       ("Job", "artifacts-bootstrap"))),
      "default: gate, login proxy and bootstrap Job have no ephemeral-storage (Dex requires it)")
env = gate_env(docs[("Deployment", "artifact-gate")])
check((env.get("GATE_REQUESTER_RATE_LIMIT_MAX"), env.get("GATE_OWNER_PENDING_MAX")) == ("20", "10"),
      "default: request caps 20 per requester and 10 open per owner, as quoted strings")

# the gate's public listener gets request-access paths, never a decision endpoint
for path in ("/_gate/plugin/authz", "/_gate/plugin/", "/_gate/plugin/x", "/_gate/auth", "/_gate/healthz"):
    check("artifact-gate" not in winner(default, path), "no route sends %s to the gate" % path)
for path in ("/_gate/request", "/_gate/approve", "/_gate/plugin"):
    check(winner(default, path) == ["artifact-gate"], "%s still reaches the gate (port 8080)" % path)

# ---- every option set ------------------------------------------------------------------
ANN = {"kubernetes.io/ingress.class": "traefik-internal"}
full = ok_render({
    "plugins": PLUGIN,
    "artifactsExtraHosts": ["b.example.com"],
    "ingressRouteAnnotations": ANN,
    "gate": {"trustForwardHeader": True, "resources": EPH,
             "requestCaps": {"perRequester": 7, "ownerPending": 999999}},
    "oauth2Proxy": {"emailDomains": ["example.com", "*.example.org"],
                    "trustedProxyIPs": ["10.42.0.0/16", "fd00::/8", "192.0.2.10"],
                    "extraArgs": ["--allowed-group=00000000-0000-0000-0000-000000000001",
                                  "--allowed-group=00000000-0000-0000-0000-000000000002"],
                    "resources": EPH},
    "bootstrap": {"resources": EPH},
})
docs = documents(full)
check(sorted(n for k, n in docs if k == "IngressRoute") == sorted(INGRESS_ROUTES),
      "set: three IngressRoutes rendered (artifacts host + internal Dex + plugin)")
for name in INGRESS_ROUTES:
    check(annotations(docs[("IngressRoute", name)]) == ANN,
          "set: IngressRoute %s carries exactly kubernetes.io/ingress.class: traefik-internal" % name)
check(full.count("kubernetes.io/ingress.class") == len(INGRESS_ROUTES),
      "set: the annotation is on IngressRoutes only")
check("    trustForwardHeader: true\n" in docs[("Middleware", "gate-auth")],
      "set: gate.trustForwardHeader=true renders true")
args = proxy_args(full)
check([a for a in args if a.startswith("--email-domain")]
      == ["--email-domain=example.com", "--email-domain=*.example.org"],
      "set: one --email-domain per listed domain and no --email-domain=*")
check([a for a in args if a.startswith("--trusted-proxy-ip")]
      == ["--trusted-proxy-ip=10.42.0.0/16", "--trusted-proxy-ip=fd00::/8",
          "--trusted-proxy-ip=192.0.2.10"],
      "set: one --trusted-proxy-ip per listed address or range")
check(args.index("--trusted-proxy-ip=10.42.0.0/16") == args.index("--reverse-proxy=true") + 1,
      "set: --trusted-proxy-ip follows --reverse-proxy=true")
check(args[-2:] == ["--allowed-group=00000000-0000-0000-0000-000000000001",
                    "--allowed-group=00000000-0000-0000-0000-000000000002"],
      "set: extra args (one --allowed-group per group) appended last, in order")
one_group = proxy_args(ok_render(
    {"oauth2Proxy": {"extraArgs": ["--allowed-group=00000000-0000-0000-0000-000000000001"]}}))
check(one_group[-1] == "--allowed-group=00000000-0000-0000-0000-000000000001"
      and sum(a.startswith("--allowed-group") for a in one_group) == 1,
      "set: extraArgs accepts --allowed-group=<id> (rendered once, last)")
check(resources(docs[("Deployment", "artifact-gate")]) == with_eph(GATE_RES),
      "set: gate ephemeral-storage request and limit from values (cpu/memory defaults kept)")
env = gate_env(docs[("Deployment", "artifact-gate")])
check((env.get("GATE_REQUESTER_RATE_LIMIT_MAX"), env.get("GATE_OWNER_PENDING_MAX")) == ("7", "999999"),
      "set: gate.requestCaps reach the gate (7 per requester, 999999 open per owner)")
check(resources(docs[("Deployment", "oauth2-proxy-artifacts")]) == with_eph(GATE_RES),
      "set: login proxy ephemeral-storage request and limit from values")
check(resources(docs[("Job", "artifacts-bootstrap")]) == with_eph(JOB_RES),
      "set: bootstrap Job ephemeral-storage request and limit from values")
check(ok_render({"oauth2Proxy": {"emailDomains": [".example.com"]}}).count("- --email-domain=.example.com") == 1,
      "set: a leading-dot subdomain entry is accepted")

# ---- Dex login broker: values, config, hardening, ExternalSecret and routes ---------------
DEX_RES = {"limits": {"cpu": "200m", "memory": "128Mi", "ephemeral-storage": "64Mi"},
           "requests": {"cpu": "25m", "memory": "64Mi", "ephemeral-storage": "16Mi"}}
DEX_FULL = {
    "googleDomains": ["example.org", "example.com", "example.com"],
    "oauth2Proxy": {"emailDomains": ["example.com", "example.net"]},
    "dex": {
        "image": "registry.example.com/dexidp/dex:v2.41.1@sha256:" + "a" * 64,
        "staticClientID": "proxy-client-example",
        "secretStore": {"kind": "SecretStore", "name": "store-example"},
        "secrets": {"microsoftClientSecretItem": "item-ms",
                    "googleClientSecretItem": "item-google",
                    "staticClientSecretItem": "item-static"},
        "connectors": {
            "microsoft": {"id": "ms-login", "name": "Microsoft Example",
                          "tenant": "00000000-0000-4000-8000-0000000000aa",
                          "clientID": "00000000-0000-4000-8000-0000000000bb"},
            "google": {"id": "google-login", "name": "Google Example",
                       "clientID": "00000000-0000-4000-8000-0000000000cc"}},
        "runAsUser": 1001, "runAsGroup": 1001,
        "resources": DEX_RES,
    },
}
both = ok_render(DEX_FULL)
both_docs = documents(both)
for kind, name in (("Deployment", "dex"), ("Service", "dex"),
                   ("ExternalSecret", "dex-secrets"), ("IngressRoute", "dex-internal-routes")):
    check((kind, name) in both_docs, "dex: chart renders %s/%s" % (kind, name))
check(sorted(k for k in both_docs if k[0] == "ExternalSecret") == [("ExternalSecret", "dex-secrets")],
      "dex: exactly one ExternalSecret dex-secrets (the config and its secrets)")
check(("Deployment", "dex") in documents(default) and ("Service", "dex") in documents(default),
      "dex: default example values render the Dex Deployment and Service (Microsoft connector only)")

# example values.yaml + googleDomains render both connectors (test values)
example_google = ok_render({"googleDomains": ["example.com"]})
eg_es = documents(example_google)[("ExternalSecret", "dex-secrets")]
check('type: microsoft' in eg_es and 'type: google' in eg_es and '- "example.com"' in eg_es,
      "dex: example values + googleDomains render the Microsoft and Google connectors")

dex_dep = both_docs[("Deployment", "dex")]
for needle, msg in (
        ("replicas: 1", "dex: replicas is 1"),
        ("type: Recreate", "dex: strategy is Recreate"),
        ("automountServiceAccountToken: false", "dex: no automounted service account token"),
        ("runAsNonRoot: true", "dex: runAsNonRoot true"),
        ("runAsUser: 1001", "dex: explicit runAsUser from values"),
        ("runAsGroup: 1001", "dex: explicit runAsGroup from values"),
        ("fsGroup: 1001", "dex: fsGroup matches runAsGroup for the 0400 secret mount"),
        ("type: RuntimeDefault", "dex: seccompProfile RuntimeDefault"),
        ("allowPrivilegeEscalation: false", "dex: allowPrivilegeEscalation false"),
        ("readOnlyRootFilesystem: true", "dex: readOnlyRootFilesystem true"),
        ('drop: ["ALL"]', "dex: capabilities drop ALL"),
        ('image: "registry.example.com/dexidp/dex:v2.41.1@sha256:' + "a" * 64 + '"',
         "dex: digest-pinned image from values"),
        ('command: ["dex", "serve", "/etc/dex/config.yaml"]',
         "dex: command serves /etc/dex/config.yaml"),
        ("{name: http, containerPort: 5556, protocol: TCP}", "dex: http container port 5556"),
        ("- {name: dex-secrets, mountPath: /etc/dex, readOnly: true}",
         "dex: secret mounted as a directory at /etc/dex readOnly"),
        ("secretName: dex-secrets", "dex: volume uses the dex-secrets Secret"),
        ("defaultMode: 0400", "dex: secret files mode 0400"),
):
    check(needle in dex_dep, msg)
check(dex_dep.count("{path: /dex/healthz, port: http}") == 2,
      "dex: liveness and readiness probes hit /dex/healthz on the internal port only")
check("env:" not in dex_dep and "secretKeyRef" not in dex_dep and "subPath" not in dex_dep
      and "configMap:" not in dex_dep,
      "dex: no env/secretKeyRef/subPath/ConfigMap for the Dex config or secrets")
check(resources(dex_dep) == DEX_RES,
      "dex: resources are the required requests/limits cpu/memory/ephemeral-storage")
check("HorizontalPodAutoscaler" not in both and "kind: HPA" not in both,
      "dex: no HPA/NBA")
check("{name: http, port: 5556, targetPort: http, protocol: TCP}" in both_docs[("Service", "dex")],
      "dex: Service exposes port 5556")

es = both_docs[("ExternalSecret", "dex-secrets")]
for needle, msg in (
        ("creationPolicy: Owner", "dex-secrets: creationPolicy Owner"),
        ("mergePolicy: Replace", "dex-secrets: template mergePolicy Replace"),
        ('velero.io/exclude-from-backup: "true"', "dex-secrets: velero exclude-from-backup label"),
        ("kind: SecretStore", "dex-secrets: secretStoreRef kind from values"),
        ("name: store-example", "dex-secrets: secretStoreRef name from values"),
        ('issuer: "https://artifacts.example.com/dex"', "dex config: derived issuer"),
        ("type: memory", "dex config: memory storage"),
        ('http: "0.0.0.0:5556"', "dex config: web.http 0.0.0.0:5556"),
        ("enablePasswordDB: false", "dex config: enablePasswordDB false"),
        ("skipApprovalScreen: true", "dex config: skipApprovalScreen true"),
        ('responseTypes: ["code"]', "dex config: responseTypes code"),
        ('grantTypes: ["authorization_code"]', "dex config: grantTypes authorization_code"),
        ("idTokens: 24h", "dex config: idTokens 24h"),
        ("authRequests: 1h", "dex config: authRequests 1h"),
        ("signingKeys: 6h", "dex config: signingKeys 6h"),
        ("groupNameFormat: id", "dex config: Microsoft groupNameFormat id"),
        ("promptType: select_account", "dex config: Microsoft promptType select_account"),
        ('tenant: "00000000-0000-4000-8000-0000000000aa"', "dex config: fixed Microsoft tenant GUID"),
        ('redirectURI: "https://artifacts.example.com/dex/callback"', "dex config: derived connector redirect URI"),
        ('- "https://artifacts.example.com/oauth2-artifacts/callback"',
         "dex config: static client redirect URI exact"),
        ('- id: "proxy-client-example"', "dex config: one static client from staticClientID"),
        ("{{ .static_client_secret }}", "dex config: static client secret placeholder"),
        ("{{ .microsoft_client_secret }}", "dex config: Microsoft client secret placeholder"),
        ("{{ .google_client_secret }}", "dex config: Google client secret placeholder"),
        ("type: microsoft", "dex config: Microsoft connector"),
        ("type: google", "dex config: Google connector"),
        ('hostedDomains:', "dex config: Google hostedDomains"),
        ('- "example.org"', "dex config: hostedDomains has example.org"),
        ('- "example.com"', "dex config: hostedDomains has example.com"),
        ('id: "ms-login"', "dex config: Microsoft connector id from values"),
        ('id: "google-login"', "dex config: Google connector id from values"),
        ("secretKey: microsoft_client_secret", "dex-secrets: Microsoft item mapped"),
        ("secretKey: static_client_secret", "dex-secrets: static client item mapped"),
        ("secretKey: google_client_secret", "dex-secrets: Google item mapped"),
        ('key: "item-ms"', "dex-secrets: Microsoft item name from values"),
        ('key: "item-static"', "dex-secrets: static item name from values"),
        ('key: "item-google"', "dex-secrets: Google item name from values"),
):
    check(needle in es, msg)
for absent, msg in (
        ("staticPasswords", "no staticPasswords"),
        ("passwordConnector", "no passwordConnector"),
        ("password grant", "no password grant"),
        ("type: local", "no local connector"),
        ("emailToLowercase", "no emailToLowercase"),
        ("domainToAdminEmail", "no domainToAdminEmail"),
        ("serviceAccountFilePath", "no Google service account"),
        ("pprof", "no debug/pprof"),
        ("metrics", "no metrics listener"),
        ("grpc", "no gRPC"),
        ("scopes:", "no explicit connector scopes"),
):
    check(absent not in es, "dex config: " + msg)
check(es.count("promptType:") == 1, "dex config: promptType on the Microsoft connector only")
check(es.count("staticClients:") == 1 and es.count("- id:") == 1,
      "dex config: exactly one static client")
check(es.count("redirectURI:") == 2, "dex config: both connectors have the derived redirectURI")
check(es.count("secretKey:") == 3, "dex-secrets: exactly the three items mapped when Google is on")
tmpl_data = block(es, "data", 6) or []
tmpl_keys = [ln.strip().split(":", 1)[0] for ln in tmpl_data
             if len(ln) - len(ln.lstrip()) == 8 and ln.strip() and not ln.strip().startswith("#")]
check(tmpl_keys == ["config.yaml"], "dex-secrets: template.data has the single key config.yaml")
def_es = documents(default)[("ExternalSecret", "dex-secrets")]
check(def_es.count("secretKey:") == 2 and "google_client_secret" not in def_es
      and "type: google" not in def_es and "hostedDomains" not in def_es,
      "dex: googleDomains empty disables the Google connector and its secret mapping")
env_both = gate_env(both_docs[("Deployment", "artifact-gate")])
env_def = gate_env(documents(default)[("Deployment", "artifact-gate")])
check(env_both.get("GATE_MICROSOFT_DOMAINS") == "example.com,example.net",
      "gate env: GATE_MICROSOFT_DOMAINS from oauth2Proxy.emailDomains joined")
check(env_both.get("GATE_GOOGLE_DOMAINS") == "example.org,example.com",
      "gate env: GATE_GOOGLE_DOMAINS from googleDomains deduplicated joined")
check(env_both.get("GATE_DEX_CONNECTOR_MICROSOFT") == "ms-login",
      "gate env: GATE_DEX_CONNECTOR_MICROSOFT from dex.connectors.microsoft.id")
check(env_both.get("GATE_DEX_CONNECTOR_GOOGLE") == "google-login",
      "gate env: GATE_DEX_CONNECTOR_GOOGLE from dex.connectors.google.id")
check(env_def.get("GATE_GOOGLE_DOMAINS") == "" and "GATE_DEX_CONNECTOR_GOOGLE" not in env_def
      and env_def.get("GATE_DEX_CONNECTOR_MICROSOFT") == "microsoft",
      "gate env: Google disabled renders empty GATE_GOOGLE_DOMAINS and no GATE_DEX_CONNECTOR_GOOGLE")

args_both = proxy_args(both)
check([a for a in args_both if a.startswith("--email-domain")]
      == ["--email-domain=example.com", "--email-domain=example.net", "--email-domain=example.org"],
      "login proxy: --email-domain is the deduplicated union of emailDomains and googleDomains")
for flag in ("--cookie-secure=true", "--cookie-name=_oauth2_proxy_artifacts",
             "--cookie-samesite=lax", "--cookie-expire=8h", "--cookie-csrf-expire=1h",
             "--prompt=select_account", "--set-xauthrequest=true",
             "--set-authorization-header=true", "--pass-access-token=false",
             "--skip-provider-button=true", "--oidc-email-claim=email",
             "--scope=openid email profile groups federated:id"):
    check(flag in args_both, "login proxy: flag %s unchanged/present" % flag)
check(not [a for a in args_both if a == "--email-domain=*"
           or a.startswith(("--skip-jwt-bearer-tokens", "--trusted-ip", "--cookie-domain",
                            "--insecure-"))
           or a == "--skip-oidc-discovery"],
      "login proxy: forbidden flags and --email-domain=* absent, no --skip-oidc-discovery")

# routes: browser allow-list on artifacts-routes (both faces) and internal-only operational route
art_doc = both_docs[("IngressRoute", "artifacts-routes")]
int_doc = both_docs[("IngressRoute", "dex-internal-routes")]
for path in ("/dex/auth", "/dex/auth/ms-login", "/dex/auth/google-login", "/dex/callback",
             "/dex/static/main.css", "/dex/static/css/bulma.min.css", "/dex/theme/styles.css",
             "/dex/theme/favicon.png"):
    check(winner_in(art_doc, path) == ["dex"], "route: browser path %s reaches dex" % path)
for path in ("/dex/token", "/dex/keys", "/dex/.well-known/openid-configuration",
             "/dex/userinfo", "/dex/healthz", "/dex/metrics", "/dex/", "/dex/approval",
             "/dex/auth/other", "/dex/auth/ms-loginmore", "/dex/static/../main.css"):
    check(winner_in(art_doc, path) != ["dex"],
          "route: %s never reaches dex on the browser route" % path)
disabled_art = documents(default)[("IngressRoute", "artifacts-routes")]
check(winner_in(disabled_art, "/dex/auth/microsoft") == ["dex"]
      and winner_in(disabled_art, "/dex/auth/google") != ["dex"],
      "route: Google connector id clause is omitted when googleDomains is empty")
dex_rule = next(r for r in routing.routes(art_doc) if "/dex/auth" in r[1])
check(dex_rule[0] == 350 and "Method(`GET`) || Method(`HEAD`)" in dex_rule[1]
      and "POST" not in dex_rule[1],
      "route: Dex browser rule priority 350, GET/HEAD only")
for path in ("/dex/.well-known/openid-configuration", "/dex/keys", "/dex/token", "/dex/userinfo"):
    check(winner_in(int_doc, path) == ["dex"],
          "route: internal Dex endpoint %s reaches dex (internal route only)" % path)
for path in ("/dex/auth", "/dex/callback", "/dex/static/main.css", "/dex/healthz", "/dex/metrics",
             "/dex/approval"):
    check(winner_in(int_doc, path) == [],
          "route: internal Dex route does not match %s" % path)
int_rule = next(r for r in routing.routes(int_doc) if "/dex/token" in r[1])
check(int_rule[0] == 350 and "Method(" not in int_rule[1]
      and "name: dex-internal-routes" not in art_doc
      and not any(r[1] and "/dex/.well-known" in r[1] for r in routing.routes(art_doc)),
      "route: dex-internal-routes priority 350 without method restriction, separate from artifacts-routes")

# Google disabled values still render when the Google fields/item are cleared
no_google = ok_render({"dex": {"secrets": {"googleClientSecretItem": ""},
                               "connectors": {"google": {"id": "", "name": "", "clientID": ""}}}})
check("GATE_DEX_CONNECTOR_GOOGLE" not in gate_env(documents(no_google)[("Deployment", "artifact-gate")])
      and "type: google" not in documents(no_google)[("ExternalSecret", "dex-secrets")],
      "dex: Google connector fields are not required when googleDomains is empty")

# Dex guard refusals
gopts = {
    "googleDomains": ["example.com"],
    "dex": {"secrets": {"googleClientSecretItem": "dex-google-client-secret"},
            "connectors": {"google": {"id": "google", "name": "Google",
                                      "clientID": "00000000-0000-4000-8000-000000000003"}}},
}
def dex_case(**paths):
    v = json.loads(json.dumps(gopts))
    for path, val in paths.items():
        d = v
        parts = path.split("__")
        for k in parts[:-1]:
            d = d.setdefault(k, {})
        d[parts[-1]] = val
    return v
dex_refusals = [
    ({"oidcIssuer": "https://login.example.com/x"}, "oidcIssuer is removed"),
    ({"oauth2Proxy": {"emailDomains": []}}, "at least one sign-in domain"),
    ({"dex": "x"}, "dex must be a map"),
    ({"googleDomains": "example.com"}, "googleDomains must be a list"),
    ({"googleDomains": [123]}, "googleDomains"),
    ({"googleDomains": ["*"]}, "googleDomains"),
    ({"googleDomains": ["Example.com"]}, "googleDomains"),
    ({"googleDomains": [".example.com"]}, "googleDomains"),
    ({"googleDomains": ["*.example.org"]}, "googleDomains"),
    ({"googleDomains": ["localhost"]}, "googleDomains"),
    ({"googleDomains": ["example.com", ""]}, "googleDomains"),
    ({"googleDomains": ["example.com", "bad_example.com"]}, "googleDomains"),
    ({"googleDomains": ["example.com", "-bad.example.com"]}, "googleDomains"),
    (dex_case(dex__secrets__googleClientSecretItem=""), "googleClientSecretItem"),
    (dex_case(dex__connectors__google__id=""), "connectors.google.id"),
    (dex_case(dex__connectors__google__id="BadID"), "connectors.google.id"),
    (dex_case(dex__connectors__google__id="microsoft"), "must differ"),
    (dex_case(dex__connectors__google__name=""), "connectors.google.name"),
    (dex_case(dex__connectors__google__clientID=""), "connectors.google.clientID"),
    ({"dex": {"image": ""}}, "dex.image"),
    ({"dex": {"image": "dexidp/dex:v2.41.1"}}, "dex.image"),
    ({"dex": {"image": "dexidp/dex:v2.41.1@sha256:abc"}}, "dex.image"),
    ({"dex": {"image": "dexidp/dex:v2.41.1@sha256:" + "A" * 64}}, "dex.image"),
    ({"dex": {"image": "dexidp/dex@sha256:" + "a" * 63}}, "dex.image"),
    ({"dex": {"staticClientID": ""}}, "dex.staticClientID"),
    ({"dex": {"staticClientID": "bad id"}}, "dex.staticClientID"),
    ({"dex": {"secretStore": {"kind": "Bogus"}}}, "dex.secretStore.kind"),
    ({"dex": {"secretStore": {"name": ""}}}, "dex.secretStore.name"),
    ({"dex": {"secrets": {"microsoftClientSecretItem": ""}}}, "microsoftClientSecretItem"),
    ({"dex": {"secrets": {"staticClientSecretItem": "bad item"}}}, "staticClientSecretItem"),
    ({"dex": {"connectors": {"microsoft": {"id": ""}}}}, "connectors.microsoft.id"),
    ({"dex": {"connectors": {"microsoft": {"id": "Bad"}}}}, "connectors.microsoft.id"),
    ({"dex": {"connectors": {"microsoft": {"id": "-x"}}}}, "connectors.microsoft.id"),
    ({"dex": {"connectors": {"microsoft": {"id": "a_b"}}}}, "connectors.microsoft.id"),
    ({"dex": {"connectors": {"microsoft": {"id": "a" * 33}}}}, "connectors.microsoft.id"),
    ({"dex": {"connectors": {"microsoft": {"name": ""}}}}, "connectors.microsoft.name"),
    ({"dex": {"connectors": {"microsoft": {"clientID": ""}}}}, "connectors.microsoft.clientID"),
    ({"dex": {"connectors": {"microsoft": {"clientID": "bad client"}}}}, "connectors.microsoft.clientID"),
] + [
    ({"dex": {"connectors": {"microsoft": {"tenant": t}}}}, "tenant")
    for t in ("", "common", "organizations", "consumers", "not-a-guid",
              "00000000-0000-4000-8000-00000000000g")
] + [
    ({"dex": {k: v}}, "dex.%s must be a positive whole number" % k)
    for k in ("runAsUser", "runAsGroup")
    for v in (0, -1, "1001", 1.5, True, [1])
] + [
    ({"dex": {"resources": {"requests": []}}}, "dex.resources.requests is required"),
    ({"dex": {"resources": {"limits": {"cpu": "200m", "memory": "128Mi",
                                       "ephemeral-storage": ""}}}},
     "dex.resources.limits.ephemeral-storage is required"),
    ({"dex": {"resources": {"requests": {"cpu": "", "memory": "64Mi",
                                         "ephemeral-storage": "16Mi"}}}},
     "dex.resources.requests.cpu is required"),
]
for values, needle in dex_refusals:
    rc, _, err = render(values)
    check(rc != 0 and needle in err,
          "refused (dex guard: %s): %s" % (needle, json.dumps(values)))

# ---- names written into Traefik rules: hosts and plugin prefixes ------------------------
names = ok_render({"artifactsHost": "a1.example-2.org", "artifactsExtraHosts": ["b.example.com", "192.0.2.10"],
                   "plugins": [dict(PLUGIN[0], pathPrefix="/_canvas/v2/"),
                               {"name": "x-1", "pathPrefix": "/_x-1_y/", "service": "s", "port": 80}]})
rules = [m for _p, m, _s in routing.routes(names)]
host_match = "(Host(`a1.example-2.org`) || Host(`b.example.com`) || Host(`192.0.2.10`))"
check(rules and all(m.startswith(host_match + " && ") for m in rules),
      "set: every rule starts with the host matcher of artifactsHost + artifactsExtraHosts")
check(host_match + " && PathPrefix(`/_canvas/v2/`)" in rules
      and host_match + " && PathPrefix(`/_x-1_y/`)" in rules,
      "set: nested plugin prefixes and '_' / '-' in a segment are accepted")
check(all(m.count("`") % 2 == 0 for m in rules), "set: every rule has balanced backticks")

# ---- the bucket name: written into PathPrefix(`/<bucket>...`), GATE_BUCKET and the Job --------
for bucket in ("team-reports.v2", "abc", "a" * 63, "1artifacts9"):
    out = ok_render({"minio": {"bucket": bucket}})
    rules = [m for _p, m, _s in routing.routes(out)]
    check(len(rules) >= 3 and all("PathPrefix(`/%s" % bucket in m for m in rules
                                       if "PathPrefix(`/_" not in m and "oauth2" not in m
                                       and "/dex/" not in m),
          "set: minio.bucket %s is accepted and lands in every bucket rule" % bucket[:20])
    check(gate_env(documents(out)[("Deployment", "artifact-gate")]).get("GATE_BUCKET") == bucket,
          "set: minio.bucket %s reaches the gate's GATE_BUCKET" % bucket[:20])

# ---- the default plugin view: plugins[].defaultView -> the gate's GATE_DEFAULT_VIEW_PREFIX --
check(not any(v in default for v in ("GATE_DEFAULT_VIEW_PREFIX", "GATE_DEFAULT_VIEW_HEALTH_URL",
                                     "GATE_PUBLIC_SCHEME")),
      "default: no default plugin view (no prefix, no health URL, no GATE_PUBLIC_SCHEME)")
check("GATE_DEFAULT_VIEW" not in ok_render(),
      "default: no plugins, no default plugin view")
OTHER = {"name": "other", "pathPrefix": "/_other/v1/", "service": "o-svc", "port": 80,
         "namespace": "plugins"}
CANVAS_HEALTH = "http://artifact-canvas.sso.svc.cluster.local:8080/_canvas/healthz"
OTHER_HEALTH = "http://o-svc.plugins.svc.cluster.local:80/_other/v1/healthz"
for plugins, want, health in (
        ([dict(PLUGIN[0], defaultView=True)], "/_canvas/", CANVAS_HEALTH),
        ([dict(PLUGIN[0], defaultView=False)], None, None),
        ([dict(PLUGIN[0], defaultView=False), dict(OTHER, defaultView=True)], "/_other/v1/", OTHER_HEALTH),
        ([dict(PLUGIN[0], defaultView=True), OTHER], "/_canvas/", CANVAS_HEALTH),
        ([dict(PLUGIN[0], defaultView=True, namespace="artifacts")], "/_canvas/",
         "http://artifact-canvas.artifacts.svc.cluster.local:8080/_canvas/healthz"),
        ([PLUGIN[0], dict(OTHER, defaultView=False)], None, None)):
    out = ok_render({"plugins": plugins})
    env = gate_env(documents(out)[("Deployment", "artifact-gate")])
    check(env.get("GATE_DEFAULT_VIEW_PREFIX") == want and out.count("GATE_DEFAULT_VIEW_PREFIX") == (1 if want else 0),
          "set: plugins %s render GATE_DEFAULT_VIEW_PREFIX=%s" % (json.dumps(plugins), want))
    check(env.get("GATE_DEFAULT_VIEW_HEALTH_URL") == health
          and out.count("GATE_DEFAULT_VIEW_HEALTH_URL") == (1 if health else 0),
          "set: and GATE_DEFAULT_VIEW_HEALTH_URL=%s (the same plugin's Service healthz)" % health)
    check("GATE_PUBLIC_SCHEME" not in out, "set: the chart never renders GATE_PUBLIC_SCHEME (https)")
with open(COMPOSE) as f:
    compose = f.read()
check("      GATE_DEFAULT_VIEW_PREFIX: ${ARTIFACTS_DEFAULT_VIEW_PREFIX:-}\n" in compose
      and "      GATE_DEFAULT_VIEW_HEALTH_URL: ${ARTIFACTS_DEFAULT_VIEW_HEALTH_URL:-}\n" in compose
      and "      GATE_PUBLIC_SCHEME: http\n" in compose,
      "compose: default plugin view off unless ARTIFACTS_DEFAULT_VIEW_PREFIX is set; plain-HTTP scheme")

# ---- refusals ----------------------------------------------------------------------------
OP = "oauth2Proxy"
refusals = [
    ({"gate": {"trustForwardHeader": "true"}}, "gate.trustForwardHeader must be a boolean"),
    ({"gate": {"trustForwardHeader": "false"}}, "gate.trustForwardHeader must be a boolean"),
    ({"ingressRouteAnnotations": "traefik-internal"}, "ingressRouteAnnotations must be a map"),
    ({"ingressRouteAnnotations": {"bad key": "x"}}, "not a valid annotation key"),
    ({"ingressRouteAnnotations": {"a: b\n  c": "x"}}, "not a valid annotation key"),
    ({OP: {"emailDomains": "example.com"}}, "oauth2Proxy.emailDomains must be a list"),
    ({OP: {"emailDomains": ["*"]}}, "`*` is not a domain"),
    ({OP: {"emailDomains": ["example.com", "*"]}}, "`*` is not a domain"),
    ({OP: {"emailDomains": ["exa mple.com"]}}, "is not a domain name"),
    ({OP: {"emailDomains": ["localhost"]}}, "is not a domain name"),
    ({OP: {"emailDomains": ["*example.com"]}}, "is not a domain name"),
    ({OP: {"emailDomains": ["example.com\n            - --skip-auth-regex=.*"]}}, "is not a domain name"),
    ({OP: {"trustedProxyIPs": "10.0.0.0/8"}}, "oauth2Proxy.trustedProxyIPs must be a list"),
    ({OP: {"trustedProxyIPs": ["any"]}}, "is not an IP address or CIDR range"),
    ({OP: {"trustedProxyIPs": ["10.0.0.0/8 --x"]}}, "is not an IP address or CIDR range"),
    ({OP: {"trustedProxyIPs": ["10.0.0.0/8\n            - --x"]}}, "is not an IP address or CIDR range"),
    ({OP: {"extraArgs": "--allowed-group=x"}}, "oauth2Proxy.extraArgs must be a list"),
    ({OP: {"extraArgs": ["--email-domain=*"]}}, "set --email-domain through oauth2Proxy.emailDomains"),
    ({OP: {"extraArgs": ["--email-domain=example.com"]}}, "set --email-domain through oauth2Proxy.emailDomains"),
    ({OP: {"extraArgs": ["--trusted-proxy-ip=10.0.0.0/8"]}},
     "set --trusted-proxy-ip through oauth2Proxy.trustedProxyIPs"),
    ({OP: {"extraArgs": ["--trusted-ip=0.0.0.0/0"]}}, "--trusted-ip is refused"),
    ({OP: {"extraArgs": ["--trusted-ip"]}}, "--trusted-ip is refused"),
    ({OP: {"extraArgs": ["allowed-group=x"]}}, "must be one flag"),
    ({OP: {"extraArgs": ["--allowed-group", "x"]}}, "only --allowed-group=<id> is accepted"),
    ({OP: {"extraArgs": ["--allowed-group=x", "x"]}}, "must be one flag"),
    ({OP: {"extraArgs": ["--allowed-group=x\n- --skip-auth-regex=.*"]}}, "must be one flag"),
] + [
    # allow-list: a flag appended last overrides the chart's own, so only --allowed-group=<id>
    ({OP: {"extraArgs": [a]}}, "only --allowed-group=<id> is accepted")
    for a in ("--skip-auth-regex=.*", "--skip-auth-route=/x", "--skip-jwt-bearer-tokens",
              "--skip-jwt-bearer-tokens=true", "--ping-user-agent=x",
              "--cookie-domain=.example.com", "--oidc-email-claim=email",
              "--whitelist-domain=*", "--skip-provider-button=false",
              "--allowed-group=", "--allowed-group")
] + [
    # an allowed entry does not let a later one through
    ({OP: {"extraArgs": ["--allowed-group=00000000-0000-0000-0000-000000000001",
                         "--skip-auth-regex=.*"]}}, "only --allowed-group=<id> is accepted"),
] + [
    # plugin prefixes: written into PathPrefix(`...`), so only [a-z0-9_-] segments
    ({"plugins": [dict(PLUGIN[0], pathPrefix=p)]}, "may only hold lowercase letters")
    for p in ("/_x/`) || PathPrefix(`/", "/_canvas/`) || Host(`evil.example`) && PathPrefix(`/",
              "/_Canvas/", "/_can vas/", "/_canvas/../", "/_canvas/./", "/_canvas//", "/_can.vas/",
              "/_can\nvas/", "/_canvas/%2e/", "/_can\\vas/")
] + [
    # host names: written into Host(`...`), so a lowercase DNS name only
    ({key: val}, "is not a host name")
    for key, vals in (("artifactsExtraHosts", (["b.example.com`) || PathPrefix(`/"],
                                               ["b.example.com`) || Host(`evil.example"],
                                               ["B.example.com"], ["b.example.com:443"],
                                               ["*.example.com"], ["b example.com"], ["-b.example.com"],
                                               ["b-.example.com"], ["b..example.com"], ["b.example.com."],
                                               [""], [5], ["a" * 64 + ".example.com"],
                                               ["b.example.com", "c.example.com\n"])),
                      ("artifactsHost", ("artifacts.example.com`) || Host(`evil.example", "",
                                         "Artifacts.example.com", "artifacts.example.com/x")))
    for val in vals
] + [
    ({"artifactsExtraHosts": "b.example.com"}, "artifactsExtraHosts must be a list"),
] + [
    # request caps: a whole number from 1 to 999999, never a string, a fraction or nothing
    ({"gate": {"requestCaps": {key: val}}}, "gate.requestCaps.%s must be a whole number" % key)
    for key in ("perRequester", "ownerPending")
    for val in (0, -1, 1.5, 1000000, "20", "", True, None, [5], {"n": 5})
] + [
    ({"gate": {"requestCaps": "20"}}, "gate.requestCaps must be a map"),
] + [
    # the bucket: written verbatim into three Traefik rules, so an S3 bucket name only
    ({"minio": {"bucket": b}}, "is not a bucket name")
    for b in ("artifacts`) || PathPrefix(`/", "artifacts`) || Host(`evil.example", "artifacts)",
              "artifacts`", "Artifacts", "ab", "a" * 64, "-artifacts", "artifacts-", ".artifacts",
              "art_ifacts", "art ifacts", "artifacts/x", "artifacts\n", "", 123, True, None)
] + [
    # plugins[].defaultView: a boolean, true on at most one plugin
    ({"plugins": [dict(PLUGIN[0], defaultView=v)]}, "defaultView must be a boolean")
    for v in ("true", "false", "yes", 1, 0, "", [True], {"on": True}, None)
] + [
    ({"plugins": [dict(PLUGIN[0], defaultView=True),
                  {"name": "other", "pathPrefix": "/_other/", "service": "s", "port": 80,
                   "defaultView": True}]}, "at most one plugin may be the default view"),
    ({"plugins": [dict(PLUGIN[0], defaultView=True, pathPrefix="/_gate/x/")]},
     "collides with the reserved core path"),
    ({"plugins": [dict(PLUGIN[0], defaultView=True, pathPrefix="/_x/`) || PathPrefix(`/")]},
     "may only hold lowercase letters"),
] + [
    # the health URL is built from the same entry: a Service name, a namespace, a port
    ({"plugins": [dict(PLUGIN[0], defaultView=True, service=v)]}, "defaultView needs service")
    for v in ("Artifact-Canvas", "canvas.evil.example", "canvas:80", "canvas/x", "canvas@evil",
              "-canvas", "1canvas")
] + [
    ({"plugins": [dict(PLUGIN[0], defaultView=True, namespace=v)]}, "defaultView needs namespace")
    for v in ("Sso", "sso.evil", "sso/x", "-sso")
] + [
    ({"plugins": [dict(PLUGIN[0], defaultView=True, port=v)]}, "defaultView needs port")
    for v in (0, 65536, -1, "80/x", "http", 80.5)
]
for values, needle in refusals:
    rc, _, err = render(values)
    check(rc != 0 and needle in err, "refused: %s" % json.dumps(values))
# ---- the expiry container (gate.lifecycle) ----------------------------------------------
check("lifecycle" not in documents(ok_render())[("Deployment", "artifact-gate")],
      "no expiry container by default")
two = documents(ok_render({"gate": {"lifecycle": {"enabled": True}}}))[("Deployment", "artifact-gate")]
gate_part, lifecycle_part = two.split("        - name: lifecycle\n")
check("artifact-lifecycle-s3" not in gate_part and "LIFECYCLE_ACCESS_KEY" not in gate_part
      and lifecycle_part.count("artifact-lifecycle-s3") == 2,
      "the lifecycle keys are only in the second container")
check("GATE_LIFECYCLE_URL" in gate_part and "http://127.0.0.1:8082" in gate_part
      and "shareProcessNamespace: false" in gate_part and "artifact-gate-s3" not in lifecycle_part,
      "the gate reaches it on localhost; processes are not shared; it has no gate keys")

# ---- external S3, Google only, own routes (tests/fixtures/values_external.yaml) ---------
p = subprocess.run([HELM, "template", "t", CHART, "-f", VALUES, "-f",
                    os.path.join(HERE, "fixtures", "values_external.yaml")],
                   capture_output=True, text=True)
check(p.returncode == 0, "external: renders (%s)" % p.stderr.strip())
external = p.stdout
docs = documents(external)
check(not [k for k in docs if k[0] in ("Job", "IngressRoute")], "external: no Job, no IngressRoute")
check("type: microsoft" not in external and "microsoft_client_secret" not in external,
      "external: no Microsoft connector")
args = proxy_args(external)
check([a for a in args if a.startswith("--email-domain")] == ["--email-domain=*"],
      "external: --email-domain=* and nothing else")
check("--scope=openid email profile groups federated:id offline_access" in args
      and external.count("promptType: select_account") == 1 and "hostedDomains" not in external,
      "external: Google account chooser (promptType and offline_access), any domain")
gate_doc = docs[("Deployment", "artifact-gate")]
env = gate_env(gate_doc)
check("GATE_READ_ACCESS_KEY" not in gate_doc, "external: no read-signing user")
check((env.get("MINIO_ENDPOINT"), env.get("GATE_S3_REGION"), env.get("GATE_ADMINS"),
       env.get("GATE_UPSTREAM_SIGNING"), env.get("GATE_GOOGLE_ANY_ACCOUNT"),
       env.get("GATE_SHORT_URLS"), env.get("GATE_REQUEST_ACCESS"),
       env.get("GATE_DEX_CONNECTOR_MICROSOFT"), env.get("GATE_DEX_CONNECTOR_GOOGLE"))
      == ("https://s3.example.net", "eu-example-1", "admin@example.org", "false", "true", "true",
          "false", "", "google"), "external: gate env")
check(external.count("property: \"client_secret\"") == 2,
      "external: Dex remoteRefs carry their property")
check(all("kubernetes.io/arch: amd64" in docs[("Deployment", n)]
          and "name: registry-example" in docs[("Deployment", n)]
          for n in ("artifact-gate", "oauth2-proxy-artifacts", "dex")),
      "external: nodeSelector and imagePullSecrets on every Deployment")
check(not any(s in ok_render() for s in (
    "offline_access", "nodeSelector", "imagePullSecrets", "property:", "GATE_S3_REGION",
    "GATE_ADMINS", "GATE_SHORT_URLS", "GATE_REQUEST_ACCESS", "GATE_UPSTREAM_SIGNING",
    "GATE_GOOGLE_ANY_ACCOUNT")), "default: none of them is rendered")
for bad, needle in (
        ({"googleAnyAccount": True, "googleDomains": ["example.org"]}, "googleDomains empty"),
        ({"dex": {"connectors": {"microsoft": {"enabled": False}}}}, "no login connector"),
        ({"gate": {"s3Endpoint": "https://s3.example.net/path"}}, "gate.s3Endpoint"),
        ({"gate": {"upstreamSigning": "no"}}, "gate.upstreamSigning")):
    rc, _out, err = render(bad)
    check(rc != 0 and needle in err, "refused: %s" % json.dumps(bad))

check(csp_renders > 0,"artifacts-csp sandbox tokens are exactly allow-scripts and allow-downloads "
                       "in all %d successful renders" % csp_renders)
print("chart values: all checks passed")
