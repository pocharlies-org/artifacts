#!/usr/bin/env python3
"""
artifact-gate — per-artifact authorization for an artifacts host.

Role in the chain (Traefik IngressRoute `artifacts-routes`, ns minio):

    browser ──(session cookie)──► Traefik ──forwardAuth──► THIS GATE ──/auth──► oauth2-proxy
                                        │                                        (Dex session check)
                                        └──(allowed)──► MinIO GET/HEAD, SigV4-signed unless signing is off
                                                         (Authorization/X-Amz-* from the forwardAuth
                                                         answer; see upstream_auth_headers)

The gate answers Traefik's forwardAuth (`GET /_gate/auth`): it authenticates the visitor by calling
oauth2-proxy's own `/auth` endpoint with the visitor's cookie (so it NEVER trusts client-supplied
X-Auth-Request-* headers). oauth2-proxy checks the session with Dex, the OIDC broker that offers a
Microsoft connector and, when configured, a Google connector. The trusted 202 answer carries the
session's email header (`X-Auth-Request-Email`) and the Dex-issued id_token (`Authorization: Bearer
<id_token>`), and the identity contract is:

  - Identity and provider are derived ONLY from that 202 answer. The provider is the closed
    mapping of the id_token's `federated_claims.connector_id` through the configured env
    (`GATE_DEX_CONNECTOR_MICROSOFT`, `GATE_DEX_CONNECTOR_GOOGLE`) to `microsoft` or `google`.
    The id_token's `email` must be ASCII-equal to `X-Auth-Request-Email`, `email_verified` must
    be true, the email must be ASCII, pass the shared address grammar and carry no `#EXT#`, and
    its domain must be in that provider's configured domain list (`GATE_MICROSOFT_DOMAINS`,
    `GATE_GOOGLE_DOMAINS`; an empty list disables that provider), except for Google with
    `GATE_GOOGLE_ANY_ACCOUNT`. Any missing, unknown,
    mismatched, unverified or malformed value fails closed with the uniform 403 and a reason code
    in the log (`provider-missing`, `provider-unknown`, `token-email-mismatch`,
    `email-unverified`, `identity-malformed`, `domain-not-allowed`). A visitor header or an ACL
    entry can never set the provider.
  - A Microsoft session's identity is the ASCII-lowercased verified email (the bare Entra UPN;
    existing `.acl.json` entries keep matching unchanged). A Google session's identity is
    exactly `google:<ascii-lowercased-verified-email>`: it matches only that exact full-string
    (ASCII-folded) entry in `users` (GATE_ADMINS aside, below) and never a bare UPN entry, `owner`, `groups`, a `pub/`
    key or a `g/<slug>/` artifact. `owner` matching and `groups` (Entra object ids) stay
    Microsoft-only; a Microsoft session never matches a `google:` entry.
  - The gate decides against the ACL at the artifact's root (acl_key_for): `u/<run>/.acl.json`
    for every key `u/<run>/...` and `g/<slug>/<run>/.acl.json` for every key
    `g/<slug>/<run>/...`, at any depth (a zip with subfolders is one artifact, one ACL):

    { "owner": "<UPN>", "users": ["<UPN>" | "google:<email>", ...],
      "groups": ["<entra object id>", ...],
      "expires": "YYYY-MM-DD" | ISO datetime | null,
      "public": true | false }

  - `"public": true` on a u/ artifact opens it to anyone, with no session, until it expires
    (public_allows). A `public` that is not a boolean makes the ACL unusable.
  - A Google account in GATE_ADMINS reads every u/ artifact until it expires, and gets 404
    for a u/ object that does not exist.

  - ACL allows: owner (Microsoft only), any UPN in `users` for a Microsoft session, any
    canonical `google:<email>` entry in `users` for a Google session, and any member of any
    Entra object id in `groups` for a Microsoft session.
  - An `.acl.json` below the artifact root is never read and never served.
  - No artifact root (a key directly under `u/` or `g/<slug>/`, `acl/...`, anything outside the
    pub prefixes, `u/` and `g/`): deny, whatever ACL objects exist.
  - `pub/` is anonymous read by design (see "Anonymous pub/ reads" below): a `pub/` key whose
    root has no ACL is open to every caller, signed in or not; decide() gives a signed-in
    caller that answer, except a Google session, which is denied on every `pub/` key. A `pub/`
    ACL, where one exists (no publisher writes one), is the one at the key's pub root:
    `pub/<run>/.acl.json` for `pub/<run>/...` at any depth, `pub/.acl.json` for a single file
    directly under `pub/` (acl_key_for); decide() evaluates it for a signed-in caller, and the
    anonymous decision refuses every key under it.
  - Anything else without an ACL: deny (the request-access button on the deny page goes nowhere).
  - An identity containing `#EXT#` (a directory guest's UPN) is refused on every endpoint.
  - `expires` in the past: deny (still requestable: the owner still exists).
  - Groups in the ACL but no `groups` claim from Entra (overage or user with no groups): deny + log.
  - Missing artifact and "not allowed" answer with the SAME 403 page (no existence leak) and the
    request-access POST silently does nothing when the artifact does not exist or has no owner.
  - `pub/` takes no access requests and the gate never writes a `pub/` ACL: pub/ is
    anonymous-readable by design, so there is nothing to ask for; its deny page offers no
    request, the request POST is refused on the path alone and grant_access refuses it.
  - Every gate write path stores the requester's canonical identity in `users` only (a
    `google:<email>` entry for a Google requester, never a bare address, never `owner`); a
    Google requester can never become owner. Logs carry the canonical identity, provider and
    reason code, never a token or secret.

Anonymous pub/ reads: `pub/` is anonymous read by design, for a host that is reachable on a
private network only, never publicly (the chart refuses artifactsGate.anonymousPubEnabled with
publicExposure). Where that anonymous decision lives depends on the route:

  - artifactsGate.anonymousPubThroughGate (compose: ARTIFACTS_PUB_MODE=gate): every `pub/` read
    asks `GET /_gate/pub-auth` on the decision listener through its own forwardAuth middleware
    (`gate-pub-auth`, on the `pub/` rules only) and is signed like any other allowed read; see
    pub_auth_decision. It asks no identity, allows only an existing object whose pub root has
    no ACL, and answers everything else with one uniform 404 (no login redirect).
  - otherwise: the route serves `pub/` straight from the store under its anonymous `pub/*` read
    policy, and the gate never sees those reads.

`/_gate/auth` never answers 200 without a valid session, except for a public u/ artifact.

Default plugin view (off unless GATE_DEFAULT_VIEW_PREFIX names a plugin route, docs/plugins.md §6):
once a read is allowed (not as public), a signed-in visitor's top-level navigation (GET,
Sec-Fetch-Dest: document, Sec-Fetch-Mode: navigate) to an .html/.htm artifact under u/, g/ or pub/, on PUBLIC_HOST, with no
query, is answered 302 to <scheme>://PUBLIC_HOST<prefix><bucket>/<key> instead of being signed
(default_view_location), while that plugin answers GET <prefix>healthz on its Service
(DefaultViewHealth: probed every 5 s by a background thread, 1 s deadline; down or unknown means
the plain page). Iframes, subresources,
HEAD, clients without Sec-Fetch-*, other files and every refusal are unchanged. `?raw=1`, exactly,
is signed and served as the plain page, with or without a default view.

The gate also serves the request-access flow (all state in MinIO under `_gate/`, written with the
gate's own least-privilege S3 user):

    POST /_gate/request   CSRF-bound, rate limited per user + decoded object key and per user
                          across artifacts -> records the request under _gate/req/<id>.json and
                          DMs the owner (Slack) Approve/Deny links, unless the owner already has
                          GATE_OWNER_PENDING_MAX open requests (then it is recorded, not sent).
    GET  /_gate/approve   renders a confirmation page (GET never changes state: Slack unfurls GETs).
    POST /_gate/approve   single-use signed token, acts only for the ACL owner: adds the requester
                          to the root ACL (a conditional write, see grant_access) and DMs them; a
                          failed write is never reported as approved and leaves the request
                          pending, and when the store may have applied it (a lost reply or a
                          5xx that one re-read did not settle) the owner is told so, never
                          "nothing was changed". /_gate/deny mirrors it without touching the ACL.

Two listeners, one process (— the forwardAuth decision endpoint and the
public surface must not share a port):

    GATE_PORT      (default 8080) public listener: the request-access surface
                   (/_gate/request|approve|deny), the share panel (/admin, /<name>/admin, only with
                   GATE_ADMINS), admin index reads and /_gate/healthz; 405 on other writes. It NEVER serves
                   /_gate/auth: a server without an explicit gate_mode is treated as public, so the
                   decision endpoint is fail-closed here even if a route misdirects public traffic.
    GATE_AUTH_PORT (default 8081) decision listener: /_gate/auth (traefik's forwardAuth target,
                   helm/artifacts/templates/gate-middlewares.yaml), /_gate/pub-auth (the anonymous
                   pub/ decision, target of the gate-pub-auth forwardAuth), /_gate/plugin/authz
                   (the plugin authorization API) plus /_gate/healthz. The public IngressRoute
                   excludes /_gate/auth and /_gate/healthz
                   (helm/artifacts/templates/artifacts-routes.yaml): the browser reaches the gate
                   only on 8080, and the decision endpoints only exist on 8081 (healthz answers on
                   both, it leaks nothing and the kubelet probes 8080).

Plugin contract (docs/plugins.md): the gate is the single source of the authorization decision —
plugins must call POST /_gate/plugin/authz (internal listener only, never routed publicly) instead
of re-implementing decide(). It answers {allowed, reason, user:{id,name,anonymous},
artifact:{key,expires,ttl}} using the one and only decide() plus public_allows. Anonymous visitors are
allowed only for public u/ artifacts, and for pub/ keys while GATE_ANONYMOUS_PUB_ENABLED is true. Keys under the plugin storage
prefix (GATE_PLUGIN_PREFIX, default "_plugins"), gate state (GATE_STATE_PREFIX) and `_mcp/`
are never served on any route.

The share panel (panel.py) is served to GATE_ADMINS at /admin and /<name>/admin of the public
listener; a number of days needs the expiry container (lifecycle.py, GATE_LIFECYCLE_URL).

Stdlib only (this file, s3client.py, panel.py, and lifecycle.py for the other container), mounted from a ConfigMap onto a digest-pinned python:3.12-slim.
Configuration is env-only (see CONFIG below); secrets come from k8s secrets.
"""

import base64
import hashlib
import hmac
import html
import http.client
import io
import json
import logging
import os
import re
import secrets
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import panel
from s3client import MinioClient, sigv4_headers

LOG = logging.getLogger("artifact-gate")

# Every log line is one line: control characters (C0, DEL, C1) and the Unicode line and
# paragraph separators in a message are written as escapes, so a client-chosen value (a key,
# a form field, a request line) can never start a forged line of its own.
_LOG_ESCAPES = {c: f"\\x{c:02x}" for c in (*range(0x20), *range(0x7f, 0xa0))}
_LOG_ESCAPES.update({0x2028: "\\u2028", 0x2029: "\\u2029"})


class _OneLineLogFilter(logging.Filter):
    def filter(self, record):
        msg = record.getMessage()
        safe = msg.translate(_LOG_ESCAPES)
        if safe != msg or record.args:
            record.msg, record.args = safe, None
        return True


LOG.addFilter(_OneLineLogFilter())

# --------------------------------------------------------------------------------------------
# CONFIG (env only; the Deployment wires k8s secrets into these)
# --------------------------------------------------------------------------------------------
def _env(name, default=None, required=False):
    v = os.environ.get(name, default)
    if required and not v:
        raise RuntimeError(f"required env var {name} is not set")
    return v


def _positive_int_env(name, default):
    """A whole number from 1 to 999999 from the environment (default when unset); the gate
    refuses to start on anything else, so a typo never turns a limit off."""
    raw = _env(name, str(default)).strip()
    if not re.fullmatch(r"[1-9][0-9]{0,5}", raw):
        raise RuntimeError(f"{name} must be a whole number from 1 to 999999, got {raw!r}")
    return int(raw)


# --------------------------------------------------------------------------------------------
# Identity grammar, ASCII fold and canonical Google identity (shared contract)
# --------------------------------------------------------------------------------------------
# ASCII-only fold: A-Z -> a-z and nothing else. str.lower()/casefold() would also fold non-ASCII
# characters (for example the Kelvin sign to k), which must instead fail the grammar.
_ASCII_FOLD_TABLE = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                                  "abcdefghijklmnopqrstuvwxyz")
_ADDRESS_MAX = 254
# Address grammar, ASCII only (checked with isascii() and re.ASCII, no case-insensitive flag): local part
# starts with an alphanumeric and continues with a-z 0-9 . _ + ' -; the domain is one or more
# dot-separated labels of a-z 0-9 with inner hyphens. No double dot, no whitespace, no '#'.
_ADDRESS_RE = re.compile(
    r"[a-z0-9][a-z0-9._+'-]*@[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+",
    re.ASCII,
)
# Domain grammar for configured domain lists and the domain part of an address.
_DOMAIN_RE = re.compile(
    r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+",
    re.ASCII,
)
_CONNECTOR_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}", re.ASCII)


def _ascii_fold(value):
    """Lowercase ASCII A-Z only; every other character is left as it is."""
    return value.translate(_ASCII_FOLD_TABLE)


def parse_identity_address(raw):
    """The ASCII-lowercased address when `raw` is a valid identity address, else None.

    Order (fail closed): string; ASCII only; length 1..254; ASCII fold; no '..' or '#'; the
    shared address grammar. No Unicode lowering, no case-insensitive regex, no trimming: a value with
    surrounding whitespace is not an address."""
    if not isinstance(raw, str) or not raw.isascii():
        return None
    if not raw or len(raw) > _ADDRESS_MAX:
        return None
    a = _ascii_fold(raw)
    if ".." in a or "#" in a:
        return None
    if _ADDRESS_RE.fullmatch(a) is None:
        return None
    return a


def canonical_google_identity(email):
    """The canonical Google session identity `google:<ascii-lowercased-email>`, or None when
    the email is malformed or carries a guest marker. The colon makes it impossible to be a
    valid Entra UPN/email, so the two provider namespaces never collide."""
    a = parse_identity_address(email)
    if a is None or refused_identity(a):
        return None
    return "google:" + a


def _parse_domain_list(name, raw):
    """(tuple of unique lowercase domains) from a comma-separated env value; '' is (). Any empty
    item, wildcard, non-ASCII, uppercase or non-domain value refuses to start the gate."""
    raw = "" if raw is None else raw
    if raw == "":
        return ()
    out = []
    for item in raw.split(","):
        if not item or not item.isascii() or _DOMAIN_RE.fullmatch(item) is None:
            raise RuntimeError(f"{name} must be a comma-separated list of lowercase domains, "
                               f"got {raw!r}")
        if item not in out:
            out.append(item)
    return tuple(out)


def _connector_id_env(name):
    """A Dex connector id from the environment: empty when unset (that provider then has no
    accepted connector and every session of it fails closed), else the connector id grammar
    (^[a-z0-9][a-z0-9-]{0,31}$)."""
    raw = (_env(name, "") or "")
    if raw == "":
        return ""
    if _CONNECTOR_ID_RE.fullmatch(raw) is None:
        raise RuntimeError(f"{name} must match ^[a-z0-9][a-z0-9-]{{0,31}}$, got {raw!r}")
    return raw


BUCKET = _env("GATE_BUCKET", "artifacts")
# An S3 bucket name, as the chart requires (minio.bucket): it is written into every path the gate
# reads, signs and redirects to, so the gate refuses to start on anything else.
if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", BUCKET or ""):
    raise RuntimeError(f"GATE_BUCKET must be an S3 bucket name ([a-z0-9][a-z0-9.-]{{1,61}}[a-z0-9]), got {BUCKET!r}")
BUCKET_PATH = "/" + BUCKET.strip("/") + "/"  # bucket public path prefix (path-style links)
MINIO_ENDPOINT = _env("MINIO_ENDPOINT", "http://minio-s3.minio.svc.cluster.local:9000")
MINIO_ACCESS_KEY = _env("MINIO_ACCESS_KEY", required=True)   # gate user: ACL/state work
MINIO_SECRET_KEY = _env("MINIO_SECRET_KEY", required=True)


def _bool_env(name, default):
    """`true` or `false` from the environment (default when unset or empty); the gate refuses to
    start on anything else."""
    raw = _env(name, "") or ("true" if default else "false")
    if raw not in ("true", "false"):
        raise RuntimeError(f"{name} must be true or false, got {raw!r}")
    return raw == "true"


S3_REGION = _env("GATE_S3_REGION", "") or "us-east-1"
# false: an allowed read is answered without S3 signature headers, because the upstream the proxy
# reads from needs none; no read-signing user is needed then. The refusals stay.
UPSTREAM_SIGNING = _bool_env("GATE_UPSTREAM_SIGNING", True)
# Read-signing user: signs ONLY the forwarded artifact reads (upstream_auth_headers). Its S3
# policy is s3:GetObject on the bucket with an explicit Deny on _gate/*, _plugins/* and every
# .acl.json, nothing else, so a signature that leaks or is replayed can only read what a reader
# of the artifact could read anyway. It must be a different user from MINIO_ACCESS_KEY (the gate
# user can write ACLs and state); the gate refuses to start otherwise.
READ_ACCESS_KEY = _env("GATE_READ_ACCESS_KEY", required=UPSTREAM_SIGNING)
READ_SECRET_KEY = _env("GATE_READ_SECRET_KEY", required=UPSTREAM_SIGNING)
if UPSTREAM_SIGNING and READ_ACCESS_KEY == MINIO_ACCESS_KEY:
    raise RuntimeError("GATE_READ_ACCESS_KEY must be a dedicated read-signing user, "
                       "not the gate user MINIO_ACCESS_KEY")
OAUTH2_AUTH_URL = _env("OAUTH2_AUTH_URL", required=True)  # oauth2-proxy /auth of the artifacts proxy
HMAC_KEY = (_env("HMAC_KEY_B64") or "").strip()
HMAC_KEY_FILE = _env("HMAC_KEY_FILE", "/secrets/hmac-key")
SLACK_BOT_TOKEN = _env("SLACK_BOT_TOKEN", "")
PUBLIC_HOST = _env("PUBLIC_HOST", "artifacts.example.com")
STATE_PREFIX = _env("GATE_STATE_PREFIX", "_gate")            # non-routed MinIO prefix for gate state
PUB_PREFIXES = tuple(p for p in _env("GATE_PUB_PREFIXES", "pub/").split(",") if p)
# Anonymous (no session) reads of pub/: the plugin authz endpoint and /_gate/pub-auth (the
# anonymous pub/ decision, used when the route sends pub/ through the gate) allow them only while
# this is true; a route that serves pub/ straight from the store does not ask the gate. Fail-closed
# default: the chart must set it explicitly, and it must be false before any public hostname or
# tunnel (docs/plugins.md).
ANONYMOUS_PUB_ENABLED = _env("GATE_ANONYMOUS_PUB_ENABLED", "false").lower() in ("1", "true", "yes", "on")
PLUGIN_PREFIX = _env("GATE_PLUGIN_PREFIX", "_plugins")  # plugin storage prefix: never served
# Reserved for an MCP publisher's own bookkeeping objects: never an artifact, never served.
MCP_PREFIX = "_mcp"
# Default plugin view (docs/plugins.md §6): the route prefix of the one plugin that opens HTML
# artifacts by default (the chart's plugins[].defaultView), e.g. "/_canvas/". Empty (the
# default): off, and nothing below changes. Set: a signed-in visitor's top-level navigation to
# an HTML artifact they may read is answered with a redirect to that plugin's page for the same
# artifact (default_view_location), as long as that plugin answers its health check
# (GATE_DEFAULT_VIEW_HEALTH_URL, see DefaultViewHealth); otherwise the read is served plain.
# GATE_PUBLIC_SCHEME is the scheme of that redirect (`https`; `http` only for a local
# plain-HTTP stack). Checked at start (_default_view_config): the gate refuses to start on a
# prefix that is not a plugin route prefix, a scheme other than http/https, and, with a prefix
# set, a PUBLIC_HOST that is not a lowercase host name with an optional port or a health URL
# that is not exactly http://<DNS name>:<port><prefix>healthz (a health URL without a prefix
# is refused too).
_PLUGIN_ROUTE_PREFIX_RE = re.compile(r"/_[a-z0-9_-]+(/[a-z0-9_-]+)*/")
_RESERVED_ROUTE_PREFIXES = ("/_gate/", "/_plugins/", "/oauth2-artifacts/")
_PUBLIC_HOST_RE = re.compile(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?")
# http://<DNS name>:<port><path>: lowercase labels, the last one with a letter (so never an IP
# literal), an explicit port, no userinfo, no query, no fragment
_HEALTH_URL_RE = re.compile(r"http://(?P<host>[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*)"
                            r":(?P<port>[0-9]{1,5})(?P<path>/[!-~]*)")


def _default_view_config(prefix, scheme, public_host, health_url=""):
    """(prefix, scheme, (host, port, path) of the health check or None) of the default plugin
    view; prefix "" means off. Raises RuntimeError (the gate does not start) on any value it
    would not use as given."""
    if scheme not in ("https", "http"):
        raise RuntimeError(f"GATE_PUBLIC_SCHEME must be https or http, got {scheme!r}")
    if not prefix:
        if health_url:
            raise RuntimeError("GATE_DEFAULT_VIEW_HEALTH_URL is set without GATE_DEFAULT_VIEW_PREFIX")
        return "", scheme, None
    if (not _PLUGIN_ROUTE_PREFIX_RE.fullmatch(prefix)
            or any(prefix.startswith(r) or r.startswith(prefix) for r in _RESERVED_ROUTE_PREFIXES)):
        raise RuntimeError("GATE_DEFAULT_VIEW_PREFIX must be a plugin route prefix "
                           f"(^/_[a-z0-9_-]+(/[a-z0-9_-]+)*/$, not a core path), got {prefix!r}")
    if not _PUBLIC_HOST_RE.fullmatch(public_host or ""):
        raise RuntimeError("PUBLIC_HOST must be a lowercase host name (optional :port) when "
                           f"GATE_DEFAULT_VIEW_PREFIX is set, got {public_host!r}")
    m = _HEALTH_URL_RE.fullmatch(health_url or "")
    if (m is None or not re.search(r"[a-z]", m.group("host").rsplit(".", 1)[-1])
            or not 1 <= int(m.group("port")) <= 65535 or m.group("path") != prefix + "healthz"):
        raise RuntimeError("GATE_DEFAULT_VIEW_HEALTH_URL must be http://<DNS name>:<port>"
                           f"{prefix}healthz when GATE_DEFAULT_VIEW_PREFIX is set, got {health_url!r}")
    return prefix, scheme, (m.group("host"), int(m.group("port")), m.group("path"))


DEFAULT_VIEW_PREFIX, PUBLIC_SCHEME, DEFAULT_VIEW_HEALTH_TARGET = _default_view_config(
    _env("GATE_DEFAULT_VIEW_PREFIX", ""), _env("GATE_PUBLIC_SCHEME", "https"), PUBLIC_HOST,
    _env("GATE_DEFAULT_VIEW_HEALTH_URL", ""))

RATE_LIMIT_MAX = int(_env("GATE_RATE_LIMIT_MAX", "5"))     # access requests per requester + file
RATE_LIMIT_WINDOW = int(_env("GATE_RATE_LIMIT_WINDOW_SECONDS", "86400"))
# Access requests one requester may send per window, across every artifact.
REQUESTER_RATE_LIMIT_MAX = _positive_int_env("GATE_REQUESTER_RATE_LIMIT_MAX", 20)
# Open requests an owner is sent at once: above it a request is recorded but not sent.
OWNER_PENDING_MAX = _positive_int_env("GATE_OWNER_PENDING_MAX", 10)
TOKEN_TTL = int(_env("GATE_TOKEN_TTL_SECONDS", "604800"))    # approve/deny links: 7 days
CSRF_TTL = int(_env("GATE_CSRF_TTL_SECONDS", "3600"))
# Negative/positive ACL cache TTL. This 15 s is the REAL default (the
# README said "30 s" — the docs now follow the code; keep them in sync if this ever changes).
ACL_CACHE_TTL = int(_env("GATE_ACL_CACHE_SECONDS", "15"))
# Upper bound of that cache (least recently used entries go first): one entry per ACL key
# asked about (an artifact root), so without a bound any visitor could grow it without limit.
ACL_CACHE_MAX = max(1, int(_env("GATE_ACL_CACHE_MAX_ENTRIES", "10000")))
LISTEN_PORT = int(_env("GATE_PORT", "8080"))           # public surface (see module docstring)
AUTH_LISTEN_PORT = int(_env("GATE_AUTH_PORT", "8081"))  # forwardAuth decision endpoint only

# Per-provider identity configuration (see the module docstring identity contract).
# GATE_MICROSOFT_DOMAINS: comma-separated lowercase domains; empty refuses every Microsoft session.
# GATE_GOOGLE_DOMAINS: comma-separated lowercase domains; empty/unset disables Google identities
# unless GATE_GOOGLE_ANY_ACCOUNT is true.
# Malformed, empty item, wildcard, non-domain or non-ASCII in either list refuses to start.
MICROSOFT_DOMAINS = _parse_domain_list("GATE_MICROSOFT_DOMAINS",
                                       _env("GATE_MICROSOFT_DOMAINS", ""))
GOOGLE_DOMAINS = _parse_domain_list("GATE_GOOGLE_DOMAINS",
                                    _env("GATE_GOOGLE_DOMAINS", ""))
# Closed connector map: Dex connector_id -> provider. Never default a missing or unknown
# connector_id to Microsoft: an unset connector id leaves that provider unmapped and every
# session of it is refused (provider-unknown, 403).
DEX_CONNECTOR_MICROSOFT = _connector_id_env("GATE_DEX_CONNECTOR_MICROSOFT")
DEX_CONNECTOR_GOOGLE = _connector_id_env("GATE_DEX_CONNECTOR_GOOGLE")
if DEX_CONNECTOR_GOOGLE and DEX_CONNECTOR_GOOGLE == DEX_CONNECTOR_MICROSOFT:
    raise RuntimeError("GATE_DEX_CONNECTOR_GOOGLE must differ from GATE_DEX_CONNECTOR_MICROSOFT")
DEX_CONNECTOR_PROVIDERS = {}
if DEX_CONNECTOR_MICROSOFT:
    DEX_CONNECTOR_PROVIDERS[DEX_CONNECTOR_MICROSOFT] = "microsoft"
if DEX_CONNECTOR_GOOGLE:
    DEX_CONNECTOR_PROVIDERS[DEX_CONNECTOR_GOOGLE] = "google"
# true: a verified Google account of any domain gets a session (GATE_GOOGLE_DOMAINS is not
# consulted); what it may read is still each artifact's list.
GOOGLE_ANY_ACCOUNT = _bool_env("GATE_GOOGLE_ANY_ACCOUNT", False)


def _parse_admins(raw):
    """The canonical Google identities of a comma-separated GATE_ADMINS value; '' is empty."""
    out = set()
    for item in raw.split(",") if raw else ():
        address = parse_identity_address(item)          # no '#', so never a guest identity
        if address is None:
            raise RuntimeError(f"GATE_ADMINS must be a comma-separated list of emails, got {raw!r}")
        out.add("google:" + address)
    return frozenset(out)


# Google accounts that may read every u/ artifact (never past its expiry).
ADMINS = _parse_admins(_env("GATE_ADMINS", ""))
# true: a visitor without a session is sent to sign_in with the short address as the way back
# (short_path), for hosts whose route rewrites /<name> to the object path.
SHORT_URLS = _bool_env("GATE_SHORT_URLS", False)
# false: no access requests: /_gate/request|approve|deny are 404 and the deny page has no button.
REQUEST_ACCESS = _bool_env("GATE_REQUEST_ACCESS", True)
# The expiry container next to the gate (lifecycle.py). Empty: the panel cannot set a number of days.
LIFECYCLE_URL = _env("GATE_LIFECYCLE_URL", "")

def _load_hmac_key(b64, path):
    """Load the HMAC key from base64 env (HMAC_KEY_B64) or a file (HMAC_KEY_FILE).

    PR #9 review ( re-review), Warning 1: a corrupt secret must fail with a clear
    RuntimeError naming the source, not a raw traceback from b64decode/open. validate=True
    rejects payloads with stray characters (without it base64 silently DROPS invalid chars,
    which could turn a truncated/corrupted key into a shorter-but-valid one)."""
    if b64:
        try:
            # binascii.Error (raised by validate=True) subclasses ValueError
            key = base64.b64decode(b64, validate=True)
        except ValueError as e:
            raise RuntimeError(f"HMAC_KEY_B64 is not valid base64: {e}") from e
    else:
        try:
            with open(path, "rb") as f:
                key = f.read().strip()
        except OSError as e:
            raise RuntimeError(f"cannot read HMAC key file {path}: {e}") from e
    if len(key) < 32:
        raise RuntimeError("HMAC key must be at least 32 bytes")
    return key


_KEY = _load_hmac_key(HMAC_KEY, HMAC_KEY_FILE)

class MinioStateStore:
    """Gate state (ACLs, requests, rate limits) as JSON objects under STATE_PREFIX/."""

    def __init__(self, minio):
        self.minio = minio

    def get_json(self, rel):
        status, body = self.minio.get(f"{STATE_PREFIX}/{rel}")
        if status == 404:
            return None
        if status != 200:
            raise ConnectionError(f"state get {rel}: HTTP {status}")
        return json.loads(body)

    def put_json(self, rel, obj):
        status = self.minio.put(f"{STATE_PREFIX}/{rel}",
                                json.dumps(obj, separators=(",", ":")).encode(), "application/json")
        if status not in (200, 204):
            raise ConnectionError(f"state put {rel}: HTTP {status}")


# --------------------------------------------------------------------------------------------
# Tokens: signed (HMAC-SHA256, base64url payload . base64url signature). Used for approve/deny
# links (with exp) and CSRF tokens (with u/a/t binding). Never a secret itself: the key is.
#
# Domain separation : CSRF tokens and approve/deny action tokens are
# signed with DIFFERENT subkeys derived from the root key — HMAC(root, "artifact-gate/<purpose>/v1").
# One root key still lives in one secret, but a token can no longer cross purposes even if the
# `purp` field check were ever dropped: a token signed with the CSRF subkey fails signature
# verification against the action subkey and vice versa. The `purp` check is kept anyway
# (defense in depth). Callers keep passing the ROOT key; the subkey is derived inside.
# --------------------------------------------------------------------------------------------
def _derive_subkey(key, label):
    return hmac.new(key, label, hashlib.sha256).digest()


CSRF_SUBKEY_LABEL = b"artifact-gate/csrf/v1"
ACTION_SUBKEY_LABEL = b"artifact-gate/action/v1"


def _b64u(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_token(payload, key):
    body = _b64u(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    return f"{body}.{_b64u(hmac.new(key, body.encode(), hashlib.sha256).digest())}"


def verify_token(token, key):
    """Return the payload dict, or None when the signature (or the encoding) is invalid."""
    try:
        body, sig = token.split(".", 1)
        want = hmac.new(key, body.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(want, _unb64u(sig)):
            return None
        obj = json.loads(_unb64u(body))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def make_csrf(email, artifact, key, now):
    return sign_token({"v": 1, "purp": "csrf", "u": email, "a": artifact, "t": now,
                       "n": secrets.token_hex(8)}, _derive_subkey(key, CSRF_SUBKEY_LABEL))


def check_csrf(token, key, email, artifact, now, ttl=CSRF_TTL):
    # wrong-subkey signature fails first (domain separation); purp kept as defense in depth
    p = verify_token(token, _derive_subkey(key, CSRF_SUBKEY_LABEL))
    if not p or p.get("purp") != "csrf":
        return False
    if _ascii_fold(p.get("u") or "") != _ascii_fold(email or ""):
        return False
    if p.get("a") != artifact:
        return False
    t = p.get("t", 0)
    return 0 <= now - t <= ttl


def make_action_token(request_id, action, key, now):
    return sign_token({"v": 1, "purp": "action", "id": request_id, "act": action,
                       "exp": now + TOKEN_TTL}, _derive_subkey(key, ACTION_SUBKEY_LABEL))


def check_action_token(token, key, now):
    # wrong-subkey signature fails first (domain separation); purp kept as defense in depth
    p = verify_token(token, _derive_subkey(key, ACTION_SUBKEY_LABEL))
    if not p or p.get("purp") != "action" or p.get("act") not in ("approve", "deny"):
        return None
    if not isinstance(p.get("exp"), int) or p["exp"] <= now:
        return None
    return p


# --------------------------------------------------------------------------------------------
# Authorization decision (pure function: unit-tested in tests/test_gate.py)
# --------------------------------------------------------------------------------------------
def _parse_expires(value):
    """ISO date (end of that day, UTC) or ISO datetime; naive datetimes are read as UTC."""
    if not value or not isinstance(value, str):
        return None
    try:
        if len(value) == 10:
            d = datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return d.timestamp() + 86399
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


# Audience prefixes of an artifact root: u/<run>/ (people) and g/<slug>/<run>/ (a group).
_ROOT_SEGMENTS = {"u": 2, "g": 3}


# CONTRACT: artifacts.object-layout.v1
# CONTRACT: artifacts.acl.v1
def acl_key_for(key, pub_prefixes=PUB_PREFIXES):
    """The one ACL object that governs `key`, or None when no ACL can (the key is denied).

    The single derivation of an ACL key: read_acl, grant_access and decide() all call it, so
    the forwardAuth decision, the plugin authz answer and the approval write agree on it.

        u/<run>/<path>           -> u/<run>/.acl.json          (the artifact root)
        g/<slug>/<run>/<path>    -> g/<slug>/<run>/.acl.json   (the artifact root)
        pub/<run>/<path>         -> pub/<run>/.acl.json        (the artifact root)
        pub/<file>               -> pub/.acl.json              (a single-file pub artifact)
        anything else            -> None

    <path> is one or more segments: every file of an artifact, at any depth, answers to the
    root ACL, and an .acl.json below the root is never read. None covers a key with no object
    below an artifact root (`u/x`, `g/<slug>/x`, an empty <run> or <slug>), `acl/...`, `_gate/...`
    and every key outside the pub prefixes, `u/` and `g/`.

    The pub roots (shown for the default prefix `pub/`; every entry of GATE_PUB_PREFIXES ends
    in "/", a prefix without one has no root) follow how pub/ is published: the CLI writes a
    run directory, `pub/<run>/<file>`, the same shape as `u/<run>/`; the MCP writes one file
    directly under the prefix, `pub/<name>-<id>.<ext>`, whose only directory is the prefix
    itself. No publisher writes an ACL under pub/ (anonymous read by design, see decide()).
    One that exists anyway is honoured at its root, at every depth below it, like `u/` and
    `g/`: it closes its root to anonymous callers and narrows it for signed-in ones."""
    if not isinstance(key, str) or not key:
        return None
    for prefix in pub_prefixes:
        if key.startswith(prefix):
            if not prefix.endswith("/"):
                return None
            rest = key[len(prefix):].split("/")
            if len(rest) == 1:
                return prefix + ".acl.json" if rest[0] else None
            if not rest[0] or not "/".join(rest[1:]):
                return None
            return prefix + rest[0] + "/.acl.json"
    parts = key.split("/")
    n = _ROOT_SEGMENTS.get(parts[0])
    if n is None or len(parts) <= n or not all(parts[:n]) or not "/".join(parts[n:]):
        return None
    return "/".join(parts[:n]) + "/.acl.json"


# decide()'s reason for a pub/ key whose root has no ACL: pub/ is the anonymous-read prefix by
# design, so such a key is open to every caller. A signed-in caller gets this answer from
# decide(); an anonymous one from pub_auth_decision (or the plugin authz answer), and only while
# GATE_ANONYMOUS_PUB_ENABLED is true.
PUB_OPEN_REASON = "pub: no ACL (anonymous read by design)"


def _is_canonical_google_identity(value):
    """True when `value` is exactly the canonical Google form `google:<valid address>`."""
    if not isinstance(value, str) or not value.startswith("google:"):
        return False
    return canonical_google_identity(value[len("google:"):]) == value


def decide(user_email, user_groups, key, acl, now, pub_prefixes=PUB_PREFIXES,
           provider="microsoft"):
    """(allowed, reason). acl is the object at acl_key_for(key); None means it does not exist.

    provider is the authenticated provider (`microsoft` or `google`; the default keeps existing
    direct callers on the Microsoft rules). A Microsoft session matches bare owner/users entries
    and Entra group ids exactly as before, never a `google:` entry. A Google session (identity
    `google:<email>`) is allowed only by an exact full-string ASCII-fold match of that canonical
    entry in `users`, or as one of ADMINS on a u/ key; it is refused before ACL matching on any `pub/` key, any `g/<slug>/`
    artifact, an `owner` entry and anything that would rely on a groups claim."""
    if acl_key_for(key, pub_prefixes) is None:
        # no artifact root: no ACL can allow it, whatever objects exist (see acl_key_for)
        return False, "no-artifact-root: deny"
    if provider not in ("microsoft", "google"):
        return False, "unknown-provider"
    if refused_identity(user_email):
        return False, "identity-refused"
    if provider == "google":
        ident = _ascii_fold(user_email or "")
        if not _is_canonical_google_identity(ident):
            return False, "google-denied:not-listed"
        if key.startswith(pub_prefixes):
            return False, "google-denied:pub"
        if key.startswith("g/"):
            return False, "google-denied:group-artifact"
        admin = ident in ADMINS and key.startswith("u/")
        if acl is None:
            return (True, "admin") if admin else (False, "google-denied:not-listed")
        if not isinstance(acl, dict):
            return False, "bad-acl"
        exp = _parse_expires(acl.get("expires"))
        if exp is not None and now > exp:
            return False, "expired"
        if admin:
            return True, "admin"
        owner = acl.get("owner")
        if isinstance(owner, str) and ident == _ascii_fold(owner):
            return False, "google-denied:owner"
        users = [_ascii_fold(u) for u in (acl.get("users") or []) if isinstance(u, str)]
        if ident in users:
            return True, "user"
        if acl.get("groups"):
            # A Google session never consults a groups claim (no Google groups audience).
            return False, "google-denied:groups"
        return False, "google-denied:not-listed"
    if acl is None:
        if key.startswith(pub_prefixes):
            return True, PUB_OPEN_REASON
        return False, "no-acl: deny by default (no owner to ask)"
    if not isinstance(acl, dict):
        return False, "bad-acl"
    exp = _parse_expires(acl.get("expires"))
    if exp is not None and now > exp:
        return False, "expired"
    email = _ascii_fold(user_email or "")
    if email.startswith("google:"):
        return False, "not-listed"           # a Microsoft session is never a Google identity
    owner = acl.get("owner")
    if email and isinstance(owner, str) and email == _ascii_fold(owner):
        return True, "owner"
    if email:
        for u in (acl.get("users") or []):
            if not isinstance(u, str):
                continue
            folded = _ascii_fold(u)
            if folded.startswith("google:"):
                continue                     # Microsoft never matches a canonical Google entry
            if email == folded:
                return True, "user"
    acl_groups = {str(g).lower() for g in (acl.get("groups") or [])}
    if acl_groups:
        ug = {str(g).lower() for g in (user_groups or [])}
        if not ug:
            # Entra sent no groups claim: overage (>~200 groups) or the user has none. Deny and say
            # so loudly in the log (DESIGN/README: no Graph lookup in the PoC).
            return False, "groups-claim-empty (possible Entra overage)"
        if ug & acl_groups:
            return True, "group"
    return False, "not-listed"


def public_allows(key, acl, now):
    """True when anyone, signed in or not, may read `key`: a u/ artifact whose ACL says
    `"public": true` and has not expired. The caller checks that the object exists."""
    if not key.startswith("u/") or acl_key_for(key) is None:
        return False
    if not isinstance(acl, dict) or acl.get("public") is not True:
        return False
    exp = _parse_expires(acl.get("expires"))
    return exp is None or now <= exp


def short_path(key):
    """The short address of a u/ key: `u/N/index.html` is `/N`, any other `u/N/F` is `/N/F`.
    None for a key outside a u/ artifact."""
    if not key.startswith("u/") or acl_key_for(key) is None:
        return None
    name, rest = key[len("u/"):].split("/", 1)
    return "/" + urllib.parse.quote(name if rest == "index.html" else f"{name}/{rest}", safe="/")


def return_path(path):
    """Where a visitor who has to change session comes back to: the short address when
    GATE_SHORT_URLS is on and `path` has one, else `path` as requested."""
    if SHORT_URLS:
        key = key_from_path(path)
        short = short_path(key) if key is not None else None
        if short:
            return short
    return path


def proxy_url(action, path):
    """The login proxy's sign_in or sign_out page on PUBLIC_HOST, coming back to `path`."""
    return (f"https://{PUBLIC_HOST}/oauth2-artifacts/{action}?rd="
            + urllib.parse.quote(f"https://{PUBLIC_HOST}{path}", safe=""))


def artifact_root_path(artifact_path):
    """What an access grant for `artifact_path` covers, as a path: the directory of the ACL that
    governs it (acl_key_for), e.g. `/artifacts/u/<run>/` for any file of that artifact at any
    depth. None when no ACL can govern the path."""
    key = key_from_path(artifact_path)
    acl_key = acl_key_for(key) if key is not None else None
    if acl_key is None:
        return None
    return BUCKET_PATH + acl_key[:-len(".acl.json")]


def key_from_path(path, errors="replace"):
    """Object key if `path` is under the bucket's public path, else None.

    Delivered links (CLI/MCP, docs/plugins.md §5) embed the configured bucket name
    (path-style), so the gate must accept `/<bucket>/<key>` — never a hardcoded
    /artifacts/. With the default bucket this is /artifacts/<key>. errors="strict" raises
    UnicodeDecodeError for escapes that are not UTF-8, instead of reading them as U+FFFD."""
    if not path.startswith(BUCKET_PATH):
        return None
    return urllib.parse.unquote(path[len(BUCKET_PATH):], errors=errors)


def canonical_artifact_path(path):
    """`/<bucket>/<key>` with the key decoded once (key_from_path) and percent-encoded again in
    one fixed way, or None outside the bucket. Every spelling of one object key gives the same
    string (`…/index.html`, `…/%69ndex.html` and `…/%69%6edex.html` are one artifact), and
    key_from_path() of the result is that key again, never a second decode of it. Access
    requests are counted, recorded and shown under this name."""
    key = key_from_path(path)
    if key is None:
        return None
    return BUCKET_PATH + urllib.parse.quote(key, safe="/")


def _bad_key(key):
    """Keys the gate must never serve, on any route (forwardAuth and plugin authz share this):
    empty, directory listing, ACL files (at the root or nested), gate state, plugin storage,
    `_mcp/`, traversal segments, an empty segment or NUL."""
    if not key or key.endswith("/"):
        return True                                          # bucket root / dir listing: never
    if "//" in key or key.startswith("/") or "\x00" in key:
        return True                                          # empty segment or NUL: the store
                                                             # refuses both, never decided
    if key == ".acl.json" or key.endswith("/.acl.json"):
        return True                                          # ACLs are never served
    if key == STATE_PREFIX or key.startswith(STATE_PREFIX + "/"):
        return True                                          # gate state is never served
    if key == PLUGIN_PREFIX or key.startswith(PLUGIN_PREFIX + "/"):
        return True                                          # plugin storage is never served
    if key == MCP_PREFIX or key.startswith(MCP_PREFIX + "/"):
        return True                                          # MCP bookkeeping is never served
    if any(seg in (".", "..") for seg in key.split("/")):
        return True                                          # traversal attempts
    return False


# Query strings on a gate-signed upstream read: ALLOW-LIST. Any query key MinIO understands can
# turn a plain GetObject into another handler (sub-resources like ?acl/?tagging, ?lambdaArn= ->
# GetObjectLambdaHandler, response-* overrides, X-Amz-* presign params, ...), and a deny-list can
# never keep up with MinIO's router. No documented flow needs a query on an artifact read:
# delivered links (CLI, MCP) are bare paths and plugins (docs/plugins.md §5) receive the path, not
# a query. So the allowed set is EMPTY: any "?" in the forwarded URI, even an empty one, is
# refused with the same 404 as a never-served key. To allow a key later, add its exact raw form
# here; the parser below still refuses percent-escapes, duplicates and ';' in every key.
_ALLOWED_QUERY_KEYS = frozenset()
# The one exception: the opt-out of the default plugin view. The query string `raw=1`, exactly
# this text and nothing else (no other key next to it, no other value, no other spelling: one
# comparison of the whole query, never a parse), is signed and passed to the store, which
# ignores it (no S3 or MinIO handler reads a `raw` key); the read is served as the plain page.
# It is accepted whether or not a default view is set, so a plugin's link to the plain page
# keeps working in every rollout order and after the default view is turned off. That the store
# ignores it is a property of the store build: check it again when the store changes.
RAW_VIEW_QUERY = "raw=1"


def _allowed_query_pairs(raw_query):
    """[(k, v), ...] when every key of `raw_query` is in _ALLOWED_QUERY_KEYS, else None.

    Fail-closed parsing: keys are compared byte-for-byte as sent (no case folding, no
    percent-decoding: `%61cl`, `acl%00`, `%20acl`, `ACL` are all simply "not allowed"), a key may
    appear once, and ';' (a separator for some parsers) is refused outright. RAW_VIEW_QUERY is
    the one whole query string accepted besides."""
    if raw_query == "" or ";" in raw_query:
        return None
    if raw_query == RAW_VIEW_QUERY:
        return [("raw", "1")]
    pairs, seen = [], set()
    for part in raw_query.split("&"):
        k, sep, v = part.partition("=")
        if not k or "%" in k or "+" in k or k in seen or k not in _ALLOWED_QUERY_KEYS:
            return None
        seen.add(k)
        pairs.append((k, urllib.parse.unquote(v)))
    return pairs


def split_forwarded_uri(uri):
    """(path, query) of a forwarded request target (X-Forwarded-Uri), or None when it is refused.

    The decision (_authz_for) and the signature (upstream_auth_headers) both take the path from
    this one function, so they always read the same key. Accepted: origin-form only, i.e. one
    leading "/" and nothing but printable ASCII without "#". Everything else could be read two
    ways and is refused before any identity call: a fragment ("/pub/x#y" was decided as pub/x and
    signed as pub/x#y), a scheme or an authority ("http://h/..." and "//h/..." put the host
    into the path one parser sees), spaces, control characters (urlsplit drops tab, CR and LF;
    a plain split keeps them) and non-ASCII bytes (a proxy sends them percent-encoded).
    `query` is None when there is no "?", else the raw text after it ("" for a bare "?")."""
    if not isinstance(uri, str) or not uri.startswith("/") or uri.startswith("//"):
        return None
    if "#" in uri or any(not "!" <= ch <= "~" for ch in uri):
        return None
    path, qmark, query = uri.partition("?")
    return path, (query if qmark else None)


def upstream_auth_headers(method, host, uri, access_key, secret_key, amzdate=None):
    """SigV4 headers for the proxy's upstream request to MinIO, returned on a forwardAuth ALLOW.

    The artifact bucket has no anonymous read policy outside pub/ (and none at all on a host
    with anonymous pub/ disabled), so after the gate allows a read the reverse proxy forwards it
    to MinIO carrying these headers (Traefik forwardAuth `authResponseHeaders`, Caddy
    `forward_auth copy_headers`). They are signed with the dedicated read-signing S3 user
    (GATE_READ_ACCESS_KEY) and bind the method, the Host MinIO will see (the proxy passes the
    visitor's Host through), the exact path and the exact query sent; they never reach the
    visitor. Returns None (the read is refused) when split_forwarded_uri refuses the URI or it
    carries any query that is not on the allow-list (_ALLOWED_QUERY_KEYS, empty today: any "?"
    is refused)."""
    target = split_forwarded_uri(uri)
    if target is None:
        return None
    path, raw_query = target
    pairs = []
    if raw_query is not None:
        pairs = _allowed_query_pairs(raw_query)
        if pairs is None:
            return None
    h = sigv4_headers(method, host, urllib.parse.unquote(path), pairs, None, b"",
                      access_key, secret_key, region=S3_REGION, amzdate=amzdate)
    return {"Authorization": h["Authorization"], "X-Amz-Date": h["x-amz-date"],
            "X-Amz-Content-Sha256": h["x-amz-content-sha256"]}


def allowed_read_headers(method, host, uri):
    """The headers of a forwardAuth ALLOW: the signature of the upstream read, or none with
    GATE_UPSTREAM_SIGNING off. None refuses the read, on the same URIs either way."""
    signed = upstream_auth_headers(method, host, uri, READ_ACCESS_KEY or "",
                                   READ_SECRET_KEY or "")
    if signed is None or UPSTREAM_SIGNING:
        return signed
    return {}


# Request headers the visitor must never send on a forwarded read: MinIO acts on x-amz-* and
# x-minio-* request headers (SSE-C, checksum mode, snowball extract, ...) even when they are not
# part of the gate's SignedHeaders, so a client header would ride next to the gate's signature.
_REFUSED_HEADER_PREFIXES = ("x-amz-", "x-minio-")


def refused_client_headers(headers):
    """Names of the visitor's headers that a forwarded read must not carry (lowercased)."""
    return sorted({k.lower() for k in headers.keys()
                   if k.lower().startswith(_REFUSED_HEADER_PREFIXES)})


# --------------------------------------------------------------------------------------------
# Anonymous pub/ reads: GET /_gate/pub-auth (decision listener only; see the module docstring)
# --------------------------------------------------------------------------------------------
# What a pub/ key may not contain after its one decode, on the anonymous path: a second encoding
# (`%`), a dot-dot anywhere, an empty segment, a backslash, a path parameter (`;`), a fragment or
# query marker, and every control character (C0, DEL, C1). Each is a way for the key the gate
# decides and the key the store serves to differ; the signature binds them anyway, this refuses
# them before any store read.
_PUB_REFUSED_SUBSTRINGS = ("..", "//", "\\", ";", "%", "#", "?")


def pub_key_refused(key):
    """True when an anonymous pub/ read of `key` (already decoded once) is refused on its
    characters alone (the list above)."""
    if any(s in key for s in _PUB_REFUSED_SUBSTRINGS):
        return True
    return any(ord(c) < 0x20 or 0x7f <= ord(c) <= 0x9f for c in key)


def pub_auth_decision(method, uri, minio, now, header_names=(), enabled=None):
    """(allowed, key, reason) of one anonymous read, as /_gate/pub-auth decides it.

    Allowed only while anonymous pub/ is enabled (GATE_ANONYMOUS_PUB_ENABLED, or `enabled`),
    for a GET or HEAD of /<bucket>/<pub prefix>... with no query (or exactly RAW_VIEW_QUERY,
    the plain-page opt-out of the default plugin view) and no client x-amz-*/x-minio-*
    header (header_names), whose key, decoded once, is a key the gate serves (_bad_key) and
    passes pub_key_refused, whose pub root (acl_key_for) holds NO ACL object, and whose object
    exists. Nothing else is asked: no identity (a session cookie changes nothing here; the
    signed-in decision is /_gate/auth), no second decode. A store that cannot be read refuses
    (fail closed). `key` is the decided key (None when the URI was refused before one was
    read); `reason` is for the log only: the caller answers every refusal the same way."""
    if not (ANONYMOUS_PUB_ENABLED if enabled is None else enabled):
        return False, None, "anonymous pub/ disabled"
    if method not in ("GET", "HEAD"):
        return False, None, "method"
    if any(str(h).lower().startswith(_REFUSED_HEADER_PREFIXES) for h in header_names):
        return False, None, "client S3 header"
    target = split_forwarded_uri(uri)
    if target is None or (target[1] is not None and target[1] != RAW_VIEW_QUERY):
        return False, None, "malformed URI or a query"
    path = target[0]
    if not path.startswith(BUCKET_PATH):
        return False, None, "outside the bucket"
    try:
        # the same one decode as key_from_path, but bytes that are not UTF-8 are refused
        # instead of replaced (the store would read them differently)
        key = urllib.parse.unquote(path[len(BUCKET_PATH):], errors="strict")
    except UnicodeDecodeError:
        return False, None, "not UTF-8"
    if not key.startswith(PUB_PREFIXES):
        return False, key, "not pub/"
    if _bad_key(key) or pub_key_refused(key):
        return False, key, "never served"
    if acl_key_for(key) is None:
        return False, key, "no pub root"
    acl, err = read_acl(minio, key, now)
    if err:
        # unreadable, or an ACL object that is not JSON (one exists): refuse
        return False, key, f"acl unreadable ({err})"
    if acl is not None:
        return False, key, "acl present"
    try:
        exists = minio.head(key) == 200
    except ConnectionError:
        exists = False
    if not exists:
        return False, key, "object missing"
    return True, key, "pub: anonymous, no ACL"


# --------------------------------------------------------------------------------------------
# Default plugin view (docs/plugins.md §6): with GATE_DEFAULT_VIEW_PREFIX set, a signed-in
# visitor's top-level navigation to an HTML artifact they may read opens that plugin's page for
# the artifact (e.g. the canvas, which shows the artifact in a sandboxed iframe) instead of the
# bare file. Decided after the read was allowed, never instead of it.
# --------------------------------------------------------------------------------------------
_HTML_SUFFIXES = (".html", ".htm")
_DEFAULT_VIEW_ROOTS = ("u/", "g/")


def _single_header(headers, name):
    """The value of a header the request carries exactly once (spaces around it removed), else
    None (absent or repeated)."""
    values = headers.get_all(name) if headers is not None else None
    if not values or len(values) != 1:
        return None
    return values[0].strip()


def is_top_level_navigation(headers):
    """True for a browser's top-level navigation: exactly one `Sec-Fetch-Dest: document` and
    exactly one `Sec-Fetch-Mode: navigate`. An iframe (`Sec-Fetch-Dest: iframe`), an embed, a
    subresource, a fetch, and a client that sends no Sec-Fetch-* header at all (curl, scripts)
    are not."""
    return (_single_header(headers, "Sec-Fetch-Dest") == "document"
            and _single_header(headers, "Sec-Fetch-Mode") == "navigate")


def default_view_location(method, uri, key, headers, prefix=None):
    """The redirect to the default plugin view for one ALLOWED read, or None to serve it as is.

    The caller asks only after the read was allowed: /_gate/auth after decide() allowed it and
    the object exists, /_gate/pub-auth after its anonymous decision allowed it, and then only
    for a visitor with a valid session. A refused read never gets here, so its answer is the one
    it gets with no default view, and the redirect tells nobody that an artifact exists unless
    they may read it. A redirect needs all of:
      - a default view (GATE_DEFAULT_VIEW_PREFIX, or `prefix`);
      - method GET (HEAD and every other method: unchanged);
      - a forwarded URI with no query (RAW_VIEW_QUERY, `?raw=1`, is the opt-out: the read is
        served as the plain page; any other query is refused as before);
      - a key, decoded once (and valid UTF-8), under u/, g/ or a pub prefix, inside an artifact
        root, never a key the gate does not serve, whose last segment ends in .html or .htm (any
        case);
      - a top-level navigation (is_top_level_navigation);
      - the request's host (X-Forwarded-Host, else Host) is PUBLIC_HOST: never a redirect that
        moves the visitor to another host.
    The Location is absolute, because Traefik's forwardAuth resolves a relative one against the
    gate's own address. It is built from configuration and the decided key only:
    <GATE_PUBLIC_SCHEME>://<PUBLIC_HOST><prefix><bucket>/<key>, the key percent-encoded once
    with only '/' kept (as canonical_artifact_path), so the plugin's single decode gives the
    decided key back. Nothing else from the request (its host, its raw path, a query) is
    written into it, so it can only ever point at this host's plugin page for this artifact."""
    prefix = DEFAULT_VIEW_PREFIX if prefix is None else prefix
    if not prefix or method != "GET":
        return None
    target = split_forwarded_uri(uri)
    if target is None or target[1] is not None:
        return None
    path = target[0]
    if not path.startswith(BUCKET_PATH):
        return None
    try:
        decoded = urllib.parse.unquote(path[len(BUCKET_PATH):], errors="strict")
    except UnicodeDecodeError:
        return None
    if decoded != key or _bad_key(key) or acl_key_for(key) is None:
        return None
    if not key.startswith(_DEFAULT_VIEW_ROOTS + PUB_PREFIXES):
        return None
    if not key.rsplit("/", 1)[-1].lower().endswith(_HTML_SUFFIXES):
        return None
    if not is_top_level_navigation(headers):
        return None
    host = (headers.get("X-Forwarded-Host") or headers.get("Host") or "").split(",")[0]
    if host.strip().lower() != PUBLIC_HOST.lower():
        return None
    loc = (f"{PUBLIC_SCHEME}://{PUBLIC_HOST}{prefix}{BUCKET_PATH[1:]}"
           f"{urllib.parse.quote(key, safe='/')}")
    if any(not "!" <= ch <= "~" for ch in loc):
        return None                                   # unreachable: quote() leaves none
    return loc


def admin_mode_name(method, uri, key, headers):
    """Only top-level visits to an artifact index; never embeds, files or ?raw=1.
    The caller checks both the read decision and the administrator's session."""
    if method != "GET":
        return None
    target = split_forwarded_uri(uri)
    if target is None or target[1] is not None:
        return None
    path = target[0]
    if not path.startswith(BUCKET_PATH):
        return None
    try:
        decoded = urllib.parse.unquote(path[len(BUCKET_PATH):], errors="strict")
    except UnicodeDecodeError:
        return None
    if decoded != key or not key.startswith("u/") or not key.endswith("/index.html"):
        return None
    name = key[len("u/"):-len("/index.html")]
    if "/" in name or not panel.NAME_RE.fullmatch(name) or name in panel.RESERVED:
        return None
    if not is_top_level_navigation(headers):
        return None
    host = (headers.get("X-Forwarded-Host") or headers.get("Host") or "").split(",")[0]
    if host.strip().lower() != PUBLIC_HOST.lower():
        return None
    return name


# Health of the default view's plugin (docs/plugins.md §6). Times in seconds.
DEFAULT_VIEW_HEALTH_TTL = 5.0        # the refresher probes this often
DEFAULT_VIEW_HEALTH_DEADLINE = 1.0   # total time one probe may take, connect to status line
DEFAULT_VIEW_HEALTH_MAX_AGE = 15.0   # a result older than this is unknown (the plain page)
DEFAULT_VIEW_HEALTH_MAX_WORKERS = 4  # probe I/O threads alive at once; above it: down
# How long the default view waits for the login proxy on /_gate/pub-auth (_signed_in): shorter
# than a decision's 10 s, because the read it would redirect needs no session at all.
SIGNED_IN_TIMEOUT = 2


class DefaultViewHealth:
    """Whether the default view's plugin answers its health check, kept fresh by one background
    thread so that no request ever waits for it.

    start() runs ONE daemon refresher thread (main() starts it when a default view is set; a
    second call does nothing). It probes at once, then every `ttl` seconds, for as long as the
    gate runs, whatever the traffic. A pass that raises is recorded as down and the loop goes
    on. available() is a plain read of the last result: True only when it was up and is younger
    than `max_age`. So the answer is False (unknown: the plain page) only in the first moments
    after start, and again if the refresher stopped (max_age is the guard against a dead or
    stuck refresher).

    One probe (probe_once) is `GET <path>` to http://<host>:<port>, all three from
    configuration (GATE_DEFAULT_VIEW_HEALTH_URL), nothing from a request: no Cookie,
    Authorization, X-Forwarded-* or other visitor header, only Host, Accept-Encoding and a fixed
    User-Agent. http.client follows no redirect and uses no proxy from the environment, so a
    3xx is simply not a 2xx. Only the status line and headers are read; the body never is, and
    is never logged. 2xx is up; any other status, any exception, and no status within `deadline`
    seconds IN TOTAL are down: the request runs in a worker thread joined for `deadline`, then
    its socket is shut down (or the worker drops it, if it connects later), so a server that
    drips one byte at a time cannot hold it longer. At most `max_workers` worker threads are
    alive at once; above that a probe is down without a request. The first result and every
    change of state are logged (up or down, with the status code or the exception class);
    nothing else is.

    This proves the plugin is reachable, not that it is authentic: a service that answers 2xx
    there is trusted exactly as much as with no health check."""

    def __init__(self, host, port, path, ttl=None, deadline=None, max_age=None,
                 max_workers=None, clock=time.monotonic):
        self._host, self._port, self._path = host, port, path
        self._ttl = DEFAULT_VIEW_HEALTH_TTL if ttl is None else ttl
        self._deadline = DEFAULT_VIEW_HEALTH_DEADLINE if deadline is None else deadline
        self._max_age = DEFAULT_VIEW_HEALTH_MAX_AGE if max_age is None else max_age
        self._max_workers = DEFAULT_VIEW_HEALTH_MAX_WORKERS if max_workers is None else max_workers
        self._clock = clock
        self._lock = threading.Lock()
        self._state = None          # (up, clock() when the probe that found it started)
        self._workers = 0
        self._refresher = None
        self._stop = threading.Event()
        self.probes = 0             # probes started (for tests and debugging)
        self.results = 0            # results recorded

    def target(self):
        return f"http://{self._host}:{self._port}{self._path}"

    def state(self):
        """The last result as (up, age in seconds), or None before the first one."""
        st = self._state
        return None if st is None else (st[0], self._clock() - st[1])

    def available(self):
        st = self._state
        return bool(st is not None and st[0] and self._clock() - st[1] < self._max_age)

    def start(self):
        """Start the refresher thread (once)."""
        with self._lock:
            if self._refresher is not None:
                return
            self._refresher = threading.Thread(target=self._refresh_loop,
                                               name="default-view-health-refresh", daemon=True)
        self._refresher.start()

    def stop(self):
        """Stop the refresher after its current pass (tests; the gate never stops it)."""
        self._stop.set()

    def _refresh_loop(self):
        while True:
            self.refresh_once()
            if self._stop.wait(self._ttl):
                return

    def refresh_once(self):
        """One probe, recorded. Never raises."""
        started = self._clock()
        try:
            up, why = self.probe_once()
        except Exception as e:  # noqa: BLE001 - the refresher must outlive any failure
            up, why = False, type(e).__name__
        self._record(started, up, why)

    def probe_once(self):
        """(up, why) of one health request; see the class docstring."""
        with self._lock:
            if self._workers >= self._max_workers:
                return False, "earlier probes still running"
            self._workers += 1
            self.probes += 1
        box, abandoned = {}, threading.Event()
        conn = http.client.HTTPConnection(self._host, self._port, timeout=self._deadline)

        def work():
            try:
                conn.connect()
                if abandoned.is_set():
                    return                                  # connected after the deadline
                conn.request("GET", self._path, headers={"User-Agent": "artifact-gate"})
                box["status"] = conn.getresponse().status   # the body is never read
            except Exception as e:  # noqa: BLE001 - every failure means down
                box["error"] = type(e).__name__
            finally:
                conn.close()
                self._worker_done()

        worker = threading.Thread(target=work, name="default-view-health-io", daemon=True)
        try:
            worker.start()
        except RuntimeError as e:                           # no thread to spare: down
            self._worker_done()
            return False, type(e).__name__
        worker.join(self._deadline)
        if worker.is_alive():
            abandoned.set()
            sock = getattr(conn, "sock", None)
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
            return False, f"no answer within {self._deadline:g} s"
        if "status" in box:
            return 200 <= box["status"] < 300, f"HTTP {box['status']}"
        return False, box.get("error", "error")

    def _worker_done(self):
        with self._lock:
            self._workers -= 1

    def _record(self, started, up, why):
        with self._lock:
            before = self._state
            self._state = (up, started)
            self.results += 1
        if before is None or before[0] != up:
            (LOG.info if up else LOG.warning)("default view target %s %s (%s)", self.target(),
                                              "up" if up else "down", why)


DEFAULT_VIEW_HEALTH = (DefaultViewHealth(*DEFAULT_VIEW_HEALTH_TARGET)
                       if DEFAULT_VIEW_HEALTH_TARGET else None)


def default_view_available():
    """True when the default view's plugin answered its last health check, recently (see
    DefaultViewHealth); False when there is no default view, while it is down and while
    unknown. A read of the refresher's last result: it never waits and sends nothing."""
    health = DEFAULT_VIEW_HEALTH
    return health is not None and health.available()


# The one `reason` a denied visitor is told (docs/plugins.md §1), whatever decide() said:
# `not-listed`, `no-acl: ...`, `bad-acl` and `groups-claim-empty ...` would tell a stranger
# whether a directory has an ACL and what kind. The detailed reason stays in the gate's log.
DENIED_REASON = "denied"


def plugin_authz_decision(email, groups, key, acl, now, head_status, tags=None, last_modified=None,
                          name=None, provider="microsoft"):
    """The /_gate/plugin/authz answer; see plugin_authz_decision_detail."""
    return plugin_authz_decision_detail(email, groups, key, acl, now, head_status, tags,
                                        last_modified, name, provider=provider)[0]


def plugin_authz_decision_detail(email, groups, key, acl, now, head_status, tags=None,
                                 last_modified=None, name=None, provider="microsoft"):
    """(answer, detail): the /_gate/plugin/authz answer (docs/plugins.md §1) and the reason
    decide() gave, for the log. Built from the SAME decide() the
    forwardAuth path uses — plugins must never re-implement the decision. `email` is the
    authenticated canonical identity (`google:<email>` for a Google session) or empty for
    anonymous (the caller has already checked for a public artifact, or pub/ +
    GATE_ANONYMOUS_PUB_ENABLED); `provider` is
    the authenticated provider passed through to decide(). `tags` is the object's tag set (ttl)
    and `last_modified` a unix timestamp: together they give the ILM expiry when the ACL has no
    `expires`, so plugins can delete their data when the artifact dies.
    `name` is the visitor's display name (display only; falls back to the identity).

    No existence leak: `expired` and `object-missing` (and the artifact's expiry/ttl) are told
    ONLY to a visitor who would otherwise be allowed. Anyone else gets DENIED_REASON, the same
    answer for a live artifact, an expired one, a missing one and a directory with or without
    an ACL — a plugin answering 410 vs 403 on that reason must not reveal to a stranger that an
    artifact exists or has expired.
    """
    anonymous = not email
    allowed, reason = decide(email, groups, key, acl, now, provider=provider)
    if not allowed and head_status == 200 and public_allows(key, acl, now):
        allowed, reason = True, "public"
    detail = reason
    if not allowed and reason == "expired":
        live_acl = {k: v for k, v in acl.items() if k != "expires"}
        would, live_reason = decide(email, groups, key, live_acl, now, provider=provider)
        if not would:
            reason = live_reason
            detail = f"expired ({live_reason})"
    if allowed and head_status != 200:
        # same no-existence-leak rule as forwardAuth: "allowed but not there" answers as denied
        allowed, reason = False, "object-missing"
        detail = reason
    if allowed and anonymous and reason != "public":
        reason = "pub: anonymous (anonymous-pub enabled)"
    if not allowed and reason not in ("expired", "object-missing"):
        reason = DENIED_REASON
    expires = None
    if isinstance(acl, dict) and acl.get("expires"):
        exp_ts = _parse_expires(acl.get("expires"))
        if exp_ts is not None:
            expires = datetime.fromtimestamp(exp_ts, timezone.utc).isoformat()
    ttl = None
    if tags:
        try:
            ttl = int(tags.get("ttl"))
        except (TypeError, ValueError):
            ttl = None
    if expires is None and ttl is not None and last_modified is not None:
        expires = datetime.fromtimestamp(last_modified + ttl * 86400, timezone.utc).isoformat()
    if not allowed and reason not in ("expired", "object-missing"):
        # a denied stranger learns nothing about the artifact's life either
        expires, ttl = None, None
    return ({"allowed": allowed, "reason": reason,
             "user": {"id": email or None, "name": (name or email) if email else "anonymous",
                      "anonymous": anonymous},
             "artifact": {"key": key, "expires": expires, "ttl": ttl}}, detail)


_NAME_MAX = 128
# base64url segment of a JWT (unpadded or padded); anything else is not a parseable token.
_B64URL_SEGMENT_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}", re.ASCII)


def _id_token_claims(auth_header):
    """The payload claims dict of the `Authorization: Bearer <id_token>` header, or None when the
    header is missing, not a bearer token with three dot segments, or the payload is not a JSON
    object. Only the payload is decoded (the transport is the trusted proxy's 202 answer); the
    raw token is never logged."""
    parts = (auth_header or "").split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1]
    if token.count(".") != 2:
        return None
    _header, payload, _sig = token.split(".")
    if not _B64URL_SEGMENT_RE.fullmatch(payload or ""):
        return None
    try:
        claims = json.loads(_unb64u(payload))
    except (ValueError, TypeError):
        return None
    return claims if isinstance(claims, dict) else None


def display_name_from_auth_headers(hdrs, email, provider=None):
    """Display name for plugins (docs/plugins.md §1 `user.name`), from the `name` claim of the
    id_token that oauth2-proxy returns in the Authorization header of its /auth answer
    (--set-authorization-header=true). DISPLAY ONLY: identity and every ACL decision stay on the
    proxy's verified identity. With `provider` given (every production caller), the token is
    used only when its `email` matches the session's verified email for that provider (ASCII
    folded; for a Google session `email` is the canonical `google:<email>` identity) AND its
    `federated_claims.connector_id` maps through the configured connector map to that provider.
    Otherwise, or when there is no usable name, the session identity is the name. `provider`
    None keeps the legacy email/UPN equality match for direct unit callers."""
    claims = _id_token_claims(hdrs.get("Authorization") if hasattr(hdrs, "get") else "")
    if claims is None:
        return email
    if provider is None:
        owners = {_ascii_fold(str(claims.get(c) or ""))
                  for c in ("email", "preferred_username", "upn")}
        if _ascii_fold(email or "") not in owners:
            return email
    else:
        if provider not in ("microsoft", "google"):
            return email
        token_email = claims.get("email")
        if not isinstance(token_email, str):
            return email
        if provider == "google":
            if canonical_google_identity(token_email) != _ascii_fold(email or ""):
                return email
        else:
            addr = parse_identity_address(token_email)
            if addr is None or addr != _ascii_fold(email or ""):
                return email
        fc = claims.get("federated_claims")
        connector_id = fc.get("connector_id") if isinstance(fc, dict) else None
        if not isinstance(connector_id, str) or DEX_CONNECTOR_PROVIDERS.get(connector_id) != provider:
            return email
    raw = claims.get("name")
    if not isinstance(raw, str):
        return email
    clean = " ".join("".join(ch for ch in raw if ch.isprintable()).split())[:_NAME_MAX].strip()
    return clean or email


# A directory guest's UPN carries `#EXT#` (`alice_example.org#EXT#@tenant.example`). The gate
# refuses such an identity on every endpoint, whatever the ACLs say. Defence in depth only: the
# identity the gate sees is the proxy's email claim, which for a guest is usually the guest's
# own address, so the login proxy's domain or group restriction stays the control.
_REFUSED_IDENTITY_MARKERS = ("#ext#",)


def refused_identity(email):
    """True when the gate must refuse this identity even with a valid session."""
    e = _ascii_fold(email or "") if isinstance(email, str) else ""
    return any(m in e for m in _REFUSED_IDENTITY_MARKERS)


def _derive_session_identity(hdrs):
    """(identity, provider, reason) from the trusted oauth2-proxy /auth 202 response headers.

    provider is `microsoft` or `google` from the closed connector map; identity is the bare
    ASCII-lowercased email for Microsoft and `google:<ascii-lowercased-email>` for Google.
    reason is None on success, else one of the refusal reason codes. Fails closed on every
    missing, unknown, mismatched, unverified or malformed value."""
    raw_email = hdrs.get("X-Auth-Request-Email")
    if not raw_email:
        return None, None, "email-missing"
    claims = _id_token_claims(hdrs.get("Authorization"))
    if claims is None:
        return None, None, "provider-missing"
    fc = claims.get("federated_claims")
    connector_id = fc.get("connector_id") if isinstance(fc, dict) else None
    if not isinstance(connector_id, str) or not connector_id:
        return None, None, "provider-missing"
    provider = DEX_CONNECTOR_PROVIDERS.get(connector_id)
    if provider not in ("microsoft", "google"):
        return None, None, "provider-unknown"
    token_email = claims.get("email")
    if (not isinstance(token_email, str) or not isinstance(raw_email, str)
            or _ascii_fold(token_email) != _ascii_fold(raw_email)):
        return None, provider, "token-email-mismatch"
    if not raw_email.isascii() or not token_email.isascii():
        return None, provider, "identity-malformed"
    if claims.get("email_verified") is not True:
        return None, provider, "email-unverified"
    if refused_identity(raw_email):
        return None, provider, "identity-malformed"
    addr = parse_identity_address(raw_email)
    if addr is None:
        return None, provider, "identity-malformed"
    domains = GOOGLE_DOMAINS if provider == "google" else MICROSOFT_DOMAINS
    any_account = provider == "google" and GOOGLE_ANY_ACCOUNT
    if not any_account and addr.rsplit("@", 1)[1] not in domains:
        return None, provider, "domain-not-allowed"
    if provider == "google":
        identity = canonical_google_identity(addr)
        if identity is None:
            return None, provider, "identity-malformed"
    else:
        identity = addr
    return identity, provider, None


def _log_identity_refusal(reason, provider, raw_email):
    """One log line per refused session: reason code, provider and (when verified/usable) the
    canonical identity; never a token, cookie or secret."""
    provider_txt = provider if provider in ("microsoft", "google") else "unknown"
    if reason == "identity-malformed" and refused_identity(raw_email):
        LOG.warning("identity refused (guest account) reason=%s provider=%s user=%s",
                    reason, provider_txt, _ascii_fold(raw_email))
        return
    user = "-"
    if provider in ("microsoft", "google") and isinstance(raw_email, str) and raw_email.isascii():
        addr = parse_identity_address(raw_email)
        if addr is not None and reason == "domain-not-allowed":
            user = canonical_google_identity(addr) if provider == "google" else addr
    LOG.warning("identity refused reason=%s provider=%s user=%s", reason, provider_txt, user)


class RateLimiter:
    """Request-access limit over a sliding window: at most max_n requests per window.

    Per (user, artifact) by default: `allow(email, artifact_path, now)`. The artifact is its
    decoded object key (canonical_artifact_path), never the path as the client spelled it, so
    `…/index.html` and `…/%69ndex.html` count against one limit. With per_requester=True, per
    user across every artifact: `allow(email, None, now)`.

    State: one JSON object per bucket (rl/ per user and artifact, rq/ per user); last-write-wins
    (acceptable for the PoC; a race can at most let one extra request through)."""

    def __init__(self, store, max_n=RATE_LIMIT_MAX, window=RATE_LIMIT_WINDOW, per_requester=False):
        self.store, self.max_n, self.window = store, max_n, window
        self.per_requester = per_requester

    def _key(self, email, artifact):
        if self.per_requester:
            return "rq/" + hashlib.sha256(email.encode()).hexdigest() + ".json"
        ident = canonical_artifact_path(artifact) or artifact
        return "rl/" + hashlib.sha256(f"{email}\n{ident}".encode()).hexdigest() + ".json"

    def allow(self, email, artifact, now):
        k = self._key(email, artifact)
        try:
            rec = self.store.get_json(k) or {"ts": []}
        except (ConnectionError, ValueError):
            # corrupt/unreadable state: treat as empty (rate limiting is an abuse control, not an
            # authz control; failing open here cannot grant access to an artifact).
            rec = {"ts": []}
        ts = [t for t in rec.get("ts", []) if isinstance(t, int) and now - t < self.window]
        if len(ts) >= self.max_n:
            return False
        ts.append(now)
        self.store.put_json(k, {"ts": ts})
        return True


class RequestStore:
    """Access requests as _gate/req/<id>.json. status: pending -> approve|deny (single-use).

    A request names its artifact by the decoded object key (canonical_artifact_path): every
    spelling of one file is one artifact in the record, in the owner's message and in the grant.

    Per owner, _gate/owner/<sha256(owner)>.json lists the pending requests that owner was sent
    ([id, created]): reserve_owner_slot admits one more only while fewer than max_pending are
    listed, release_owner_slot drops one once it is decided or could not be sent, and an entry
    older than the approve/deny links (link_ttl) is dropped when read, since its links no
    longer work. Last-write-wins between gate processes, like RateLimiter."""

    def __init__(self, store, max_pending=OWNER_PENDING_MAX, link_ttl=TOKEN_TTL):
        self.store, self.max_pending, self.link_ttl = store, max_pending, link_ttl
        self._owner_lock = threading.Lock()

    def create(self, requester, artifact, owner, now, provider="microsoft"):
        rid = secrets.token_hex(16)
        self.store.put_json(f"req/{rid}.json", {"id": rid, "requester": requester,
                                                "artifact": canonical_artifact_path(artifact)
                                                or artifact,
                                                "owner": owner, "created": now,
                                                "status": "pending",
                                                "provider": provider})
        return rid

    @staticmethod
    def _owner_rel(owner):
        return "owner/" + hashlib.sha256((owner or "").lower().encode()).hexdigest() + ".json"

    def _owner_pending(self, owner, now):
        """[[id, created], ...] of the requests `owner` was sent whose links still work. State
        that cannot be read or is malformed reads as none (an abuse control, like
        RateLimiter: it never decides who can read what)."""
        try:
            rec = self.store.get_json(self._owner_rel(owner))
        except (ConnectionError, ValueError):
            rec = None
        items = rec.get("pending") if isinstance(rec, dict) else None
        return [[i[0], i[1]] for i in (items if isinstance(items, list) else ())
                if isinstance(i, list) and len(i) == 2 and isinstance(i[0], str)
                and isinstance(i[1], int) and now - i[1] < self.link_ttl]

    def reserve_owner_slot(self, owner, rid, now):
        """True when request `rid` may be sent to `owner` (fewer than max_pending of their
        requests are open) and is now listed; False at the cap. Raises ConnectionError when
        the list cannot be written (then nothing is sent either)."""
        with self._owner_lock:
            pending = self._owner_pending(owner, now)
            if len(pending) >= self.max_pending:
                return False
            self.store.put_json(self._owner_rel(owner), {"pending": pending + [[rid, now]]})
            return True

    def release_owner_slot(self, owner, rid, now):
        """Drop request `rid` from `owner`'s open requests (decided, or never sent). Raises
        ConnectionError when the list cannot be written; the entry then goes when its links
        expire."""
        with self._owner_lock:
            pending = self._owner_pending(owner, now)
            kept = [p for p in pending if p[0] != rid]
            if len(kept) != len(pending):
                self.store.put_json(self._owner_rel(owner), {"pending": kept})

    def get(self, rid, strict=False):
        """The record, or None when the id is malformed, the record is missing or not JSON.
        A store that cannot be read is None too, unless strict: then the ConnectionError is
        raised, since an unreadable record is not a missing or decided one."""
        if not rid or not all(c in "0123456789abcdef" for c in rid) or len(rid) > 64:
            return None
        try:
            return self.store.get_json(f"req/{rid}.json")
        except ConnectionError:
            if strict:
                raise
            return None
        except ValueError:
            return None

    def mark(self, rid, status, now):
        """Transition pending -> approve|deny. Returns the record ONLY when this call performed
        the transition; None when missing or already decided. Raises ConnectionError when the
        record cannot be read or written (never "already decided" for a store error). An
        approval calls it only after the grant succeeded (_handle_action). Single-use without a
        CAS primitive: two concurrent POSTs that both read `pending` can both act (grant is
        idempotent; the requester could get a duplicate DM) — acceptable for the PoC, see
        README residual risks."""
        rec = self.get(rid, strict=True)
        if rec is None or rec.get("status") != "pending":
            return None
        rec["status"], rec["updated"] = status, now
        self.store.put_json(f"req/{rid}.json", rec)
        return rec


# --------------------------------------------------------------------------------------------
# Notifier: small interface so email (Workspace) can replace Slack DMs later.
# --------------------------------------------------------------------------------------------
class SlackNotifier:
    """DM the artifact owner / requester through a Slack bot. `send` never raises and never
    logs the token: it returns (ok, detail) where detail is the Slack API error or status."""

    def __init__(self, bot_token):
        self.token = bot_token

    def _api(self, method, fields):
        data = urllib.parse.urlencode(fields).encode()
        req = urllib.request.Request(f"https://slack.com/api/{method}", data=data,
                                     headers={"Authorization": f"Bearer {self.token}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {}
        except OSError as e:
            return 0, {"error": type(e).__name__}

    def send(self, email, text):
        if not self.token:
            LOG.warning("notify %s: no slack token configured", email)
            return False, "no-token"
        st, body = self._api("users.lookupByEmail", {"email": email})
        if st != 200 or not body.get("ok"):
            err = body.get("error") or f"HTTP {st}"
            LOG.warning("users.lookupByEmail(%s) failed: %s", email, err)
            return False, f"lookupByEmail: {err}"
        uid = (body.get("user") or {}).get("id")
        if not uid:
            return False, "lookupByEmail: no user id"
        st, body = self._api("chat.postMessage", {"channel": uid, "text": text,
                                                  "unfurl_links": False, "unfurl_media": False})
        if st != 200 or not body.get("ok"):
            err = body.get("error") or f"HTTP {st}"
            LOG.warning("chat.postMessage(%s) failed: %s", email, err)
            return False, f"chat.postMessage: {err}"
        LOG.info("slack DM sent to %s (ok:true)", email)
        return True, "ok"


class LogNotifier:
    def send(self, email, text):  # noqa: ARG002
        LOG.info("notify (no transport): %s", email)
        return False, "no-transport"


# --------------------------------------------------------------------------------------------
# HTTP service
# --------------------------------------------------------------------------------------------
PAGE_CSS = ("body{font-family:system-ui,sans-serif;max-width:640px;margin:4rem auto;padding:0 1rem;"
            "color:#1f1f1f;line-height:1.55}code{background:#f2f2f2;padding:2px 4px;border-radius:4px}"
            "button{font:inherit;padding:.5rem 1rem;border-radius:6px;border:1px solid #444;"
            "background:#1a73e8;color:#fff;cursor:pointer;margin-right:.5rem}"
            ".muted{color:#666;font-size:.9rem}")
# Added on the pages that offer another account: a link with a 44 px target.
ACCOUNT_CSS = ".act{display:inline-flex;align-items:center;min-height:44px;color:#1558b0}"
# frame-ancestors (not covered by default-src) and X-Frame-Options: no gate page, the
# "Request access" and "Confirm" forms included, can be framed by another site.
PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
ARTIFACT_CSP = "sandbox allow-scripts allow-downloads"

# Request bodies, read before any authentication. Only the POST endpoints below take one, and
# only with a Content-Length of at most POST_BODY_MAX bytes (their forms and JSON are a few
# hundred bytes). Everything else is refused before a byte of the body is read: any
# Transfer-Encoding (chunked), a missing, repeated or malformed Content-Length, a larger
# length, and a body on a method that takes none. A refused body is never read into memory.
POST_BODY_MAX = 16 * 1024
_POST_PATHS = {"public": ("/_gate/request", "/_gate/approve", "/_gate/deny"),
               "auth": ("/_gate/plugin/authz",)}
_CONTENT_LENGTH_RE = re.compile(r"[0-9]{1,10}")
# The share panel (only with GATE_ADMINS): /admin and /<name>/admin of the public listener.
_PANEL_RE = re.compile(r"/admin|/([A-Za-z0-9._-]+)/admin")
# After a refusal that leaves request bytes unsent or unread, the gate closes the connection
# and first discards at most this much, for at most this long, so the client (or the proxy in
# front) reads the answer instead of a TCP reset.
_LINGER_MAX = 64 * 1024
_LINGER_SECONDS = 2
# Approve/deny tokens never reach a log line (the request line of /_gate/approve?token=...).
_TOKEN_IN_LOG_RE = re.compile(r"(token=)[^&\s\"']+")
# Total deadlines, not per-read timeouts: a client that sends one byte at a time still holds a
# thread (one per connection) for at most this long.
#   REQUEST_HEAD_SECONDS: from the start of a request (on a kept-alive connection, from the end
#     of the previous answer: the idle wait counts) to the end of its headers. Missed: the
#     connection is closed without an answer, as for an idle connection.
#   POST_BODY_SECONDS: from the end of the headers to the end of the body (at most
#     POST_BODY_MAX bytes). Missed: 408 and the connection is closed.
REQUEST_HEAD_SECONDS = 30
POST_BODY_SECONDS = 10


class _DeadlineReader(io.RawIOBase):
    """The raw reads of one connection (GateHandler.rfile reads through it), each bounded by
    the socket timeout and, while `deadline` (a time.monotonic() value) is set, by that
    deadline too. A read at or after the deadline raises socket.timeout, which
    BaseHTTPRequestHandler answers by closing the connection. A connection reset by the
    client reads as its end (no traceback for a client that went away)."""

    def __init__(self, sock, timeout):
        super().__init__()
        self._sock, self._timeout = sock, timeout
        self.deadline = None

    def readable(self):
        return True

    def readinto(self, buf):
        if self.deadline is None:
            return self._recv_into(buf)
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("read deadline passed")     # = TimeoutError since 3.10
        self._sock.settimeout(left if self._timeout is None else min(left, self._timeout))
        try:
            return self._recv_into(buf)
        finally:
            self._sock.settimeout(self._timeout)      # writes and later reads: the usual timeout

    def _recv_into(self, buf):
        try:
            return self._sock.recv_into(buf)
        except ConnectionResetError:
            return 0


class GateHandler(BaseHTTPRequestHandler):
    server_version = "artifact-gate/1.0"
    protocol_version = "HTTP/1.1"
    # Socket timeout of every single read and write; the request line and headers, and a POST
    # body, have total deadlines on top (REQUEST_HEAD_SECONDS, POST_BODY_SECONDS).
    timeout = 30

    # -- plumbing ------------------------------------------------------------------
    def setup(self):
        super().setup()
        # every read of the request goes through the deadline reader (same buffering as the
        # stock socket file it replaces)
        stock, self._reader = self.rfile, _DeadlineReader(self.connection, self.timeout)
        self.rfile = io.BufferedReader(self._reader)
        stock.close()

    def handle_one_request(self):
        # the request line and headers (and the idle wait before them) must arrive in time:
        # a miss raises socket.timeout in the read, and the connection is closed
        self._reader.deadline = time.monotonic() + REQUEST_HEAD_SECONDS
        try:
            super().handle_one_request()
        finally:
            self._reader.deadline = None

    def parse_request(self):
        try:
            return super().parse_request()      # reads the headers
        finally:
            self._reader.deadline = None        # the head is in: no deadline for the handler

    def version_string(self):
        return self.server_version          # no Python version in the Server header

    def log_message(self, fmt, *args):  # route access logs through logging
        LOG.info("%s %s", self.address_string(), _TOKEN_IN_LOG_RE.sub(r"\1<redacted>", fmt % args))

    def log_request(self, code="-", size="-"):
        """Access log line with the path only: a query string (the approve/deny token) is
        replaced by `?<redacted>`."""
        if isinstance(code, HTTPStatus):
            code = code.value
        parts = self.requestline.split(" ")
        if len(parts) >= 2 and "?" in parts[1]:
            parts[1] = parts[1].split("?", 1)[0] + "?<redacted>"
        self.log_message('"%s" %s %s', " ".join(parts), str(code), str(size))

    def _send(self, status, body=b"", ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", PAGE_CSP)
        self.send_header("X-Frame-Options", "DENY")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        drop = getattr(self, "_drop_body", False)
        if drop:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        if drop:
            self._linger()

    def _linger(self):
        """Close after a refusal without reading the request body: send FIN after the answer,
        then discard what is still arriving (at most _LINGER_MAX bytes, at most _LINGER_SECONDS,
        nothing kept) so the answer is read before the close (RFC 9112 §9.6)."""
        sock = self.connection
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            return
        deadline = time.monotonic() + _LINGER_SECONDS
        left = _LINGER_MAX
        try:
            while left > 0:
                wait = deadline - time.monotonic()
                if wait <= 0:
                    break
                sock.settimeout(wait)
                got = sock.recv(min(left, 16384))
                if not got:
                    break
                left -= len(got)
        except OSError:
            pass

    def _refuse(self, status, text, as_json=False):
        """Answer `status` and close the connection without reading the request body."""
        self._drop_body = True
        if as_json:
            return self._send(status, json.dumps({"error": text}), "application/json")
        return self._send(status, self._page(HTTPStatus(status).phrase,
                                             f"<p>{html.escape(text)}</p>"))

    def send_error(self, code, message=None, explain=None):
        """The answers the HTTP layer writes itself (an unsupported method, a malformed request
        line or header, a request line or header block too long) carry the same headers as
        every gate page: no framing, no caching, no Python version. (http.server answers a
        request line whose version it cannot read the HTTP/0.9 way, without any header.)
        The status line keeps the standard reason phrase; the detail (which can echo the
        client's request line) is escaped into the page only. The connection is closed."""
        try:
            phrase, long_text = self.responses[code]
        except KeyError:
            phrase, long_text = "Error", ""
        message = phrase if message is None else message
        explain = long_text if explain is None else explain
        self.log_error("code %d, message %s", code, message)
        self.send_response(code)
        self.send_header("Connection", "close")
        body = b""
        if code >= 200 and code not in (HTTPStatus.NO_CONTENT, HTTPStatus.RESET_CONTENT,
                                        HTTPStatus.NOT_MODIFIED):
            body = self._page(phrase, f"<p>{html.escape(message)}</p>"
                                      f"<p class=muted>{html.escape(explain)}</p>").encode()
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", PAGE_CSP)
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _body_framing(self):
        """How the request delimits its body: ("transfer-encoding", None) for any
        Transfer-Encoding, ("none", 0) without Content-Length, ("invalid", None) for a repeated
        or malformed one, else ("length", n)."""
        if self.headers.get_all("Transfer-Encoding"):
            return "transfer-encoding", None
        values = self.headers.get_all("Content-Length")
        if not values:
            return "none", 0
        # only space and tab around the digits (RFC 9110 OWS): str.strip() would also take
        # Unicode whitespace such as NBSP, which no HTTP parser in front of the gate accepts
        if len(values) != 1 or not _CONTENT_LENGTH_RE.fullmatch(values[0].strip(" \t")):
            return "invalid", None
        return "length", int(values[0].strip(" \t"))

    def _has_body(self):
        return self._body_framing() not in (("none", 0), ("length", 0))

    def _read_post_body(self, as_json=False):
        """The body of a POST endpoint, or None after a refusal (connection closed). Requires one
        valid Content-Length of at most POST_BODY_MAX; reads exactly that many bytes within
        POST_BODY_SECONDS in total (a miss: 408). Keeps keep-alive in sync: an accepted body is
        read in full."""
        kind, n = self._body_framing()
        if kind in ("transfer-encoding", "none"):
            return self._refuse(411, "Send the body with a Content-Length "
                                     "(a chunked or other Transfer-Encoding is refused).", as_json)
        if kind == "invalid":
            return self._refuse(400, "Invalid Content-Length.", as_json)
        if n > POST_BODY_MAX:
            return self._refuse(413, f"Request body larger than {POST_BODY_MAX} bytes.", as_json)
        self._reader.deadline = time.monotonic() + POST_BODY_SECONDS
        try:
            data = self.rfile.read(n) if n else b""
        except socket.timeout:
            return self._refuse(408, f"The request body did not arrive within "
                                     f"{POST_BODY_SECONDS} s.", as_json)
        finally:
            self._reader.deadline = None
        if len(data) != n:
            return self._refuse(400, "Request body shorter than its Content-Length.", as_json)
        return data

    def _form(self):
        return {k: v[0] for k, v in urllib.parse.parse_qs(self._body.decode("utf-8", "replace")).items()}

    # -- identity ------------------------------------------------------------------
    # Contract with oauth2-proxy and the Dex OIDC broker. The gate calls GET <OAUTH2_AUTH_URL>
    # (= /oauth2-artifacts/auth) forwarding the visitor's Cookie (and an Authorization bearer when
    # present), and depends on exactly this behaviour of the pinned proxy:
    #   - valid session   -> HTTP 202 (the static://202 upstream) with X-Auth-Request-Email (the
    #     verified email claim), X-Auth-Request-Groups (comma-separated Entra group object ids,
    #     absent for a user with no groups / overage claim), and `Authorization: Bearer <id_token>`
    #     (--set-authorization-header=true), the Dex-issued id_token whose claims carry the
    #     connector (`federated_claims.connector_id`), the verified `email`/`email_verified` and
    #     the display `name`.
    #   - no/invalid session -> HTTP 401.
    #   - any other status is unexpected -> identity backend error, fail closed (500).
    # Identity and provider come ONLY from that 202 answer (never from a visitor header, a client
    # header or an ACL input):
    #   - `federated_claims.connector_id` must be present and map through the closed configured
    #     connector map (GATE_DEX_CONNECTOR_MICROSOFT / GATE_DEX_CONNECTOR_GOOGLE) to microsoft or
    #     google; a missing or unknown connector is refused (never defaulted to Microsoft).
    #   - the id_token `email` must be ASCII-equal to X-Auth-Request-Email, `email_verified` must
    #     be true, the email must be ASCII, pass parse_identity_address() and carry no `#EXT#`,
    #     and its domain must be in the provider's configured domain list (except Google with
    #     GATE_GOOGLE_ANY_ACCOUNT).
    #   - A 202 without X-Auth-Request-Email is a proxy contract break: fail closed with 500.
    #   - Every other missing/mismatched/unknown/malformed value is a uniform 403 identity
    #     refusal with a reason code in the log (provider-missing, provider-unknown,
    #     token-email-mismatch, email-unverified, identity-malformed, domain-not-allowed).
    # The session identity is the bare ASCII-lowercased email for Microsoft and
    # `google:<ascii-lowercased-email>` for Google. The id_token `name` claim is only the DISPLAY
    # name (display_name_from_auth_headers, when the token matches the identity and provider); it
    # never feeds identity or an ACL decision.
    def _authenticate(self, timeout=10):
        """Ask oauth2-proxy about the visitor's cookie. Returns (email, groups, status).
        status: None = authenticated (email is the canonical session identity, self._provider the
        verified provider), 401 = no session, 403 = a session the gate refuses (identity None,
        every caller answers 403), 500 = proxy unreachable or unexpected answer (fail closed).
        Only headers from THIS response are trusted; incoming X-Auth-Request-* are ignored."""
        self._display_name = None
        self._provider = None
        self._refused_email = None      # the proxy's email of a session the gate refuses
        # PUBLIC_HOST is used here on purpose: the gate talks to the proxy over the cluster
        # network and oauth2-proxy validates rd=/redirect against its own --whitelist-domain, so
        # the Host it sees must be the configured artifacts host, not whatever the visitor asked
        # for. If a public hostname ever fronts the deployment, the edge must rewrite Host/SNI to
        # PUBLIC_HOST: this request must present Host: PUBLIC_HOST, never the public name, or the
        # proxy's whitelist-domain check and the cookie host break.
        headers = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": PUBLIC_HOST}
        cookie = self.headers.get("Cookie")
        if cookie:
            headers["Cookie"] = cookie
        # A visitor may also present a bearer id_token (scripted checks against the OIDC issuer):
        # forward it too — it is the visitor's own credential, sent only to the trusted proxy.
        # Identity is still taken ONLY from the proxy's response headers.
        bearer = self.headers.get("Authorization")
        if bearer:
            headers["Authorization"] = bearer
        req = urllib.request.Request(OAUTH2_AUTH_URL, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                status, hdrs = r.status, r.headers
        except urllib.error.HTTPError as e:
            status, hdrs = e.code, e.headers
        except OSError as e:
            LOG.error("oauth2-proxy /auth unreachable: %s", e)
            return None, [], 500
        if status == 401:
            return None, [], 401
        if status != 202:
            LOG.error("oauth2-proxy /auth answered %s (expected 202/401)", status)
            return None, [], 500
        raw_email = hdrs.get("X-Auth-Request-Email")
        groups = [g.strip() for g in (hdrs.get("X-Auth-Request-Groups") or "").split(",") if g.strip()]
        if not raw_email:
            # fail closed: no X-Auth-Request-Email means no identity (see contract comment)
            LOG.error("oauth2-proxy /auth 202 without X-Auth-Request-Email — failing closed")
            return None, [], 500
        identity, provider, reason = _derive_session_identity(hdrs)
        if reason is not None:
            _log_identity_refusal(reason, provider, raw_email)
            self._refused_email = raw_email
            return None, [], 403
        # display name for the plugin authz answer (never identity; see the helper)
        self._provider = provider
        self._display_name = display_name_from_auth_headers(hdrs, identity, provider=provider)
        return identity, groups, None

    def _signed_in(self):
        """True when the request carries a session (or bearer token) the proxy accepts, for an
        identity the gate does not refuse. Without a Cookie or Authorization header the proxy is
        not asked; no session, a refused identity, a proxy error and a proxy that does not
        answer within SIGNED_IN_TIMEOUT seconds are all False. Used only by the default plugin
        view on /_gate/pub-auth, never for a decision: the anonymous read it guards needs no
        session, so it waits on the proxy for less than a decision does."""
        if not (self.headers.get("Cookie") or self.headers.get("Authorization")):
            return False
        return self._authenticate(timeout=SIGNED_IN_TIMEOUT)[2] is None

    # -- pages ---------------------------------------------------------------------
    def _page(self, title, body, css=""):
        return ("<!doctype html><html lang=en><meta charset=utf-8>"
                "<meta name=viewport content=\"width=device-width,initial-scale=1\">"
                f"<title>{html.escape(title)}</title>"
                f"<style>{PAGE_CSS}{css}</style><h1>{html.escape(title)}</h1>{body}")

    def _account_page(self, title, lead, advice, back):
        """A page of a session that may not go on: `lead`, the account it is signed in with (when
        there is one), `advice` and a link that signs out and comes back to `back`. lead and
        advice are HTML. It depends on the session and the address, never on what exists."""
        email = getattr(self, "_refused_email", None) or getattr(self, "_email", None) or ""
        email = email.removeprefix("google:")
        who = f"<p>You are signed in as <b>{html.escape(email)}</b>.</p>" if email else ""
        link = html.escape(proxy_url("sign_out", back), quote=True)
        return self._page(title, f"{lead}{who}{advice}"
                                 f"<p><a class=act href=\"{link}\">Use another account</a></p>"
                                 f"<p class=muted>artifact-gate</p>", css=ACCOUNT_CSS)

    def _no_access(self, path, advice):
        shown = html.escape(return_path(path), quote=True)
        return self._account_page("Access required",
                                  f"<p>You do not have access to <code>{shown}</code>.</p>",
                                  advice, return_path(path))

    def _deny_page(self, artifact):
        if not REQUEST_ACCESS:
            return self._no_access(artifact, (
                "<p>If it was shared with another of your emails, use that account. If not, ask "
                "whoever sent you the link to add this one.</p>"))
        art = html.escape(artifact, quote=True)
        csrf = make_csrf(self._email, artifact, _KEY, int(time.time()))
        return self._no_access(artifact, (
            f"<p>If you need it, you can ask the artifact's owner for access.</p>"
            f"<form method=POST action=https://{PUBLIC_HOST}/_gate/request>"
            f"<input type=hidden name=csrf value=\"{html.escape(csrf, quote=True)}\">"
            f"<input type=hidden name=artifact value=\"{art}\">"
            f"<button type=submit>Request access</button></form>"))

    def _no_artifact_page(self, path):
        # a key with no artifact root (acl_key_for is None): no ACL, so no owner to ask. The
        # answer depends on the shape of the path only, never on what exists.
        return self._no_access(path, (
            "<p>This address is not inside a published artifact, so there is no owner to "
            "ask for access.</p>"))

    def _pub_denied_page(self, path):
        # a pub/ key a signed-in visitor may not open (missing, or a stray ACL that does not
        # list them): the same page either way, and no request form, since pub/ takes no
        # access requests (the gate never writes a pub/ ACL)
        return self._no_access(path, (
            "<p>This is a public (<code>pub/</code>) address: access to it cannot be "
            "requested.</p>"))

    def _refused_page(self, path):
        # the same page for every key and endpoint: it depends on the identity only
        self._email = None      # never a previous request's account on a kept-alive connection
        return self._account_page("Access refused",
                                  "<p>This account cannot open artifacts here.</p>", "",
                                  return_path(path))

    # -- forwardAuth ---------------------------------------------------------------
    def _authz_for(self, uri):
        """Shared by /_gate/auth and the request flow. Returns (verdict, artifact_key, acl).
        verdict: allow | deny | not_found | bad_path | unauth_401 | refused | unauth_500"""
        target = split_forwarded_uri(uri)
        if target is None:
            # a URI the decision and the signature could read differently: never served
            return "bad_path", uri, None
        path = target[0]
        key = key_from_path(path)
        if key is None:
            return "bad_path", path, None
        if _bad_key(key):
            # dir listings, ACLs, gate state, plugin storage, traversal: never served
            return "bad_path", path, None
        # public is decided before any identity: no session is asked for
        self._email = ""
        if key.startswith("u/"):
            acl, err = read_acl(MINIO, key, now=int(time.time()))
            if not err and public_allows(key, acl, int(time.time())) and MINIO.head(key) == 200:
                LOG.info("authz key=%s allowed=True reason=public", key)
                return "allow", key, acl
        email, groups, status = self._authenticate()
        if status == 401:
            return "unauth_401", key, None
        if status == 403:
            return "refused", key, None
        if status == 500:
            return "unauth_500", key, None
        self._email, self._groups = email, groups
        provider = self._provider
        if email in ADMINS and key.startswith("u/") and MINIO.head(key) == 404:
            # an administrator already sees every artifact: tell them it is not there
            return "bad_path", path, None
        acl, err = read_acl(MINIO, key, now=int(time.time()))
        if err:
            LOG.error("acl read failed for %s: %s — denying (fail closed)", key, err)
            return "deny", key, None
        allowed, reason = decide(email, groups, key, acl, int(time.time()), provider=provider)
        LOG.info("authz user=%s provider=%s key=%s allowed=%s reason=%s",
                 email, provider, key, allowed, reason)
        if allowed and MINIO.head(key) != 200:
            # allowed by policy but the object is not there (or MinIO errored): answer exactly like
            # "not allowed" so a 404 never reaches the client as MinIO's NoSuchKey XML — that XML was
            # the existence leak for pub/ objects without an ACL, where decide() allows first.
            LOG.info("authz user=%s provider=%s key=%s allowed but object not readable -> deny page",
                     email, provider, key)
            return "deny", key, acl
        return ("allow" if allowed else "deny"), key, acl

    def _handle_forward_auth(self, method, uri):
        # X-Forwarded-Method/Uri come from Traefik's forwardAuth request itself (the /_gate/auth
        # path is not routed publicly, so only Traefik can call it).
        if method not in ("GET", "HEAD"):
            return self._send(405, self._page("Method not allowed", "<p>Only GET and HEAD are served.</p>"))
        # forwardAuth passes the visitor's headers along: refuse x-amz-*/x-minio-* before any
        # identity call or signing (fail closed), they would reach MinIO next to our signature.
        bad = refused_client_headers(self.headers)
        if bad:
            LOG.warning("forwardAuth: refused client S3 headers %s on %s", ",".join(bad), uri)
            return self._send(400, self._page("Bad request",
                                              "<p>S3 request headers are not accepted here.</p>"))
        verdict, key, _acl = self._authz_for(uri)
        if verdict == "allow":
            # Traefik discards a successful forwardAuth body. Select the HTML backend
            # *after* authorization; the backend checks the session again, not this hint.
            admin = ADMINS and admin_mode_name(method, uri, key, self.headers) and self._is_admin()
            # the default plugin view (default_view_location): asked only now, after the read was
            # allowed, and only for a signed-in visitor, so every refusal below is the same answer as
            # with no default view; then its plugin's health (default_view_available, the
            # refresher's last result), and while it is down or unknown the read is served
            # plain. The redirect carries no signature.
            loc = None if admin else default_view_location(method, uri, key, self.headers)
            if loc is not None and self._email and default_view_available():
                LOG.info("authz user=%s key=%s default view -> %s", self._email, key, loc)
                return self._send(302, b"", "text/plain", extra={"Location": loc})
            # the proxy's upstream read is signed by the gate (see upstream_auth_headers); the
            # Host is the one the proxy will pass through to MinIO
            host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host")
                    or PUBLIC_HOST).split(",")[0].strip()
            sig = allowed_read_headers(method, host, uri)
            if sig is None:
                LOG.warning("forwardAuth: query not on the allow-list refused: %s", uri)
                return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
            if admin:
                sig["X-Artifact-View"] = "admin"
            return self._send(200, b"ok", "text/plain", extra=sig)
        if verdict == "unauth_401":
            short = short_path(key) if SHORT_URLS else None
            if short:
                return self._send(302, b"", "text/plain",
                                  extra={"Location": proxy_url("sign_in", short)})
            return self._send(401, b"login required", "text/plain")   # errors middleware -> 302 sign_in
        if verdict == "refused":
            return self._send(403, self._refused_page(split_forwarded_uri(uri)[0]))
        if verdict == "unauth_500":
            return self._send(500, b"identity backend error", "text/plain")
        if verdict == "bad_path":
            return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
        if acl_key_for(key) is None:
            return self._send(403, self._no_artifact_page(split_forwarded_uri(uri)[0]))
        if key.startswith(PUB_PREFIXES):
            return self._send(403, self._pub_denied_page(split_forwarded_uri(uri)[0]))
        # deny AND missing artifact answer identically (no existence leak)
        return self._send(403, self._deny_page(split_forwarded_uri(uri)[0]))

    # -- anonymous pub/ decision -------------------------------------------------------
    def _handle_pub_auth(self, method, uri):
        """GET /_gate/pub-auth: the anonymous pub/ decision (pub_auth_decision), forwardAuth
        target of the gate-pub-auth middleware. Allow: 200 with the signed upstream read, like
        /_gate/auth. Everything else: one uniform answer, the same status, headers and body for
        a missing key, a key whose pub root has an ACL, a listing, an .acl.json, a key outside
        pub/, a malformed path, a write and a client S3 header, GET and HEAD alike, and never
        a redirect to a login.

        The one other answer is the default plugin view (default_view_location) of an ALLOWED
        read: a 302 to the plugin's page, only while the plugin answers its health check (a read
        of the refresher's last result, asked first, so a plugin that is down costs no
        login-proxy call) and only for a visitor whose session is valid (_signed_in, asked last,
        at most SIGNED_IN_TIMEOUT seconds). The decision itself still asks no identity: a
        visitor without a session, with a session the proxy refuses, while the proxy fails or is
        slow, and while the plugin is down get the plain page, as before. The redirect is best
        effort."""
        allowed, key, reason = pub_auth_decision(method, uri, MINIO, int(time.time()),
                                                 header_names=list(self.headers.keys()))
        if allowed:
            host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host")
                    or PUBLIC_HOST).split(",")[0].strip()
            sig = allowed_read_headers(method, host, uri)
            if sig is not None:
                loc = default_view_location(method, uri, key, self.headers)
                if loc is not None and default_view_available() and self._signed_in():
                    LOG.info("pub-auth key=%s allowed=True default view (signed in) -> %s",
                             key, loc)
                    return self._send(302, b"", "text/plain", extra={"Location": loc})
                LOG.info("pub-auth key=%s allowed=True reason=%s", key, reason)
                return self._send(200, b"ok", "text/plain", extra=sig)
            reason = "not signable"     # unreachable: the decision refuses what this refuses
        LOG.info("pub-auth uri=%s allowed=False reason=%s", (uri or "")[:300], reason)
        return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))

    # -- plugin authorization API (docs/plugins.md) ------------------------------------
    def _handle_plugin_authz(self, method):
        """POST /_gate/plugin/authz — the plugin authorization API (docs/plugins.md §1). Body:
        JSON {"artifact": "/<bucket>/<key>"} (default bucket: /artifacts/<key>) or form-encoded
        `artifact=`. Answers
        {allowed, reason, user:{id,name,anonymous}, artifact:{key,expires,ttl}} through the one
        and only decide(), plus public_allows. Anonymous visitors are allowed only for public
        u/ artifacts, and for pub/ keys that pass
        pub_key_refused (the anonymous edge's character list) and only while
        GATE_ANONYMOUS_PUB_ENABLED is true."""
        if method != "POST":
            return self._send(405, json.dumps({"error": "POST required"}), "application/json")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            artifact = None
            try:
                obj = json.loads((self._body or b"").decode("utf-8", "replace"))
                if isinstance(obj, dict):
                    artifact = obj.get("artifact")
            except ValueError:
                pass
            if not isinstance(artifact, str):
                return self._send(400, json.dumps({"error": "artifact required"}),
                                  "application/json")
        else:
            artifact = self._form().get("artifact", "")
        try:
            path = urllib.parse.urlsplit(artifact).path
        except ValueError:
            path = ""                     # client text urlsplit cannot read: not a bucket path
        try:
            # decoded once and strictly, as the edge reads a key (pub_auth_decision): escapes
            # that are not UTF-8 are refused, never decided as U+FFFD
            key = key_from_path(path, errors="strict")
            bad_bytes = False
        except UnicodeDecodeError:
            key, bad_bytes = "", True
        if key is None:
            return self._send(400, json.dumps(
                {"error": f"artifact must be a {BUCKET_PATH.rstrip('/')}/ path"}),
                "application/json")
        if bad_bytes or _bad_key(key):
            return self._send(400, json.dumps({"error": "artifact path not allowed"}),
                              "application/json")
        email, groups, status = self._authenticate()
        if status == 500:
            return self._send(500, json.dumps({"error": "identity backend error"}),
                              "application/json")
        public = False
        if key.startswith("u/"):
            # a public artifact answers every visitor, as forwardAuth does
            acl, err = read_acl(MINIO, key, now=int(time.time()))
            public = (not err and public_allows(key, acl, int(time.time()))
                      and MINIO.head(key) == 200)
        if status == 403 and not public:
            # refused identity (provider/email/guest refusal): the uniform deny, for every key
            ans = {"allowed": False, "reason": DENIED_REASON,
                   "user": {"id": None, "name": None, "anonymous": False},
                   "artifact": {"key": key, "expires": None, "ttl": None}}
            LOG.info("plugin-authz refused identity provider=%s key=%s allowed=False reason=%s",
                     getattr(self, "_provider", None) or "unknown", key, DENIED_REASON)
            return self._send(200, json.dumps(ans), "application/json")
        if status == 401:
            # anonymous: only pub/ keys, only while anonymous pub access is enabled at all, and
            # never a key the anonymous edge refuses on its characters (pub_key_refused): the
            # plugin answer must not say "allowed" for a spelling /_gate/pub-auth would refuse
            if not public and not (ANONYMOUS_PUB_ENABLED and key.startswith(PUB_PREFIXES)
                                   and not pub_key_refused(key)):
                ans = {"allowed": False, "reason": "unauthenticated",
                       "user": {"id": None, "name": "anonymous", "anonymous": True},
                       "artifact": {"key": key, "expires": None, "ttl": None}}
                LOG.info("plugin-authz anonymous key=%s allowed=False reason=unauthenticated", key)
                return self._send(200, json.dumps(ans), "application/json")
        if status in (401, 403):
            email, groups = "", []
        acl, err = read_acl(MINIO, key, now=int(time.time()))
        malformed = err == ACL_MALFORMED
        if malformed:
            # The ACL object exists but is not JSON. Decided like any other unusable ACL
            # (decide() -> bad-acl: nobody is allowed), so a stranger gets the uniform `denied`
            # and cannot tell a broken ACL file from one that does not list them. The cause
            # goes to the log only.
            LOG.error("plugin-authz acl-error key=%s err=%s — decided as an unusable ACL (deny)",
                      key, err)
            acl, err = ACL_MALFORMED, None
        if err:
            # the store could not be read (an outage): the same for every key, so it reveals
            # nothing about one artifact
            LOG.error("plugin-authz acl read failed for %s: %s — denying (fail closed)", key, err)
            ans = {"allowed": False, "reason": "acl-error",
                   "user": {"id": email or None,
                            "name": (getattr(self, "_display_name", None) or email) if email
                            else "anonymous",
                            "anonymous": not email},
                   "artifact": {"key": key, "expires": None, "ttl": None}}
            return self._send(200, json.dumps(ans), "application/json")
        head_status, hdrs = MINIO.head_full(key)
        tags = MINIO.get_tags(key) if head_status == 200 else {}
        last_modified = None
        if head_status == 200 and hdrs.get("Last-Modified"):
            try:
                last_modified = parsedate_to_datetime(hdrs["Last-Modified"]).timestamp()
            except (TypeError, ValueError):
                last_modified = None
        provider = getattr(self, "_provider", None) or "microsoft"
        ans, detail = plugin_authz_decision_detail(
            email, groups, key, acl, int(time.time()), head_status, tags, last_modified,
            name=getattr(self, "_display_name", None) if email else None, provider=provider)
        if malformed:
            detail = f"acl-error ({ACL_MALFORMED})"
        LOG.info("plugin-authz user=%s provider=%s key=%s allowed=%s reason=%s detail=%s",
                 email or "-", provider if email else "-", key, ans["allowed"], ans["reason"],
                 detail)
        return self._send(200, json.dumps(ans), "application/json")

    # -- request access --------------------------------------------------------------
    def _handle_request_access(self):
        form = self._form()
        artifact = form.get("artifact") or ""
        try:
            path = urllib.parse.urlsplit(artifact).path
        except ValueError:
            # client text urlsplit cannot read (`//[x`): not a path inside an artifact
            LOG.warning("request-access refused: the artifact value is not a path")
            return self._send(400, self._page("Bad request",
                                              "<p>This address is not inside a published "
                                              "artifact.</p>"))
        key = key_from_path(path)
        if key is None:
            return self._send(400, self._page("Bad request", "<p>Missing artifact.</p>"))
        if _bad_key(key) or acl_key_for(key) is None:
            # a path the gate never serves (dot segments, ACLs, state, listings) or one with no
            # artifact root: nothing to request and no owner to ask. Refused on its shape alone,
            # before any identity call or store read, like forwardAuth's bad_path.
            LOG.warning("request-access refused path=%s (never served or no artifact root)", path)
            return self._send(400, self._page("Bad request",
                                              "<p>This address is not inside a published "
                                              "artifact.</p>"))
        if key.startswith(PUB_PREFIXES):
            # pub/ is anonymous-readable by design: no access to request, no owner to ask, and
            # the gate never writes a pub/ ACL (grant_access refuses it). Refused on the path
            # alone, before any identity call or store read.
            LOG.warning("request-access refused path=%s (pub/ takes no access requests)", path)
            return self._send(400, self._page("Bad request",
                                              "<p>This is a public (<code>pub/</code>) address: "
                                              "access to it cannot be requested.</p>"))
        email, groups, status = self._authenticate()
        if status == 401:
            return self._send(401, self._page("Session expired",
                                              "<p>Go back and sign in again, then request access.</p>"))
        if status == 403:
            return self._send(403, self._refused_page(path))
        if status == 500:
            return self._send(500, self._page("Error", "<p>Identity backend error.</p>"))
        self._email, self._groups = email, groups
        provider = self._provider
        if provider == "google" and key.startswith("g/"):
            # a Google session can never be listed on a g/<slug>/ artifact (no Google groups,
            # refused before ACL matching), so there is nothing to request there.
            LOG.warning("request-access refused user=%s provider=%s artifact=%s "
                        "reason=google-denied:group-artifact", email, provider, path)
            return self._send(403, self._refused_page(path))
        if not check_csrf(form.get("csrf", ""), _KEY, email, path, int(time.time())):
            LOG.warning("csrf rejected user=%s provider=%s artifact=%s", email, provider, path)
            return self._send(403, self._page("Bad request",
                                              "<p>Stale form. Go back, reload the page and try again.</p>"))
        # The limits count the artifact by its decoded key (canonical_artifact_path), whatever
        # spelling the form carried. Both are checked before the store is read, so the answer
        # stays the same whether or not the artifact exists.
        now = int(time.time())
        canon = canonical_artifact_path(path)
        if not RATE_LIMITER.allow(email, path, now):
            LOG.warning("rate limit user=%s provider=%s artifact=%s (no notification sent)",
                        email, provider, canon)
            return self._send(429, self._page("Too many requests",
                                              "<p>You already asked for this artifact recently. "
                                              "Please wait before asking again.</p>"))
        if not REQUESTER_LIMITER.allow(email, None, now):
            LOG.warning("rate limit user=%s provider=%s: %d access requests in %d s across "
                        "artifacts (no notification sent)", email, provider,
                        REQUESTER_LIMITER.max_n, REQUESTER_LIMITER.window)
            return self._send(429, self._page("Too many requests",
                                              "<p>You have sent many access requests recently. "
                                              "Please wait before asking again.</p>"))
        # Same response whether or not the artifact exists / has an owner (no existence leak);
        # the request is only recorded when it can actually be answered.
        acl, err = read_acl(MINIO, key, now=now)
        exists = MINIO.head(key) == 200
        owner = (acl or {}).get("owner") if isinstance(acl, dict) else None
        if err:
            # Distinguishable line for log grepping : the HTTP answer stays
            # the uniform 200 above (deliberate — telling "ACL unreadable" apart from "no owner"
            # would be an existence leak), but ops must be able to tell this case apart in logs.
            LOG.error("request-access acl-error key=%s err=%s", key, err)
        if exists and owner:
            rid = REQUESTS.create(email, path, owner, now, provider=provider)
            # Per-owner cap: an owner is sent at most REQUESTS.max_pending open requests at a
            # time; above it the request is still recorded (and logged) but nothing is sent.
            try:
                admitted = REQUESTS.reserve_owner_slot(owner, rid, now)
                held = f"the owner already has {REQUESTS.max_pending} open requests"
            except ConnectionError as e:
                admitted, held = False, f"the owner's open requests could not be written: {e}"
            if not admitted:
                LOG.warning("request-access id=%s requester=%s provider=%s artifact=%s owner=%s "
                            "held: %s (recorded, no notification sent)",
                            rid, email, provider, canon, owner, held)
                return self._request_sent()
            approve = f"https://{PUBLIC_HOST}/_gate/approve?token=" + \
                urllib.parse.quote(make_action_token(rid, "approve", _KEY, now))
            deny = f"https://{PUBLIC_HOST}/_gate/deny?token=" + \
                urllib.parse.quote(make_action_token(rid, "deny", _KEY, now))
            text = (f":lock: *Access requested*\n"
                    f"Requester: `{email}`\nRequested file: `{canon}`\n"
                    f"Approving gives access to the whole artifact `{artifact_root_path(canon)}`: "
                    f"every file in it, not only this one.\n"
                    f"[Approve]({approve}) · [Deny]({deny})\n"
                    f"Links expire in {TOKEN_TTL // 86400} days and work once, only for you.")
            ok, detail = NOTIFIER.send(owner, text)
            if not ok:
                # never sent: it does not hold one of the owner's open-request places
                try:
                    REQUESTS.release_owner_slot(owner, rid, now)
                except ConnectionError as e:
                    LOG.error("request-access id=%s: owner's open requests not updated: %s", rid, e)
            LOG.info("request-access id=%s requester=%s provider=%s artifact=%s owner=%s "
                     "notify_ok=%s detail=%s", rid, email, provider, canon, owner, ok, detail)
        else:
            LOG.info("request-access ignored (missing artifact or owner) requester=%s provider=%s "
                     "artifact=%s", email, provider, canon)
        return self._request_sent()

    def _request_sent(self):
        # one answer for a request that was sent, held at the owner's cap, or not recorded
        # (missing artifact or owner): telling them apart would leak what exists
        # The text promises nothing: a held or unrecorded request is never sent.
        return self._send(200, self._page("Request sent",
                                          "<p>Your request has been received. If you do not "
                                          "hear back, ask the owner directly.</p>"))

    # -- approve / deny ----------------------------------------------------------------
    def _handle_action(self, action, via_post):
        """GET renders a confirmation page (never changes state: Slack unfurls/prefetches links);
        POST performs the action. Both require the signed-in viewer to be the ACL owner."""
        if via_post:
            token = self._form().get("token", "")
        else:
            token = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("token", [""])[0]
        p = check_action_token(token, _KEY, int(time.time()))
        if p and p.get("act") != action:
            # a deny token must never approve (and vice versa): the token's verb binds the endpoint
            LOG.warning("action token for %s presented to /_gate/%s: refused", p.get("act"), action)
            p = None
        if not p:
            return self._send(410, self._page("Link invalid or expired",
                                              "<p>This link is broken, already used, or older than "
                                              f"{TOKEN_TTL // 86400} days.</p>"))
        rec = REQUESTS.get(p["id"])
        if rec is None:
            return self._send(410, self._page("Request not found", "<p>Nothing to do here.</p>"))
        email, _groups, status = self._authenticate()
        if status == 401:
            loc = proxy_url("sign_in", f"/_gate/{action}?token={token}")
            return self._send(302, b"", "text/plain", {"Location": loc})
        if status == 403:
            return self._send(403, self._refused_page(
                f"/_gate/{action}?token={urllib.parse.quote(token)}"))
        if status == 500:
            return self._send(500, self._page("Error", "<p>Identity backend error.</p>"))
        self._email = email
        provider = self._provider
        owner_identity = _ascii_fold(rec.get("owner") or "") if isinstance(rec.get("owner"), str) else ""
        if provider != "microsoft" or not email or email != owner_identity:
            LOG.warning("action %s by non-owner viewer=%s provider=%s owner=%s",
                        action, email, provider, rec.get("owner"))
            return self._send(403, self._page("Not the owner",
                                              "<p>Only the artifact owner listed in the ACL can act "
                                              "on this request.</p>"))
        if rec["status"] != "pending":
            # stored status is the action verb ("approve"/"deny"); show the past participle.
            decided = "approved" if rec["status"] == "approve" else "denied"
            return self._send(410, self._page("Already decided",
                                              f"<p>This request was already <b>{decided}</b>.</p>"))
        art = html.escape(rec["artifact"], quote=True)
        root = artifact_root_path(rec["artifact"]) or rec["artifact"]
        root_html = html.escape(root, quote=True)
        requester = html.escape(rec["requester"])
        if not via_post:
            scope = (f"<p>Approving gives <b>{requester}</b> access to the whole artifact "
                     f"<code>{root_html}</code>: every file in it, not only this one.</p>"
                     if action == "approve" else "")
            return self._send(200, self._page(f"Confirm: {action} access?", (
                f"<p><b>{requester}</b> asked for <code>{art}</code>.</p>{scope}"
                f"<p>Clicking the button below ({action}) is final: the link works once.</p>"
                f"<form method=POST action=https://{PUBLIC_HOST}/_gate/{action}>"
                f"<input type=hidden name=token value=\"{html.escape(token, quote=True)}\">"
                f"<button type=submit>Confirm {action}</button></form>")))
        # POST: perform. An approval grants first and records the decision second. The grant
        # is idempotent (a requester already listed is not written again), so a cut reply on
        # the request's record, or a gate stopped between the two writes, leaves at worst a
        # pending request whose access is already granted (the same link closes it), never a
        # request recorded as approved with nothing granted.
        note = ""
        if action == "approve":
            try:
                requester_provider = rec.get("provider", "microsoft")
                ok, note = grant_access(MINIO, rec["artifact"], rec["requester"],
                                        provider=requester_provider)
            except Exception as e:  # noqa: BLE001 - defensive
                # Any failure grant_access does not report itself is still a failed grant: the
                # same answer as below, never a dropped connection. The log gets the class
                # name only (no text, no traceback: either could carry request or store data).
                ok, note = False, f"unexpected {type(e).__name__}"
            if not ok and note == GRANT_EXPIRED:
                # the artifact expired: nobody can open it, so there is nothing to approve
                LOG.warning("approve %s: the artifact has expired, nothing written (requester=%s "
                            "artifact=%s, request still pending, requester not notified)",
                            rec["id"], rec["requester"], rec["artifact"])
                return self._send(410, self._page("Artifact expired", (
                    f"<p>The artifact <code>{root_html}</code> has expired: nobody can open it "
                    f"any more, so <b>{requester}</b> was not given access. Nothing was changed "
                    f"and they were not notified.</p>")))
            if not ok:
                # Never "approved" for a grant that did not happen: the requester is not told
                # anything, the request is still pending (it was not marked, so the same link
                # can be used again) and the owner's page says what happened. The cause stays
                # in the log.
                unknown = grant_outcome_unknown(note)
                LOG.error("approve %s: ACL write failed: %s (requester=%s artifact=%s "
                          "request still pending, requester not notified, access list %s)",
                          rec["id"], note, rec["requester"], rec["artifact"],
                          "may or may not have been updated" if unknown else "unchanged")
                if unknown:
                    # The store may have applied the write (its reply was lost or was a 5xx,
                    # and a re-read did not settle it): never "nothing was changed" here. A
                    # retry of the same link finishes the approval and never adds anyone twice;
                    # Deny writes no ACL, so it would not take back an access already added.
                    return self._send(503, self._page("Access not confirmed", (
                        f"<p>It is not known whether <b>{requester}</b> was given access to the "
                        f"artifact <code>{root_html}</code>: the store did not confirm the "
                        f"update, so its access list may or may not have been updated. They "
                        f"were not notified.</p>"
                        "<p>Use the same link again to finish: it reads the access list "
                        "again and never adds anyone twice.</p>"
                        "<p>Deny does not remove access that was already added: to take it "
                        "back, publish the artifact's access list again without them.</p>")))
                return self._send(503, self._page("Access not granted", (
                    f"<p><b>{requester}</b> was <b>not</b> given access to the artifact "
                    f"<code>{root_html}</code>: its access list could not be updated. "
                    f"Nothing was changed and they were not notified.</p>"
                    "<p>The request is still open: the same link can be used again.</p>")))
        # Record the decision. Single-use: only a still-pending request transitions
        # (last-writer-wins).
        try:
            updated = REQUESTS.mark(rec["id"], action, int(time.time()))
        except ConnectionError as e:
            if action == "deny":
                LOG.error("deny %s: the decision could not be recorded: %s (requester=%s "
                          "artifact=%s, requester not notified)", rec["id"], e,
                          rec["requester"], rec["artifact"])
                return self._send(503, self._page("Decision not confirmed", (
                    f"<p>The store did not confirm that the request of <b>{requester}</b> "
                    f"is denied. They were not notified.</p>"
                    "<p>Use the same link again: it denies the request if it is still "
                    "open.</p>")))
            # The access is granted, and that is the outcome: the requester is told. The record
            # may still say pending; then the same link closes it (the grant finds the
            # requester listed and writes nothing).
            LOG.error("approve %s: access granted, but the decision could not be recorded: %s "
                      "(requester=%s artifact=%s)", rec["id"], e, rec["requester"],
                      rec["artifact"])
            updated = {"status": action}
        if updated is None or updated["status"] != action:
            current = (REQUESTS.get(rec["id"]) or {}).get("status")
            if action == "approve" and current == "deny":
                # Approve and Deny of one request at the same time: this approval granted the
                # access, the Deny recorded the decision. Say both; Deny writes no ACL.
                LOG.warning("approve %s: access granted (%s), but a deny was recorded at the "
                            "same time (requester=%s artifact=%s, not notified of the approval)",
                            rec["id"], note, rec["requester"], rec["artifact"])
                return self._send(409, self._page("Decided twice", (
                    f"<p><b>{requester}</b> was given access to the whole artifact "
                    f"<code>{root_html}</code> by this approval, but a Deny of the same request "
                    f"was recorded at the same time. They were not told about the approval.</p>"
                    "<p>Deny does not remove access that was already added: to take it back, "
                    "publish the artifact's access list again without them.</p>")))
            return self._send(410, self._page("Already decided", "<p>Another decision won the race.</p>"))
        self._release_owner_slot(rec)
        if action == "approve":
            msg = (f"Your access request for `{rec['artifact']}` was approved: you can now open "
                   f"the whole artifact `{root}`.")
        else:
            msg = f"Your access request for `{rec['artifact']}` was denied."
        ok, detail = NOTIFIER.send(rec["requester"], msg)
        # "notified" only when the message went out
        if action == "approve":
            done = (f"<p><b>{requester}</b> can now open the whole artifact "
                    f"<code>{root_html}</code>. "
                    + ("They were notified.</p>" if ok else
                       "They could not be notified: tell them yourself.</p>"))
        else:
            done = (f"<p>{requester} was notified.</p>" if ok else
                    f"<p>The request is denied. {requester} could not be notified.</p>")
        LOG.info("action=%s id=%s by=%s provider=%s requester=%s requester_provider=%s "
                 "artifact=%s acl_note=%s notify_ok=%s detail=%s",
                 action, rec["id"], email, provider, rec["requester"],
                 rec.get("provider", "microsoft"), rec["artifact"], note, ok, detail)
        return self._send(200, self._page(
            "Request approved" if action == "approve" else "Request denied", done))

    def _release_owner_slot(self, rec):
        """A decided request no longer holds one of its owner's open-request places."""
        try:
            REQUESTS.release_owner_slot(rec.get("owner"), rec["id"], int(time.time()))
        except ConnectionError as e:
            LOG.error("request %s decided, owner's open requests not updated: %s", rec["id"], e)

    # -- share panel -----------------------------------------------------------------
    def _is_admin(self):
        if self._email:
            return self._email in ADMINS
        # Public reads were allowed without asking for an identity.
        if not (self.headers.get("Cookie") or self.headers.get("Authorization")):
            return False
        email, _, status = self._authenticate(timeout=SIGNED_IN_TIMEOUT)
        return status is None and email in ADMINS

    def _admin_index(self, name):
        # Public listener: never trust a routing header, even on an already allowed read.
        verdict, key, acl = self._authz_for(self.path)
        if verdict != "allow" or not self._is_admin():
            return self._send(403, b"Access required", "text/plain")
        try:
            obj = MINIO.open_object(key)
        except urllib.error.HTTPError as err:
            err.close()
            return self._send(404 if err.code == 404 else 502, b"Object unavailable", "text/plain")
        except (OSError, http.client.HTTPException):
            return self._send(502, b"Object unavailable", "text/plain")
        with obj:
            ctype = obj.headers.get("Content-Type", "application/octet-stream")
            suffix = b""
            if (ctype.partition(";")[0].strip().lower() == "text/html"
                    and not obj.headers.get("Content-Encoding")
                    and obj.headers.get_content_disposition() != "attachment"):
                url = f"{PUBLIC_SCHEME}://{PUBLIC_HOST}/{name}/admin"
                suffix = panel.admin_link(url, PANEL.describe(acl))
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Security-Policy", ARTIFACT_CSP)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            for field in ("Content-Encoding", "Content-Disposition"):
                if obj.headers.get(field):
                    self.send_header(field, obj.headers[field])
            length = obj.headers.get("Content-Length", "")
            if length.isdigit():
                self.send_header("Content-Length", str(int(length) + len(suffix)))
            else:
                self.close_connection = True
                self.send_header("Connection", "close")
            self.end_headers()
            # Keep memory bounded and never rewrite the author's scripts, tags or doctype.
            try:
                while chunk := obj.read(65536):
                    self.wfile.write(chunk)
                if obj.length:
                    self.close_connection = True  # truncated upstream response
                    return
                self.wfile.write(suffix)
            except (OSError, http.client.HTTPException):
                self.close_connection = True

    def _handle_panel(self, method, name):
        """/admin (name None) and /<name>/admin, for GATE_ADMINS only. Every change is a POST
        from this very origin with a CSRF token of this session."""
        path = f"/{name}/admin" if name else "/admin"
        self._email = None
        if method not in ("GET", "HEAD") and not (method == "POST" and name):
            return self._send(405, self._page("Method not allowed", "<p>Nothing here.</p>"))
        if method == "POST":
            # first of all: a sandboxed artifact (Origin: null) or a sibling host gets 403,
            # with or without a session
            if self.headers.get("Origin") != f"{PUBLIC_SCHEME}://{PUBLIC_HOST}":
                LOG.warning("panel: POST %s from another origin refused", path)
                return self._send(403, self._page("Bad request", "<p>Not sent from this site.</p>"))
        email, _groups, status = self._authenticate()
        if status == 401:
            return self._send(302, b"", "text/plain", extra={"Location": proxy_url("sign_in", path)})
        if status == 403:
            return self._send(403, self._refused_page(path))
        if status == 500:
            return self._send(500, self._page("Error", "<p>Identity backend error.</p>"))
        self._email = email
        if email not in ADMINS:
            return self._send(403, self._account_page(
                "Access required", "<p>You do not have access to this page.</p>",
                "<p>Only the administrator can manage artifacts.</p>", path))
        try:
            if name is None:
                return self._send(200, self._page("Artifacts", panel.list_page(PANEL.list(), PANEL.legacy()),
                                                  css=panel.CSS))
            return self._panel_artifact(method, name, email)
        except panel.PanelError as e:
            LOG.error("panel: %s: %s", path, e)
            if e.kind == "not_found":
                return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
            return self._send(503, self._page("Storage unavailable",
                                              "<p>The storage did not answer. Nothing was changed: try "
                                              "again in a minute.</p><p><a href=\"/admin\">All artifacts</a></p>"))

    def _panel_artifact(self, method, name, email):
        item = PANEL.get(name) if panel.NAME_RE.fullmatch(name) else None
        now = int(time.time())
        form = self._form() if method == "POST" else {}
        errors, failure, status = {}, None, 200
        if method == "POST":
            if not check_csrf(form.get("csrf", ""), _KEY, email, "panel", now):
                LOG.warning("panel: csrf rejected user=%s artifact=%s", email, name)
                failure, status = panel.PanelError("stale"), 403
            elif item is None and form.get("action") != "rename":
                raise panel.PanelError("not_found")
            else:
                try:
                    errors, shown = panel.submit(PANEL, name, form, item or PANEL.describe(None))
                except panel.PanelError as e:
                    if e.kind == "not_found":
                        raise
                    LOG.error("panel: %s of %s by %s: %s", form.get("action"), name, email, e)
                    failure = e
                    status = {"conflict": 412, "moving": 409, "unreadable": 409}.get(e.kind, 503)
                else:
                    if not errors:
                        LOG.info("panel: %s of %s by %s -> %s", form.get("action"), name, email, shown)
                        saved = {"access": "access", "expiry": "duration"}.get(form.get("action"), "address")
                        return self._send(303, b"", "text/plain",
                                          extra={"Location": f"/{shown}/admin?saved={saved}"})
                    status = 422
            item = PANEL.get(name)          # the pages show what is stored now
        if item is None:
            raise panel.PanelError("not_found")
        url = f"{PUBLIC_SCHEME}://{PUBLIC_HOST}" + (item.get("path") or "/" + name)
        csrf = make_csrf(email, "panel", _KEY, now)
        notice = ""
        if failure is not None:
            notice = panel.error_notice(failure, item, form, name, csrf)
        elif method != "POST":
            saved = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query).get("saved", [""])[0]
            notice = panel.saved_notice(saved, item, url)
        return self._send(status, self._page(name, panel.artifact_page(item, url, csrf, form, errors, notice),
                                             css=panel.CSS))

    # -- routing ---------------------------------------------------------------------
    def do_GET(self):  # noqa: N802
        self._route("GET")

    def do_HEAD(self):  # noqa: N802
        self._route("HEAD")

    def do_POST(self):  # noqa: N802
        self._route("POST")

    def do_PUT(self):  # noqa: N802
        # Never served, so the body is never read: with one, the connection closes after the 405
        # (an unread byte would otherwise start the next request line on a reused connection).
        self._body, self._drop_body = b"", self._has_body()
        self._send(405, self._page("Method not allowed", "<p>Writes go through the publisher path.</p>"))

    do_DELETE = do_PUT
    do_PATCH = do_PUT
    do_OPTIONS = do_PUT

    def _route(self, method):
        self._body, self._drop_body = b"", False
        try:
            path = urllib.parse.urlsplit(self.path).path
        except ValueError:
            # a request target urlsplit cannot read (`http://[x/`): nothing is routed for it,
            # and its body (if any) is not read
            return self._refuse(400, "Bad request target.")
        # Which listener this request arrived on (see module docstring). A server without an
        # explicit gate_mode is treated as PUBLIC: fail-closed for the decision endpoint.
        mode = getattr(self.server, "gate_mode", "public")
        # Request body (see POST_BODY_MAX): read only for a POST endpoint of this listener.
        no_requests = not REQUEST_ACCESS and mode == "public" and path in _POST_PATHS["public"]
        shared = _PANEL_RE.fullmatch(path) if ADMINS and mode == "public" else None
        takes_body = path in _POST_PATHS.get(mode, ()) or (shared is not None and shared.group(1))
        if method == "POST" and takes_body and not no_requests:
            body = self._read_post_body(as_json=(path == "/_gate/plugin/authz"))
            if body is None:
                return None
            self._body = body
        elif self._has_body():
            if method in ("GET", "HEAD"):
                return self._refuse(400, "A request body is not accepted here.")
            # a POST anywhere else: answered below (404/405) without reading the body, then closed
            self._drop_body = True
        if path == "/_gate/healthz":
            return self._send(200, b"ok", "text/plain")   # kubelet probes; answers on both listeners
        if path == "/_gate/auth":
            # forwardAuth target. Served ONLY on the decision listener (GATE_AUTH_PORT), which the
            # public IngressRoute never points at : even if a route
            # misdirected public traffic to the public listener, the decision endpoint 404s here.
            if mode != "auth":
                return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
            fwd_method = self.headers.get("X-Forwarded-Method", method)
            fwd_uri = self.headers.get("X-Forwarded-Uri", self.path)
            return self._handle_forward_auth(fwd_method, fwd_uri)
        if path == "/_gate/pub-auth":
            # The anonymous pub/ decision (gate-pub-auth forwardAuth target). Decision listener
            # only, exactly like /_gate/auth: on the public listener it 404s.
            if mode != "auth":
                return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
            return self._handle_pub_auth(self.headers.get("X-Forwarded-Method", method),
                                         self.headers.get("X-Forwarded-Uri", self.path))
        if path == "/_gate/plugin/authz":
            # Plugin authorization API (docs/plugins.md): internal listener only, exactly like
            # /_gate/auth. The public IngressRoute never points at 8081, and a request that
            # somehow arrives on the public listener 404s (fail-closed).
            if mode != "auth":
                return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
            return self._handle_plugin_authz(method)
        if mode == "auth":
            # the decision listener serves nothing but its decision endpoints (+ healthz): no
            # public endpoints
            return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
        if no_requests:
            return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))
        if shared:
            return self._handle_panel(method, shared.group(1))
        if path == "/_gate/request" and method == "POST":
            return self._handle_request_access()
        if path == "/_gate/approve":
            return self._handle_action("approve", method == "POST")
        if path == "/_gate/deny":
            return self._handle_action("deny", method == "POST")
        if path.startswith(BUCKET_PATH):
            if ADMINS and method == "GET":
                name = admin_mode_name(method, self.path, key_from_path(path), self.headers)
                if name:
                    return self._admin_index(name)
            return self._send(405, self._page("Method not allowed",
                                              "<p>Only GET and HEAD are served on this host.</p>"))
        return self._send(404, self._page("Not found", "<p>Nothing here.</p>"))


# --------------------------------------------------------------------------------------------
# ACL access with a short cache (MinIO read is on every artifact request)
# --------------------------------------------------------------------------------------------
# acl_key -> (fetched_at, acl, err), least recently used first. Bounded: an entry lives at most
# ACL_CACHE_TTL seconds and the cache holds at most ACL_CACHE_MAX entries (oldest use evicted).
_acl_cache = OrderedDict()
_acl_lock = threading.Lock()


def _acl_cache_get(acl_key, now):
    with _acl_lock:
        hit = _acl_cache.get(acl_key)
        if hit is None:
            return None
        if now - hit[0] < ACL_CACHE_TTL:
            _acl_cache.move_to_end(acl_key)
            return hit
        del _acl_cache[acl_key]          # stale: never served again
        return None


def _acl_cache_put(acl_key, entry, now):
    with _acl_lock:
        _acl_cache[acl_key] = entry
        _acl_cache.move_to_end(acl_key)
        while _acl_cache:                # stale entries at the old end go first
            first = next(iter(_acl_cache.values()))
            if now - first[0] < ACL_CACHE_TTL:
                break
            _acl_cache.popitem(last=False)
        while len(_acl_cache) > ACL_CACHE_MAX:
            _acl_cache.popitem(last=False)


# read_acl's error for an ACL object that exists but is not valid JSON (an operator error):
# forwardAuth and plugin authz answer it like any other deny, never with a distinct reason.
ACL_MALFORMED = "malformed JSON"


def acl_fields_malformed(acl):
    """True when an ACL object sets a field to a type or value the gate cannot read: `owner`
    set but not a string, `users` or `groups` set but not a list, `expires` set but not a date
    _parse_expires can read (a number, a boolean, a list, an object, or a string such as
    "2020/01/01"). Such an ACL is unusable like one that is not JSON (read_acl and
    read_acl_for_write give ACL_MALFORMED): nobody is let in by it and no request is recorded
    for it. Fail closed on purpose: reading such a field anyway either breaks the request
    (`.lower()` on a number) or reads it another way than the publisher meant (the keys of an
    object as `users`; an `expires` that cannot be read as no expiry at all, which leaves open
    an artifact its publisher meant to close). An unset or empty value (null, "", 0, []) still
    means "none", and entries of the wrong type inside `users` and `groups` are skipped as
    before."""
    if not isinstance(acl, dict):
        return False
    owner, users, groups = acl.get("owner"), acl.get("users"), acl.get("groups")
    expires = acl.get("expires")
    return bool((owner and not isinstance(owner, str))
                or ("public" in acl and not isinstance(acl["public"], bool))
                or (users and not isinstance(users, list))
                or (groups and not isinstance(groups, list))
                or (expires and _parse_expires(expires) is None))


def read_acl(minio, key, now, bypass_cache=False):
    """Return (acl|None, error|None) for the ACL that governs `key` (acl_key_for). acl=None
    with no error means that object does not exist, or the key has no ACL at all (no artifact
    root): then nothing is read and decide() denies. An object that is not JSON (nested too
    deep for the parser included), whose JSON is `null`, or that sets a field to a type or
    value the gate cannot read (acl_fields_malformed), is (None, ACL_MALFORMED)."""
    acl_key = acl_key_for(key)
    if acl_key is None:
        return None, None
    if not bypass_cache:
        hit = _acl_cache_get(acl_key, now)
        if hit is not None:
            return hit[1], hit[2]
    err = None
    acl = None
    try:
        status, body = minio.get(acl_key)
        if status == 200:
            try:
                acl = json.loads(body)
            except (ValueError, RecursionError):
                # RecursionError: a body nested deeper than the parser goes is not JSON the gate
                # can read either (not a ValueError, so it would otherwise end the request)
                err = ACL_MALFORMED
            if acl is None and err is None:
                # an object that exists and says `null` is not "no ACL": refuse it like any
                # other unusable ACL (it would otherwise open a pub/ root it was meant to close)
                err = ACL_MALFORMED
            if err is None and acl_fields_malformed(acl):
                # e.g. `owner` set but not a string, or an `expires` that is not a date:
                # unusable like any malformed ACL
                acl, err = None, ACL_MALFORMED
        elif status != 404:
            err = f"HTTP {status}"
    except ConnectionError as e:
        err = str(e)
    if not bypass_cache:
        _acl_cache_put(acl_key, (now, acl, err), now)
    return acl, err


# Per-ACL-key locks serialising grant_access inside the process (ThreadingHTTPServer: two owners
# approving two requests for the same artifact at the same time). Writers outside the process
# (a publisher re-publishing the ACL, another gate replica) are covered by the conditional PUT
# (If-Match) in grant_access, not by this lock. The dict grows one entry per artifact root with
# an approved grant — bounded by the number of published artifacts (no eviction by design: a
# lock with waiters must not be dropped).
_grant_locks = {}
_grant_locks_guard = threading.Lock()


def _grant_lock(acl_key):
    with _grant_locks_guard:
        lock = _grant_locks.get(acl_key)
        if lock is None:
            lock = _grant_locks[acl_key] = threading.Lock()
        return lock


def read_acl_for_write(minio, acl_key):
    """(acl, etag, err) of one ACL object, read uncached for a conditional write. err is None
    only when the object exists, is a JSON object and came with an ETag (no ETag: no
    conditional write is possible, so the caller must not write)."""
    try:
        status, body, etag = minio.get_with_etag(acl_key)
    except ConnectionError as e:
        return None, None, str(e)
    if status == 404:
        return None, None, "missing"
    if status != 200:
        return None, None, f"HTTP {status}"
    try:
        acl = json.loads(body)
    except (ValueError, RecursionError):            # too deep to parse: as read_acl
        return None, None, ACL_MALFORMED
    if not isinstance(acl, dict):
        return None, None, "not a JSON object"
    if acl_fields_malformed(acl):
        return None, None, ACL_MALFORMED            # the decision reads it the same way
    if not etag:
        return None, None, "no ETag"
    return acl, etag, None


# A write that loses the race (412) is redone once on a fresh read; a second loss gives up.
GRANT_ATTEMPTS = 2

# grant_access notes after which the access list may or may not have been updated: the reply to
# the write was lost ("put failed: ...") or was a server error ("put HTTP 5xx": a store may
# fail after applying the write), and one re-read did not show the requester listed; or
# something unexpected was raised inside the grant ("unexpected <Class>", see _handle_action).
# Every other failed grant is known to have changed nothing: it stopped before the write, or
# the store refused the write with a 4xx status (412, 403, ...).
_GRANT_OUTCOME_UNKNOWN = ("put failed:", "unexpected ", "put HTTP 5")


def grant_outcome_unknown(note):
    """True when a failed grant may or may not have updated the access list."""
    return isinstance(note, str) and note.startswith(_GRANT_OUTCOME_UNKNOWN)


def _confirm_unknown_write(minio, acl_key, requester, failure, cause):
    """After an ACL write the store may or may not have applied (its reply was lost, or it was
    a server error; `failure` is the note for it, "put failed: ..." or "put HTTP 5xx"): one
    fresh read. (True, note) when the requester is listed now, so the grant happened (`cause`
    names what made the outcome unknown); else (False, "<failure>; ...") saying what the read
    found, and the outcome stays unknown."""
    acl, _etag, err = read_acl_for_write(minio, acl_key)
    if err is not None:
        return False, f"{failure}; the confirming read failed too: {err}"
    users = acl.get("users")
    if isinstance(users, list) and _ascii_fold(requester) in [_ascii_fold(u) for u in users
                                                             if isinstance(u, str)]:
        return True, f"added (confirmed by a re-read after {cause})"
    return False, f"{failure}; not listed on a re-read"


def ensure_ttl_rule(days):
    """Ask the expiry container for the rule `ttl-<days>d`; PanelError when it is not ensured."""
    if not LIFECYCLE_URL:
        raise panel.PanelError("store", "GATE_LIFECYCLE_URL is not set")
    req = urllib.request.Request(LIFECYCLE_URL.rstrip("/") + "/ttl-rule", method="POST",
                                 data=json.dumps({"days": days}).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            r.read()
    except (OSError, http.client.HTTPException) as e:
        raise panel.PanelError("store", f"the expiry rule was not ensured: {type(e).__name__}") from None


def _forget_acl(acl_key):
    with _acl_lock:
        _acl_cache.pop(acl_key, None)


def _canonical_grant_requester(requester, provider):
    """The entry to store in the ACL `users` list: a `google:...` requester (or any requester of
    a Google session) becomes the canonical `google:<ascii-lowercased-email>`; a Microsoft UPN
    is stored as given (existing behaviour); malformed or `#EXT#` identities are refused."""
    if not isinstance(requester, str) or not requester or refused_identity(requester):
        return None
    if provider == "google" or requester.startswith("google:"):
        addr = requester[len("google:"):] if requester.startswith("google:") else requester
        return canonical_google_identity(addr)
    return requester


# grant_access's note when the ACL has expired: nobody can open the artifact, so nothing is
# written (a known refusal, see grant_outcome_unknown).
GRANT_EXPIRED = "artifact expired"


def grant_access(minio, artifact_path, requester, now=None, provider="microsoft"):
    """Add `requester` to the ACL users of `artifact_path`. (ok, note).

    `requester` is the authenticated canonical identity (`google:<email>` for a Google session);
    with provider `google` (or any `google:` entry) it is stored in the canonical
    `google:<ascii-lowercased-email>` form, never a bare address, and only in `users` (never
    `owner`). A Microsoft UPN is stored as given.

    Writes only the ACL that governs the path (acl_key_for: the artifact root for u/ and g/,
    whatever the file's depth) and only when it already exists: an approval never creates an
    ACL object, and never writes one under pub/ (refused before any read). The write is a read-modify-write that cannot lose another writer's change:
      - serialised per ACL key inside the process (_grant_lock);
      - conditional against every other writer: the ACL is read with its ETag and written with
        If-Match, so the store refuses it (412) if the object changed in between; then it is
        read again, the requester added again and written once more; a second 412 gives up
        with (False, "put HTTP 412") and leaves the other writer's ACL as it is;
      - everything else in the ACL (owner, groups, expires, unknown fields) is written back as
        read, and the ACL keeps its tags (ttl, which drives its expiry): they are read before
        the write and sent with it; if they cannot be read, nothing is written;
      - a write whose reply is lost, or that the store answers with a 5xx (it may have applied
        it either way), is checked with one fresh read: the requester listed is a grant;
        anything else keeps the failure's note ("put failed: ..." or "put HTTP 5xx") and the
        outcome stays unknown (grant_outcome_unknown);
      - an ACL whose `expires` has passed (at `now`, default the current time) is not
        written: (False, GRANT_EXPIRED), since nobody can open the artifact any more."""
    key = key_from_path(artifact_path)
    if key is None or _bad_key(key):
        # a path the gate would never serve (dot segments, an ACL, gate state, a listing) never
        # gets an ACL written for it, whatever root acl_key_for would derive
        return False, "bad artifact path"
    if key.startswith(PUB_PREFIXES):
        # pub/ takes no access requests: the gate never writes a pub/ ACL (the S3 policy of its
        # user refuses it too), whatever ACL may exist there
        return False, "pub/ takes no access grants"
    acl_key = acl_key_for(key)
    if acl_key is None:
        return False, "no artifact root"
    stored_requester = _canonical_grant_requester(requester, provider)
    if stored_requester is None:
        return False, "bad requester identity"
    added = "added"
    with _grant_lock(acl_key):
        for _attempt in range(GRANT_ATTEMPTS):
            acl, etag, err = read_acl_for_write(minio, acl_key)    # write path: never the cache
            if err:
                return False, f"acl unreadable: {err}"
            exp = _parse_expires(acl.get("expires"))
            if exp is not None and (time.time() if now is None else now) > exp:
                return False, GRANT_EXPIRED
            users = acl.get("users") or []
            if not isinstance(users, list):
                return False, "acl unreadable: users is not a list"
            if _ascii_fold(stored_requester) in [_ascii_fold(u) for u in users
                                                 if isinstance(u, str)]:
                return True, "already listed"
            tags, terr = minio.get_tags_checked(acl_key)
            if terr:
                return False, f"acl tags unreadable: {terr}"
            acl["users"] = users + [stored_requester]
            try:
                status = minio.put(acl_key, json.dumps(acl, indent=2).encode(), "application/json",
                                   if_match=etag,
                                   tagging=urllib.parse.urlencode(sorted(tags.items())) or None)
            except ConnectionError as e:
                ok, note = _confirm_unknown_write(minio, acl_key, stored_requester, f"put failed: {e}",
                                                  "a lost reply")
                if not ok:
                    return False, note
                status, added = 200, note
                break
            if 500 <= status <= 599:
                # a server error: the store may have applied the write before failing
                ok, note = _confirm_unknown_write(minio, acl_key, stored_requester, f"put HTTP {status}",
                                                  f"HTTP {status}")
                if not ok:
                    return False, note
                status, added = 200, note
                break
            if status != 412:
                break
        if status not in (200, 204):
            return False, f"put HTTP {status}"
    with _acl_lock:
        _acl_cache.pop(acl_key, None)
    return True, added


# --------------------------------------------------------------------------------------------
MINIO = MinioClient(MINIO_ENDPOINT, MINIO_ACCESS_KEY, MINIO_SECRET_KEY, BUCKET, region=S3_REGION)
STATE = MinioStateStore(MINIO)
RATE_LIMITER = RateLimiter(STATE)
REQUESTER_LIMITER = RateLimiter(STATE, REQUESTER_RATE_LIMIT_MAX, RATE_LIMIT_WINDOW, per_requester=True)
REQUESTS = RequestStore(STATE)
PANEL = panel.Panel(MINIO, ensure_ttl_rule, _grant_lock, parse_identity_address, _parse_expires,
                    acl_fields_malformed, _forget_acl, time.time,
                    short_path)
NOTIFIER = SlackNotifier(SLACK_BOT_TOKEN) if SLACK_BOT_TOKEN else LogNotifier()


def _build_servers():
    """Build (public_server, auth_server) exactly as main() runs them, WITHOUT serving (PR #9
    review, Warning 5): tests can assert the gate_mode/port wiring of the real production path
    instead of hand-rolling servers that could drift from main(). main() owns the threads."""
    auth_server = ThreadingHTTPServer(("0.0.0.0", AUTH_LISTEN_PORT), GateHandler)
    auth_server.gate_mode = "auth"
    public_server = ThreadingHTTPServer(("0.0.0.0", LISTEN_PORT), GateHandler)
    public_server.gate_mode = "public"
    return public_server, auth_server


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    LOG.info("artifact-gate starting: host=%s bucket=%s oauth2=%s pub_prefixes=%s rate=%d/%ds "
             "requester_rate=%d/%ds owner_pending=%d token_ttl=%ds slack=%s anonymous_pub=%s "
             "plugin_prefix=%s",
             PUBLIC_HOST, BUCKET, OAUTH2_AUTH_URL, PUB_PREFIXES,
             RATE_LIMIT_MAX, RATE_LIMIT_WINDOW, REQUESTER_RATE_LIMIT_MAX, RATE_LIMIT_WINDOW,
             OWNER_PENDING_MAX, TOKEN_TTL, bool(SLACK_BOT_TOKEN),
             ANONYMOUS_PUB_ENABLED, PLUGIN_PREFIX)
    LOG.info("s3_region=%s upstream_signing=%s google_any_account=%s admins=%d short_urls=%s "
             "request_access=%s", S3_REGION, UPSTREAM_SIGNING, GOOGLE_ANY_ACCOUNT, len(ADMINS),
             SHORT_URLS, REQUEST_ACCESS)
    # Two listeners (see module docstring): the decision endpoint lives ONLY on the auth one.
    public_server, auth_server = _build_servers()
    if DEFAULT_VIEW_HEALTH is not None:
        # the default view's health check: one refresher thread, from the start, whatever the
        # traffic (DefaultViewHealth); until its first result every read is served plain
        LOG.info("default view: prefix=%s health=%s every %gs (deadline %gs)", DEFAULT_VIEW_PREFIX,
                 DEFAULT_VIEW_HEALTH.target(), DEFAULT_VIEW_HEALTH_TTL, DEFAULT_VIEW_HEALTH_DEADLINE)
        DEFAULT_VIEW_HEALTH.start()
    threading.Thread(target=auth_server.serve_forever, daemon=True).start()
    LOG.info("listening: public=%d (request-access) forwardAuth=%d (decision endpoint)",
             LISTEN_PORT, AUTH_LISTEN_PORT)
    public_server.serve_forever()


if __name__ == "__main__":
    main()
