"""Shared test support for the share directory (the Graph lookup of the owner-only Share feature).

Loaded by path from the test files (`tests/test_gate_directory.py`, and later `tests/test_gate_share.py`),
so it imports the same way under every form of the test runner:

    python3 -I -m unittest discover -s tests -p 'test_*.py'
    python3 -I -m unittest discover -s tests -p 'e2e_*.py'
    python3 -m unittest tests.test_gate_directory   (without -I: under -I the repository root is not on
                                                     sys.path, and tests/test_gate.py fails the same way)

Contents: `load_gate_with_env` (a fresh import of gate/gate.py with a given environment), `FakeGraph`
(loopback stand-ins for the login host and the Graph host, with call records and failure modes),
`FakeClock`, `FakeEtagStore` (S3-style conditional writes), the address vector table and the fixtures.
Every value is made up: UUIDs of the form 00000000-0000-4000-8000-0000000000NN, reserved domains
(example.com, example.org, example.net), made-up group slugs.
"""

import base64
import hashlib
import http.server
import importlib.util
import itertools
import json
import os
import re
import threading
import time
import urllib.parse

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
GATE_PATH = os.path.join(REPO_ROOT, "gate", "gate.py")

TENANT = "00000000-0000-4000-8000-000000000001"
CLIENT = "00000000-0000-4000-8000-000000000002"
FIXTURE_TOKEN = "fixture-access-token-0001"
FIXTURE_SECRET = "fixture-client-secret-0001"

# Read at import time by gate.py (required names and inert values), as tests/test_gate.py does.
_IMPORT_ENV = {
    "MINIO_ACCESS_KEY": "test-ak",
    "MINIO_SECRET_KEY": "test-sk-not-a-secret",
    "GATE_READ_ACCESS_KEY": "test-read-ak",
    "GATE_READ_SECRET_KEY": "test-read-sk-not-a-secret",
    "OAUTH2_AUTH_URL": "http://oauth2.test.invalid/oauth2-artifacts/auth",
    "HMAC_KEY_B64": base64.b64encode(b"k" * 32).decode(),
    "GATE_PORT": "0",
    "GATE_AUTH_PORT": "0",
}
_SHARE_PREFIXES = ("GATE_SHARE_", "GATE_GRAPH_")
_LOAD_IDS = itertools.count(1)


def load_gate_with_env(**env):
    """A fresh import of gate/gate.py with `env` in the process environment (the names are keyword
    arguments; None removes a name). Every GATE_SHARE_* and GATE_GRAPH_* variable that is not given is
    removed for the import, so no test inherits the runner's environment. Import errors propagate. The
    process environment is restored afterwards; the module keeps the values it read at import."""
    # Only the names this call sets are touched and restored: other threads (left by earlier tests)
    # may read the process environment at any time, so it is never cleared wholesale.
    changes = {name: None for name in os.environ if name.startswith(_SHARE_PREFIXES)}
    for name, value in _IMPORT_ENV.items():
        if name not in os.environ:
            changes[name] = value
    for name, value in env.items():
        changes[name] = None if value is None else str(value)
    saved = {name: os.environ.get(name) for name in changes}
    try:
        for name, value in changes.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
        spec = importlib.util.spec_from_file_location(f"artifact_gate_share_{next(_LOAD_IDS)}", GATE_PATH)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


class FakeClock:
    """A clock the test moves by hand. Pass it as `clock=` to the gate's counters, cache and client."""

    def __init__(self, start=1_000_000.0):
        self.now = float(start)

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _send(handler, status, body, headers=None):
    try:
        handler.send_response(status)
        for name, value in (headers or {}).items():
            handler.send_header(name, value)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.wfile.write(body)
    except (BrokenPipeError, ConnectionResetError):
        pass  # the client gave up (a timeout test); nothing to answer


def _json(handler, status, obj):
    _send(handler, status, json.dumps(obj).encode(), {"Content-Type": "application/json"})


def _public_user(user):
    """What Graph returns: the four fields the gate reads plus fields it must ignore."""
    return {
        "id": user.get("id", "fixture-object-id"),
        "userPrincipalName": user["userPrincipalName"],
        "displayName": user.get("displayName", ""),
        "mail": user.get("mail", user["userPrincipalName"]),
        "userType": "Member",
        "@odata.nextLink": "https://graph.example.invalid/v1.0/users?$skiptoken=fixture",
    }


def _handler_for(owner):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            owner._serve(self, "GET", b"")

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            owner._serve(self, "POST", self.rfile.read(length))

    return Handler


class FakeGraph:
    """A loopback stand-in for one of the two Graph hosts, on its own port.

    role "login": answers POST /<TENANT>/oauth2/v2.0/token with FIXTURE_TOKEN.
    role "api":   answers GET /v1.0/users/<upn> and GET /v1.0/users?$filter=mail eq '<addr>' from `users`
                  (a list of dicts with userPrincipalName, displayName and mail).

    Every request is recorded in `requests` as a dict: method, path (raw), query (raw), Authorization
    header and body bytes. `behaviour` (a dict) sets the next answers: `status` with `retry_after` (the
    Retry-After value) for every api request; `hang` (seconds the handler sleeps before it answers);
    `oversize` (a 2xx body of 64 KiB + 1 bytes); `redirect_to` (a 302 to that URL); `token_status` and
    `expires_in` (login). A failing token answer echoes the client secret in its error body, the
    worst case for the no-leak test. `on_request`, when set, is called with each record as it arrives.
    """

    def __init__(self, role, users=()):
        self.role = role
        self.users = [dict(u) for u in users]
        self.requests = []
        self.behaviour = {}
        self.on_request = None
        self._lock = threading.Lock()
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _handler_for(self))
        self._server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def calls(self, method=None, prefix=""):
        """The recorded requests, optionally of one method and with a path prefix."""
        with self._lock:
            return [r for r in self.requests
                    if (method is None or r["method"] == method) and r["path"].startswith(prefix)]

    def _serve(self, handler, method, body):
        parts = urllib.parse.urlsplit(handler.path)
        record = {"method": method, "path": parts.path, "query": parts.query,
                  "auth": handler.headers.get("Authorization"), "body": body}
        with self._lock:
            self.requests.append(record)
        if self.on_request is not None:
            self.on_request(record)
        b = dict(self.behaviour)
        if b.get("hang"):
            time.sleep(b["hang"])
        if b.get("redirect_to"):
            return _send(handler, 302, b"", {"Location": b["redirect_to"]})
        if b.get("oversize"):
            return _send(handler, 200, b"x" * (64 * 1024 + 1), {"Content-Type": "application/json"})
        if self.role == "login":
            return self._token(handler, parts.path, body, b)
        return self._users(handler, parts, b)

    def _token(self, handler, path, body, b):
        if path != f"/{TENANT}/oauth2/v2.0/token":
            return _json(handler, 404, {"error": "not_found"})
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        secret = (form.get("client_secret") or [""])[0]
        if b.get("token_status", 200) != 200:
            return _json(handler, b["token_status"], {
                "error": "invalid_client",
                "error_description": f"AADSTS7000215: the secret {secret} is not valid"})
        return _json(handler, 200, {"token_type": "Bearer", "expires_in": b.get("expires_in", 3600),
                                    "access_token": FIXTURE_TOKEN})

    def _users(self, handler, parts, b):
        if b.get("status"):
            headers = {"Retry-After": b["retry_after"]} if b.get("retry_after") else {}
            return _send(handler, b["status"], b"{}", headers)
        prefix = "/v1.0/users/"
        if parts.path.startswith(prefix):
            upn = urllib.parse.unquote(parts.path[len(prefix):])
            for user in self.users:
                if user["userPrincipalName"] == upn:
                    return _json(handler, 200, _public_user(user))
            return _json(handler, 404, {"error": {"code": "Request_ResourceNotFound"}})
        if parts.path == "/v1.0/users":
            query = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
            flt = (query.get("$filter") or [""])[0]
            match = re.fullmatch(r"mail eq '((?:[^']|'')*)'", flt)
            if match is None:
                return _json(handler, 400, {"error": {"code": "BadRequest"}})
            addr = match.group(1).replace("''", "'")
            hits = [_public_user(u) for u in self.users if u.get("mail") == addr]
            return _json(handler, 200, {"value": hits[:2]})
        return _json(handler, 404, {"error": {"code": "Request_ResourceNotFound"}})


def share_env(login, api, secret_file, **extra):
    """The environment of an enabled share directory aimed at two FakeGraph stubs. `extra` adds or
    overrides names (keyword arguments, e.g. GATE_SHARE_LOOKUP_BUDGET=5)."""
    env = {
        "GATE_SHARE_ENABLED": "true",
        "GATE_SHARE_DOMAINS": "example.com,example.org",
        "GATE_GRAPH_TENANT_ID": TENANT,
        "GATE_GRAPH_CLIENT_ID": CLIENT,
        "GATE_GRAPH_SECRET_FILE": secret_file,
        "GATE_GRAPH_LOGIN_OVERRIDE": login.url,
        "GATE_GRAPH_API_OVERRIDE": api.url,
    }
    env.update(extra)
    return env


def write_secret(directory, value):
    """A secret file in `directory` holding `value` (str or bytes); returns its absolute path."""
    path = os.path.join(directory, "client-secret")
    with open(path, "wb") as f:
        f.write(value if isinstance(value, bytes) else value.encode("utf-8"))
    return path


class FakeEtagStore:
    """In-memory objects with S3 conditional-write semantics: an ETag per object version, a PUT with
    `if_match` answers 412 unless the object is at that version, `put_with_etag` returns (status, etag)
    and `get_with_etag` returns (status, body, etag). Counts reads and writes for the refusal matrices."""

    def __init__(self, objects=None):
        self.objects = dict(objects or {})
        self.reads = 0
        self.writes = 0

    @staticmethod
    def etag_of(body):
        return '"%s"' % hashlib.sha256(body).hexdigest()[:32]

    def get_with_etag(self, key):
        self.reads += 1
        if key not in self.objects:
            return 404, b"", None
        body = self.objects[key]
        return 200, body, self.etag_of(body)

    def put_with_etag(self, key, data, if_match=None):
        current = self.objects.get(key)
        if if_match is not None and (current is None or self.etag_of(current) != if_match):
            return 412, None
        self.objects[key] = data
        self.writes += 1
        return 200, self.etag_of(data)


# One data table for the address grammar, so a later change can make another reader use the same
# file. Ported from the vectors of the directory tests of a sibling service (the Graph lookup and the
# resolver tests), with the domains rewritten to reserved ones. Each row: (label, raw input, the folded address, or None = refused).
ADDRESS_VECTORS = [
    ("plain", "alice@example.com", "alice@example.com"),
    ("mixed case", "Alice@Example.ORG", "alice@example.org"),
    ("apostrophe in the local part", "o'brien@example.com", "o'brien@example.com"),
    ("ASCII space and tab at the ends", " \talice@example.com\t ", "alice@example.com"),
    ("plus, dot, underscore, dash", "a.b+c_d-e@sub.example.com", "a.b+c_d-e@sub.example.com"),
    ("254 characters, the limit", "a" * 242 + "@example.com", "a" * 242 + "@example.com"),
    ("255 characters", "a" * 243 + "@example.com", None),
    ("Kelvin sign U+212A", "Klevin@example.com", None),
    ("capital I with dot U+0130", "İndex@example.com", None),
    ("dotless i U+0131", "ı@example.com", None),
    ("long s U+017F", "ſmith@example.com", None),
    ("fullwidth A U+FF21", "Ａlice@example.com", None),
    ("zero-width space U+200B inside", "ali​ce@example.com", None),
    ("NBSP at the start", " alice@example.com", None),
    ("NBSP inside", "ali ce@example.com", None),
    ("double dot in the local part", "a..b@example.com", None),
    ("double dot in the domain", "a@example..com", None),
    ("space inside", "a b@example.com", None),
    ("hash, guest-shaped", "partner#EXT#@example.com", None),
    ("percent escape", "a%2fb@example.com", None),
    ("percent in the domain", "a@exa%mple.com", None),
    ("slash", "a/b@example.com", None),
    ("question mark", "a?b@example.com", None),
    ("query suffix", "alice@example.com?$top=100", None),
    ("path traversal", "alice@example.com/../../me", None),
    ("dollar, a Graph option", "$search@example.com", None),
    ("injection filter", "a' or 'a'='a", None),
    ("quote, dash, no dot in the domain", "a'--@x", None),
    ("two at signs", "a@b@example.com", None),
    ("leading dot", ".alice@example.com", None),
    ("no domain", "alice", None),
    ("empty", "", None),
    ("not a string", 42, None),
]
