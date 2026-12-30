#!/usr/bin/env python3
"""End-to-end test of the gate HTTP layer against a fake MinIO and a fake oauth2-proxy, with no
cluster ( Covers: forwardAuth allow/deny/404/405, CSRF-bound request-access, rate limit,
GET-never-mutates approval, owner-only approval, single-use token, ACL grant on approve, the
default plugin view (redirect of an allowed, signed-in top-level navigation; everything else
unchanged), and the two-listener split : the gate runs with a PUBLIC listener (request-access)
and an AUTH listener (forwardAuth decision), so the tests run two gate servers and hit each
endpoint on its own listener.

Run:  python3 -I -m unittest discover -s tests -p 'e2e_*.py' -v
"""

import importlib.util
import base64
import hashlib
import io
import json
import logging
import os
import re
import socket
import sys
import threading
import time
import tracemalloc
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
from http import client as http_client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# ------------------------------------------------------------------ fake MinIO (path style) ----
# S3 write semantics the gate relies on: every object version has an ETag (sent on GET and
# HEAD), a PUT with If-Match answers 412 unless the object is still that version, and a PUT
# replaces the object's tag set (x-amz-tagging; none sent: untagged).
OBJECTS = {}
TAGS = {}          # key -> {tag: value}, served on GET <key>?tagging (ILM ttl)
OBJECTS_LOCK = threading.Lock()
LAST_MODIFIED = "Wed, 21 Oct 2026 07:28:00 GMT"
# key -> [callable, ...]: each GET of that key pops one and runs it after the answer's version
# is taken and before it is sent, i.e. another writer changes the object between that read
# and the reader's next request.
AFTER_GET = {}
PUTS = []          # (key, If-Match, x-amz-tagging, status) of every PUT
# (method, key) -> n: the next n answers to that request are cut short (Content-Length promises
# more than is sent, then the connection closes: the client gets http.client.IncompleteRead).
# method is "GET", "GET?tagging" or "PUT"; a cut PUT is still applied, as a store may do.
TRUNCATE = {}
# (method, key) -> [action, ...]: each such request pops the next action, before TRUNCATE is
# looked at. "ok" answers normally; "drop" closes the connection without any answer (a PUT is
# then NOT applied: the client cannot tell it from a reply lost after the write); "cut" is
# TRUNCATE's cut reply (a PUT is applied). A PUT may also get "<status>" (that status, NOT
# applied) or "applied <status>" (applied, then that status). method is "GET" or "PUT".
PLAN = {}
CTYPES = {}        # key -> Content-Type written by a PUT or a copy
MODIFIED = {}      # key -> Last-Modified of a copy (else LAST_MODIFIED)
LIFECYCLE = [b""]  # the bucket's lifecycle XML
LIST_PAGE = 3      # keys per ListObjectsV2 page, small so that pagination is exercised


def etag_of(body):
    return '"%s"' % hashlib.md5(body).hexdigest()


class MinioHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _key(self):
        path = urllib.parse.urlsplit(self.path).path
        return urllib.parse.unquote(path[len("/artifacts/"):])

    def _plan(self, method, key):
        with OBJECTS_LOCK:
            steps = PLAN.get((method, key))
            return steps.pop(0) if steps else "ok"

    def _drop(self):
        self.close_connection = True          # no status line at all: RemoteDisconnected

    def _cut(self, method, key):
        with OBJECTS_LOCK:
            n = TRUNCATE.get((method, key), 0)
            if n:
                TRUNCATE[(method, key)] = n - 1
        return bool(n)

    def _reply_cut(self, status, body, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body) + 16))
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _query(self):
        return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query,
                                           keep_blank_values=True))

    def _list(self, query):
        with OBJECTS_LOCK:
            keys = sorted(k for k in OBJECTS if k.startswith(query.get("prefix", ""))
                          and k > query.get("continuation-token", ""))
        page, more = keys[:LIST_PAGE], len(keys) > LIST_PAGE
        xml = ('<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
               + "".join(f"<Contents><Key>{k}</Key><LastModified>{MODIFIED.get(k, '2026-10-21')}"
                         "</LastModified></Contents>" for k in page)
               + f"<IsTruncated>{'true' if more else 'false'}</IsTruncated>"
               + (f"<NextContinuationToken>{page[-1]}</NextContinuationToken>" if more else "")
               + "</ListBucketResult>")
        self._reply(200, xml.encode())

    def do_DELETE(self):
        key, tagging = self._key(), "tagging" in self._query()
        step = self._plan("DELETE", key)
        if step != "ok":
            return self._reply(int(step), b"Refused")
        with OBJECTS_LOCK:
            TAGS.pop(key, None)
            if not tagging:
                OBJECTS.pop(key, None)
        self._reply(204, b"")

    def _copy(self, key, source):
        """As OVH: without tagging (or an empty one) the source's tags stay, a conditional copy
        is 501, and an error can arrive inside a 200."""
        if self.headers.get("x-amz-copy-source-if-match"):
            return self._reply(501, b"NotImplemented")
        step = self._plan("COPY", key)
        if step == "error200":
            return self._reply(200, b"<Error><Code>InternalError</Code></Error>")
        if step != "ok":
            return self._reply(int(step), b"Refused")
        source = urllib.parse.unquote(source)[len("/artifacts/"):]
        tagging = self.headers.get("x-amz-tagging")
        with OBJECTS_LOCK:
            if source not in OBJECTS:
                return self._reply(404, b"NoSuchKey")
            tags = (dict(urllib.parse.parse_qsl(tagging))
                    if tagging and self.headers.get("x-amz-tagging-directive") == "REPLACE"
                    else TAGS.get(source))
            OBJECTS[key] = OBJECTS[source]
            CTYPES[key] = self.headers.get("Content-Type")
            MODIFIED[key] = "Thu, 22 Oct 2026 07:28:00 GMT"
            if tags:
                TAGS[key] = dict(tags)
            else:
                TAGS.pop(key, None)
        self._reply(200, b"<CopyObjectResult><ETag>x</ETag></CopyObjectResult>")

    def do_GET(self):
        query = self._query()
        if "lifecycle" in query:
            return (self._reply(200, LIFECYCLE[0]) if LIFECYCLE[0] else
                    self._reply(404, b"<Error><Code>NoSuchLifecycleConfiguration</Code></Error>"))
        if "list-type" in query:
            return self._list(query)
        if "tagging" in query:
            key = self._key()
            with OBJECTS_LOCK:
                tags = TAGS.get(key)
                exists = key in OBJECTS
            if not exists:
                return self._reply(404, b"NoSuchKey")
            xml = ("<Tagging><TagSet>"
                   + "".join(f"<Tag><Key>{k}</Key><Value>{v}</Value></Tag>"
                             for k, v in (tags or {}).items())
                   + "</TagSet></Tagging>")
            if self._cut("GET?tagging", key):
                return self._reply_cut(200, xml.encode())
            return self._reply(200, xml.encode())
        key = self._key()
        step = self._plan("GET", key)
        if step == "drop":
            return self._drop()
        with OBJECTS_LOCK:
            body = OBJECTS.get(key)
            hooks = AFTER_GET.get(key)
            hook = hooks.pop(0) if hooks else None
        if hook is not None:
            hook()
        if body is None:
            return self._reply(404, b"NoSuchKey")
        if step == "cut" or self._cut("GET", key):
            return self._reply_cut(200, body, {"ETag": etag_of(body)})
        self._reply(200, body, {"ETag": etag_of(body), "Content-Type": CTYPES.get(key) or "text/html"})

    def do_HEAD(self):
        key = self._key()
        with OBJECTS_LOCK:
            body = OBJECTS.get(key)
        self.send_response(200 if body is not None else 404)
        if body is not None:
            self.send_header("Last-Modified", MODIFIED.get(key, LAST_MODIFIED))
            self.send_header("ETag", etag_of(body))
            self.send_header("Content-Type", CTYPES.get(key) or "text/html")
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()

    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        key = self._key()
        if "lifecycle" in self._query():
            LIFECYCLE[0] = body
            return self._reply(200, b"")
        if self.headers.get("x-amz-copy-source"):
            return self._copy(key, self.headers["x-amz-copy-source"])
        step = self._plan("PUT", key)
        if step == "drop":
            return self._drop()
        if step not in ("ok", "cut"):
            applied, _, code = step.rpartition(" ")
            with OBJECTS_LOCK:
                if applied == "applied":
                    OBJECTS[key] = body
                PUTS.append((key, self.headers.get("If-Match"), self.headers.get("x-amz-tagging"),
                             int(code)))
            return self._reply(int(code), b"InternalError" if code.startswith("5") else b"Refused")
        if_match, tagging = self.headers.get("If-Match"), self.headers.get("x-amz-tagging")
        with OBJECTS_LOCK:
            current = OBJECTS.get(key)
            if ((if_match is not None and (current is None or etag_of(current) != if_match))
                    or (self.headers.get("If-None-Match") == "*" and current is not None)):
                status = 412
            else:
                status = 200
                OBJECTS[key] = body
                if tagging:
                    TAGS[key] = dict(urllib.parse.parse_qsl(tagging))
                else:
                    TAGS.pop(key, None)
            PUTS.append((key, if_match, tagging, status))
        if step == "cut" or self._cut("PUT", key):
            return self._reply_cut(status, b"")
        self._reply(status, b"" if status == 200 else b"PreconditionFailed")

    def _reply(self, status, body, headers=None):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# ------------------------------------------------------------- fake oauth2-proxy /auth ---------
# (email, groups[, send_email_header]) — send_email defaults True; False makes the fake proxy
# answer 202 with ONLY X-Auth-Request-Preferred-Username, the misconfiguration the gate must fail
# closed on (identity comes from X-Auth-Request-Email ONLY).
# Display names: the real proxy (--set-authorization-header) returns the session's id_token in
# the Authorization header of its 202; the gate derives the provider from its connector claim
# and reads its `name` claim only for display.
NAMES = {"alice": "Alice Example", "bob": "Bob Example"}


def _fake_id_token(email, name=None, connector="microsoft", email_verified=True,
                   token_email=None, include_connector=True, signature="sig"):
    b = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).decode().rstrip("=")
    claims = {"email": token_email if token_email is not None else email,
              "email_verified": email_verified}
    if connector is not None:
        claims["federated_claims"] = {"connector_id": connector}
    if not include_connector:
        claims.pop("federated_claims", None)
    if name is not None:
        claims["name"] = name
    return f"{b({'alg': 'none'})}.{b(claims)}.{signature}"


USERS = {"alice": ("alice@example.com", ""),            # no groups claim (overage-ish)
         "bob": ("bob@example.com", "11111111-2222-4333-8444-555555555555"),
         "owner": ("owner@example.com", ""),
         "prefonly": ("prefonly@example.com", "", False)}


PROXY_CALLS = [0]   # /auth requests the fake proxy answered (any outcome)


class ProxyHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        PROXY_CALLS[0] += 1
        if not self.path.startswith("/oauth2-artifacts/auth"):
            self.send_error(404)
            return
        sid = dict(p.split("=", 1) for p in (self.headers.get("Cookie") or "").split("; ") if "=" in p)
        name = sid.get("sid", "")
        bearer = self.headers.get("Authorization") or ""
        if not name and bearer.startswith("Bearer "):
            name = bearer[len("Bearer "):]   # scripted checks present an id_token, no cookie
        u = USERS.get(name)
        if not u:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(202)
        send_email = not (len(u) > 2 and not u[2])
        connector = u[3] if len(u) > 3 else "microsoft"
        token_opts = u[4] if len(u) > 4 and isinstance(u[4], dict) else {}
        if not send_email:
            self.send_header("X-Auth-Request-Preferred-Username", u[0])
        else:
            self.send_header("X-Auth-Request-Email", u[0])
            # every valid session answer carries the broker id_token (its connector claim is
            # where the gate derives the provider from)
            tok = _fake_id_token(u[0], NAMES.get(name), connector=connector, **token_opts)
            self.send_header("Authorization", f"Bearer {tok}")
        if u[1]:
            self.send_header("X-Auth-Request-Groups", u[1])
        self.send_header("Content-Length", "0")
        self.end_headers()


def serve(handler, mode=None):
    s = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    if mode is not None:
        s.gate_mode = mode   # "public" | "auth" — mirrors gate.main()
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def http(url, method="GET", data=None, headers=None, cookie=None):
    body = data.encode() if isinstance(data, str) else data
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8", "replace"), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), dict(e.headers)


class E2ETest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.minio = serve(MinioHandler)
        cls.proxy = serve(ProxyHandler)
        mport = cls.minio.server_address[1]
        pport = cls.proxy.server_address[1]
        # env BEFORE importing the gate module (it reads config at import time)
        os.environ.update({
            "MINIO_ENDPOINT": f"http://127.0.0.1:{mport}",
            "MINIO_ACCESS_KEY": "gate", "MINIO_SECRET_KEY": "gate-secret",
            "GATE_READ_ACCESS_KEY": "reader", "GATE_READ_SECRET_KEY": "reader-secret",
            "OAUTH2_AUTH_URL": f"http://127.0.0.1:{pport}/oauth2-artifacts/auth",
            "HMAC_KEY_B64": "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=",  # 32 bytes, test-only fixture key
            "SLACK_BOT_TOKEN": "",  # -> LogNotifier (no external calls)
            "PUBLIC_HOST": "artifacts.test.invalid",
            "GATE_RATE_LIMIT_MAX": "2", "GATE_RATE_LIMIT_WINDOW_SECONDS": "3600",
            "GATE_MICROSOFT_DOMAINS": "example.com",
            "GATE_GOOGLE_DOMAINS": "example.org",
            "GATE_DEX_CONNECTOR_MICROSOFT": "microsoft",
            "GATE_DEX_CONNECTOR_GOOGLE": "google",
        })
        sys.path.insert(0, os.path.join(ROOT, "gate"))   # gate.py imports s3client (CI runs -I)
        spec = importlib.util.spec_from_file_location("gate_e2e", os.path.join(ROOT, "gate", "gate.py"))
        cls.gate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.gate)
        cls.gate._acl_cache.clear()
        # Two listeners, like gate.main(): public = request-access surface (the port the public
        # IngressRoute points at), auth = forwardAuth decision endpoint only (Warning 2).
        cls.gate_public = serve(cls.gate.GateHandler, "public")
        cls.base = f"http://127.0.0.1:{cls.gate_public.server_address[1]}"
        cls.gate_auth = serve(cls.gate.GateHandler, "auth")
        cls.auth_base = f"http://127.0.0.1:{cls.gate_auth.server_address[1]}"

    def setUp(self):
        global OBJECTS
        with OBJECTS_LOCK:
            OBJECTS.clear()
            TAGS.clear()
            AFTER_GET.clear()
            PUTS.clear()
            TRUNCATE.clear()
            PLAN.clear()
            CTYPES.clear()
            MODIFIED.clear()
            LIFECYCLE[0] = b""
        self.gate._acl_cache.clear()
        # pub artifact without ACL; private artifact with ACL (owner + bob's group); ACL for it
        OBJECTS["pub/free/index.html"] = b"<h1>free</h1>"
        OBJECTS["u/secret/report.html"] = b"<h1>secret</h1>"
        OBJECTS["u/secret/.acl.json"] = json.dumps({
            "owner": "owner@example.com", "users": ["alice@example.com"],
            "groups": ["11111111-2222-4333-8444-555555555555"], "expires": None}).encode()

    # -- forwardAuth ---------------------------------------------------------------
    def auth(self, uri, sid, method="GET"):
        # traefik's forwardAuth targets the DECISION listener (auth_base), never the public one.
        return http(self.auth_base + "/_gate/auth",
                    headers={"X-Forwarded-Method": method, "X-Forwarded-Uri": uri},
                    cookie=f"sid={sid}" if sid else None)

    def test_pub_no_acl_any_signed_in(self):
        st, _, _ = self.auth("/artifacts/pub/free/index.html", "alice")
        self.assertEqual(st, 200)

    def test_allowed_but_missing_object_gets_deny_page_not_minio_404(self):
        # Regression (found live): decide() allows pub/ objects without an ACL BEFORE
        # checking existence, so a nonexistent pub/ object passed forwardAuth and the client saw
        # MinIO's NoSuchKey XML — an existence leak. On allow the gate must HEAD the object and
        # answer the deny page when it is not there (same page as "not allowed").
        for uri in ("/artifacts/pub/free/does-not-exist.html",        # pub, no ACL, allowed-first
                    "/artifacts/u/secret/does-not-exist.html"):     # ACL allows alice, object absent
            st, body, _ = self.auth(uri, "alice")
            self.assertEqual(st, 403, uri)
            self.assertIn("Access required", body, uri)

    def _auth_h(self, uri, sid, host="artifacts.test.invalid", method="GET"):
        return http(self.auth_base + "/_gate/auth",
                    headers={"X-Forwarded-Method": method, "X-Forwarded-Uri": uri,
                             "X-Forwarded-Host": host},
                    cookie=f"sid={sid}" if sid else None)

    def test_allow_signs_the_upstream_read(self):
        # MinIO has no anonymous read outside pub/: on ALLOW the gate returns SigV4 headers the
        # proxy copies onto the upstream request. They must bind method, Host and path.
        uri = "/artifacts/u/secret/report.html"
        for method in ("GET", "HEAD"):
            st, _, h = self._auth_h(uri, "alice", host="reports.example.org", method=method)
            self.assertEqual(st, 200)
            auth = h.get("Authorization", "")
            # finding 4: the dedicated read-signing user, never the gate (ACL/state) user
            self.assertTrue(auth.startswith("AWS4-HMAC-SHA256 Credential=reader/"), auth)
            self.assertNotIn("Credential=gate/", auth)
            self.assertIn("SignedHeaders=host;x-amz-content-sha256;x-amz-date", auth)
            want = self.gate.sigv4_headers(method, "reports.example.org", uri, [], None, b"",
                                           "reader", "reader-secret", amzdate=h["X-Amz-Date"])
            self.assertEqual(auth, want["Authorization"])
            self.assertEqual(h["X-Amz-Content-Sha256"], want["x-amz-content-sha256"])

    def test_deny_and_401_carry_no_signature(self):
        USERS["carol3"] = ("carol3@example.com", "aaaa")
        for sid, code in (("carol3", 403), (None, 401)):
            st, _, h = self._auth_h("/artifacts/u/secret/report.html", sid)
            self.assertEqual(st, code)
            self.assertNotIn("Authorization", h)
            self.assertNotIn("X-Amz-Date", h)

    def test_s3_subresource_or_override_query_refused(self):
        for q in ("response-content-type=text/html", "Response-Content-Disposition=x",
                  "tagging", "versionId=abc", "X-Amz-Expires=60"):
            st, _, h = self._auth_h("/artifacts/u/secret/report.html?" + q, "alice")
            self.assertEqual(st, 404, q)
            self.assertNotIn("Authorization", h, q)

    def test_query_allow_list_every_query_refused(self):
        # finding 1: ?lambdaArn= used to reach MinIO's GetObjectLambdaHandler signed by the
        # gate. The allow-list is empty: every query form answers the same 404, unsigned, for an
        # allowed reader (alice) on GET and HEAD.
        for q in ("lambdaArn=arn:minio:s3-object-lambda::x:webhook", "acl", "ACL", "%61cl",
                  "acl%00", "%20acl", "acl&acl", "v=1&v=2", "acl;x=1", ";", "", "v=2&tab="):
            for method in ("GET", "HEAD"):
                st, _, h = self._auth_h("/artifacts/u/secret/report.html?" + q, "alice",
                                        method=method)
                self.assertEqual(st, 404, (q, method))
                self.assertNotIn("Authorization", h, q)
                self.assertNotIn("X-Amz-Date", h, q)
        # the same read without a query is still allowed and signed
        st, _, h = self._auth_h("/artifacts/u/secret/report.html", "alice")
        self.assertEqual(st, 200)
        self.assertIn("Authorization", h)

    def test_client_s3_headers_refused_before_signing(self):
        # finding 5: x-amz-*/x-minio-* from the visitor are refused (400) before identity or
        # signing, for allowed readers too, and nothing is signed.
        for hdr, val in (("X-Amz-Server-Side-Encryption-Customer-Algorithm", "AES256"),
                         ("X-Amz-Checksum-Mode", "ENABLED"), ("x-amz-date", "20260101T000000Z"),
                         ("X-Minio-Extract", "true"), ("X-MINIO-Source-Proxy-Request", "true")):
            st, body, h = http(self.auth_base + "/_gate/auth",
                               headers={"X-Forwarded-Method": "GET",
                                        "X-Forwarded-Uri": "/artifacts/u/secret/report.html",
                                        hdr: val},
                               cookie="sid=alice")
            self.assertEqual(st, 400, hdr)
            self.assertNotIn("Authorization", h, hdr)
            self.assertNotIn("X-Amz-Date", h, hdr)
        # anonymous with the header: refused the same way (before the identity call)
        st, _, _ = http(self.auth_base + "/_gate/auth",
                        headers={"X-Forwarded-Method": "GET",
                                 "X-Forwarded-Uri": "/artifacts/u/secret/report.html",
                                 "X-Amz-Checksum-Mode": "ENABLED"})
        self.assertEqual(st, 400)

    def test_anonymous_gets_401(self):
        st, _, _ = self.auth("/artifacts/pub/free/index.html", None)
        self.assertEqual(st, 401)

    def test_private_acl_user_allowed(self):
        st, _, _ = self.auth("/artifacts/u/secret/report.html", "alice")
        self.assertEqual(st, 200)

    def test_private_acl_group_member_allowed(self):
        st, _, _ = self.auth("/artifacts/u/secret/report.html", "bob")
        self.assertEqual(st, 200)

    def test_private_acl_non_member_denied_with_page(self):
        # owner user has no groups claim -> group-only ACL denies (overage rule), but owner is
        # listed? owner@ is not in users; use a user not in the ACL at all:
        USERS["carol"] = ("carol@example.com", "aaaa")
        st, body, _ = self.auth("/artifacts/u/secret/report.html", "carol")
        self.assertEqual(st, 403)
        self.assertIn("Request access", body)
        self.assertIn("u/secret/report.html", body)

    def test_missing_artifact_same_403_page_as_denied(self):
        USERS["carol2"] = ("carol2@example.com", "aaaa")
        st1, b1, _ = self.auth("/artifacts/u/secret/report.html", "carol2")
        st2, b2, _ = self.auth("/artifacts/u/secret/does-not-exist.html", "carol2")
        self.assertEqual((st1, st2), (403, 403))
        # identical shape: both pages only echo the path the visitor asked for (no new info) and
        # both offer Request access; nothing distinguishes "missing" from "not allowed".
        self.assertIn("Request access", b2)
        self.assertIn("does-not-exist", b2)  # the requested path itself is shown (not a leak)

    def test_acl_file_never_served(self):
        st, _, _ = self.auth("/artifacts/u/secret/.acl.json", "alice")
        self.assertEqual(st, 404)

    def test_state_prefix_never_served(self):
        st, _, _ = self.auth("/artifacts/_gate/req/deadbeef.json", "alice")
        self.assertEqual(st, 404)

    def test_dir_listing_path_404(self):
        st, _, _ = self.auth("/artifacts/pub/free/", "alice")
        self.assertEqual(st, 404)

    def test_non_get_head_405(self):
        st, _, _ = self.auth("/artifacts/pub/free/index.html", "alice", method="DELETE")
        self.assertEqual(st, 405)

    def test_direct_write_on_artifacts_path_405(self):
        st, _, _ = http(self.base + "/artifacts/pub/free/index.html", method="PUT", data=b"x",
                        cookie="sid=alice")
        self.assertEqual(st, 405)

    def test_spoofed_x_auth_request_headers_ignored(self):
        # client sends its own X-Auth-Request-Email; gate must ask oauth2-proxy (no cookie -> 401)
        st, _, _ = http(self.auth_base + "/_gate/auth",
                        headers={"X-Forwarded-Method": "GET",
                                 "X-Forwarded-Uri": "/artifacts/u/secret/report.html",
                                 "X-Auth-Request-Email": "alice@example.com"})
        self.assertEqual(st, 401)

    # -- listener split  ------------------------------------
    def test_auth_endpoint_not_served_on_public_listener(self):
        # The public route (8080) can never drive the decision: even a well-formed forwardAuth
        # request with a valid session 404s on the public listener, so a misrouted IngressRoute
        # cannot reach /_gate/auth through the public surface.
        st, _, _ = http(self.base + "/_gate/auth",
                        headers={"X-Forwarded-Method": "GET",
                                 "X-Forwarded-Uri": "/artifacts/u/secret/report.html"},
                        cookie="sid=alice")
        self.assertEqual(st, 404)

    def test_public_endpoints_not_served_on_auth_listener(self):
        # The decision listener serves ONLY /_gate/auth: the public request-access surface
        # (request/approve/deny) is not reachable there.
        st, _, _ = http(self.auth_base + "/_gate/request", method="POST",
                       data=urllib.parse.urlencode({"csrf": "x", "artifact": "/artifacts/a"}),
                       headers={"Content-Type": "application/x-www-form-urlencoded"},
                       cookie="sid=alice")
        self.assertEqual(st, 404)
        st, _, _ = http(self.auth_base + "/_gate/approve?token=whatever", cookie="sid=owner")
        self.assertEqual(st, 404)
        st, _, _ = http(self.auth_base + "/_gate/deny", method="POST",
                       data=urllib.parse.urlencode({"token": "whatever"}),
                       headers={"Content-Type": "application/x-www-form-urlencoded"},
                       cookie="sid=owner")
        self.assertEqual(st, 404)

    def test_proxy_202_without_email_fails_closed(self):
        # Warning 1: a 202 carrying only X-Auth-Request-Preferred-Username is NOT an identity —
        # the gate fails closed with 500, it never logs the visitor in.
        st, _, _ = self.auth("/artifacts/pub/free/index.html", "prefonly")
        self.assertEqual(st, 500)

    # -- request access + approval flow --------------------------------------------
    def test_full_request_approve_flow(self):
        USERS["dave"] = ("dave@example.com", "aaaa")
        # 1) dave hits the deny page and extracts the CSRF token
        st, page, _ = self.auth("/artifacts/u/secret/report.html", "dave")
        self.assertEqual(st, 403)
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        # 2) dave requests access
        st, page, _ = http(self.base + "/_gate/request", method="POST",
                           data=urllib.parse.urlencode({"csrf": csrf,
                                                        "artifact": "/artifacts/u/secret/report.html"}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=dave")
        self.assertEqual(st, 200)
        self.assertIn("Request sent", page)
        # 3) the request landed in state with owner + pending
        with OBJECTS_LOCK:
            req_keys = [k for k in OBJECTS if k.startswith("_gate/req/")]
        self.assertEqual(len(req_keys), 1)
        rec = json.loads(OBJECTS[req_keys[0]])
        self.assertEqual(rec["status"], "pending")
        self.assertEqual(rec["requester"], "dave@example.com")
        # 4) owner opens the GET link -> confirmation page, state unchanged (GET never mutates)
        token = self.gate.make_action_token(rec["id"], "approve", self.gate._KEY, 1_800_000_000)
        url = self.base + "/_gate/approve?token=" + urllib.parse.quote(token, safe="")
        st, page, _ = http(url, cookie="sid=owner")
        self.assertEqual(st, 200)
        self.assertIn("Confirm", page)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[req_keys[0]])["status"], "pending")
        # 5) a non-owner cannot act: alice (listed user) gets 403
        st, _, _ = http(url, method="POST", data=urllib.parse.urlencode({"token": token}),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        cookie="sid=alice")
        self.assertEqual(st, 403)
        # 6) owner POSTs -> approved, ACL updated
        st, page, _ = http(url, method="POST", data=urllib.parse.urlencode({"token": token}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=owner")
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[req_keys[0]])["status"], "approve")
            acl = json.loads(OBJECTS["u/secret/.acl.json"])
        self.assertIn("dave@example.com", acl["users"])
        # 7) token is now single-use: replay fails
        st, body, _ = http(url, method="POST", data=urllib.parse.urlencode({"token": token}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=owner")
        self.assertEqual(st, 410)
        self.assertIn("already <b>approved</b>", body,
                      "replay page must read 'already approved', not the raw action verb")
        # 8) dave can now read (forwardAuth allows)
        st, _, _ = self.auth("/artifacts/u/secret/report.html", "dave")
        self.assertEqual(st, 200)

    def test_deny_flow_leaves_acl_untouched(self):
        USERS["erin"] = ("erin@example.com", "aaaa")
        st, page, _ = self.auth("/artifacts/u/secret/report.html", "erin")
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        st, _, _ = http(self.base + "/_gate/request", method="POST",
                       data=urllib.parse.urlencode({"csrf": csrf,
                                                    "artifact": "/artifacts/u/secret/report.html"}),
                       headers={"Content-Type": "application/x-www-form-urlencoded"},
                       cookie="sid=erin")
        with OBJECTS_LOCK:
            rec = json.loads(OBJECTS[next(k for k in OBJECTS if k.startswith("_gate/req/"))])
        acl_before = OBJECTS["u/secret/.acl.json"]
        token = self.gate.make_action_token(rec["id"], "deny", self.gate._KEY, 1_800_000_000)
        st, _, _ = http(self.base + "/_gate/deny", method="POST",
                        data=urllib.parse.urlencode({"token": token}),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        cookie="sid=owner")
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            self.assertEqual(OBJECTS["u/secret/.acl.json"], acl_before)
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rec['id']}.json"])["status"], "deny")

    def _pending_request(self, requester):
        rid = self.gate.REQUESTS.create(requester, "/artifacts/u/secret/report.html",
                                        "owner@example.com", 1_800_000_000)
        return rid

    def _post_action(self, endpoint, token):
        return http(self.base + f"/_gate/{endpoint}", method="POST",
                    data=urllib.parse.urlencode({"token": token}),
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    cookie="sid=owner")

    def test_deny_token_cannot_approve(self):
        # finding 3: the token's `act` binds the endpoint. A deny token POSTed (or opened) on
        # /_gate/approve is refused with 410: no state change, no ACL grant.
        rid = self._pending_request("frank@example.com")
        acl_before = OBJECTS["u/secret/.acl.json"]
        token = self.gate.make_action_token(rid, "deny", self.gate._KEY, 1_800_000_000)
        st, body, _ = self._post_action("approve", token)
        self.assertEqual(st, 410)
        self.assertIn("Link invalid", body)
        st, _, _ = http(self.base + "/_gate/approve?token=" + urllib.parse.quote(token, safe=""),
                        cookie="sid=owner")
        self.assertEqual(st, 410)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
            self.assertEqual(OBJECTS["u/secret/.acl.json"], acl_before)
        # the right endpoint still works with the same token
        st, _, _ = self._post_action("deny", token)
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "deny")
            self.assertEqual(OBJECTS["u/secret/.acl.json"], acl_before)

    def test_approve_token_cannot_deny(self):
        # finding 3, other direction: an approve token on /_gate/deny is refused (410)
        rid = self._pending_request("grace@example.com")
        token = self.gate.make_action_token(rid, "approve", self.gate._KEY, 1_800_000_000)
        st, _, _ = self._post_action("deny", token)
        self.assertEqual(st, 410)
        st, _, _ = http(self.base + "/_gate/deny?token=" + urllib.parse.quote(token, safe=""),
                        cookie="sid=owner")
        self.assertEqual(st, 410)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
        st, _, _ = self._post_action("approve", token)
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "approve")
            self.assertIn("grace@example.com",
                          json.loads(OBJECTS["u/secret/.acl.json"])["users"])

    # -- the approval's ACL write: conditional (If-Match), keeps the ttl tag, never a false
    #    "approved" -------------------------------------------------------------------
    def record_notifications(self):
        sent = []

        class Recorder:
            def send(self, email, text):
                sent.append((email, text))
                return True, "ok"
        patch = mock.patch.object(self.gate, "NOTIFIER", Recorder())
        patch.start()
        self.addCleanup(patch.stop)
        return sent

    @staticmethod
    def other_writer_adds(user):
        def write():                          # runs under OBJECTS_LOCK: a plain overwrite
            acl = json.loads(OBJECTS["u/secret/.acl.json"])
            acl["users"].append(user)
            OBJECTS["u/secret/.acl.json"] = json.dumps(acl).encode()
        return write

    def _approve(self, requester):
        rid = self._pending_request(requester)
        token = self.gate.make_action_token(rid, "approve", self.gate._KEY, int(time.time()))
        return rid, token

    def test_approval_race_first_put_412_retry_keeps_both_writers(self):
        sent = self.record_notifications()
        rid, token = self._approve("ivan@example.com")
        with OBJECTS_LOCK:
            AFTER_GET["u/secret/.acl.json"] = [self.other_writer_adds("other@example.com")]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        acl_puts = [(st_, bool(im)) for k, im, _t, st_ in PUTS if k == "u/secret/.acl.json"]
        self.assertEqual(acl_puts, [(412, True), (200, True)])     # conditional both times
        acl = json.loads(OBJECTS["u/secret/.acl.json"])
        self.assertEqual(acl["users"], ["alice@example.com", "other@example.com", "ivan@example.com"])
        self.assertEqual((acl["owner"], acl["groups"]),
                         ("owner@example.com", ["11111111-2222-4333-8444-555555555555"]))
        self.assertEqual(len(sent), 1)
        self.assertIn("approved", sent[0][1])

    def test_approval_that_loses_twice_is_never_reported_approved(self):
        sent = self.record_notifications()
        log = self.capture_log()
        rid, token = self._approve("judy@example.com")
        with OBJECTS_LOCK:
            AFTER_GET["u/secret/.acl.json"] = [self.other_writer_adds("o1@example.com"),
                                               self.other_writer_adds("o2@example.com")]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503)
        self.assertIn("Access not granted", page)
        self.assertNotIn("Request approved", page)
        self.assertEqual(sent, [])                                # the requester is told nothing
        self.assertIn("ACL write failed: put HTTP 412", log.getvalue())
        acl = json.loads(OBJECTS["u/secret/.acl.json"])           # the other writer's ACL, as written
        self.assertEqual(acl["users"], ["alice@example.com", "o1@example.com", "o2@example.com"])
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
        # re-decidable: the same link works once the write can go through
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        self.assertIn("judy@example.com", json.loads(OBJECTS["u/secret/.acl.json"])["users"])
        self.assertEqual(len(sent), 1)
        self.assertIn("approved", sent[0][1])

    def test_approval_without_a_readable_acl_is_never_reported_approved(self):
        sent = self.record_notifications()
        log = self.capture_log()
        rid, token = self._approve("kim@example.com")
        with OBJECTS_LOCK:
            del OBJECTS["u/secret/.acl.json"]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503)
        self.assertIn("Access not granted", page)
        self.assertEqual(sent, [])
        self.assertIn("ACL write failed: acl unreadable: missing", log.getvalue())
        self.assertNotIn("u/secret/.acl.json", OBJECTS)            # never created
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")

    def test_approval_keeps_the_acl_ttl_tag(self):
        with OBJECTS_LOCK:
            TAGS["u/secret/.acl.json"] = {"ttl": "7"}
        rid, token = self._approve("lena@example.com")
        st, _, _ = self._post_action("approve", token)
        self.assertEqual(st, 200)
        self.assertIn("lena@example.com", json.loads(OBJECTS["u/secret/.acl.json"])["users"])
        self.assertEqual(TAGS.get("u/secret/.acl.json"), {"ttl": "7"})
        self.assertEqual([t for k, _im, t, _st in PUTS if k == "u/secret/.acl.json"], ["ttl=7"])

    # a store reply cut short (http.client.IncompleteRead, not an OSError) on any request of the
    # grant, or any other unexpected exception, is a failed grant like the others: 503, request
    # back to pending, no message, one clean log line; the same link works once the store does
    def _approval_with_a_cut_store_reply(self, method):
        sent = self.record_notifications()
        log = self.capture_log()
        acl_key = "u/secret/.acl.json"
        with OBJECTS_LOCK:
            TAGS[acl_key] = {"ttl": "7"}
            TRUNCATE[(method, acl_key)] = 1
        rid, token = self._approve("sam@example.com")
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self.assertIn("Access not granted", page)
        self.assertEqual(sent, [])
        with OBJECTS_LOCK:
            self.assertEqual(TRUNCATE[(method, acl_key)], 0)        # the cut reply was sent
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
        lines = [ln for ln in log.getvalue().splitlines() if "ACL write failed" in ln]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn(": IncompleteRead (requester=sam@example.com", lines[0])
        for leak in ("more expected", "bytes read", "alice@example.com", '"users"'):
            self.assertNotIn(leak, lines[0])
        st, page, _ = self._post_action("approve", token)      # the store answers in full again
        self.assertEqual(st, 200, page)
        acl = json.loads(OBJECTS[acl_key])
        self.assertEqual(acl["users"].count("sam@example.com"), 1)
        self.assertEqual(TAGS[acl_key], {"ttl": "7"})
        self.assertEqual(len(sent), 1)
        self.assertIn("approved", sent[0][1])
        return lines[0]

    def test_cut_reply_on_the_acl_read_is_a_failed_grant(self):
        line = self._approval_with_a_cut_store_reply("GET")
        self.assertIn("acl unreadable: minio GET u/secret/.acl.json: IncompleteRead", line)

    def test_cut_reply_on_the_tag_read_is_a_failed_grant(self):
        line = self._approval_with_a_cut_store_reply("GET?tagging")
        self.assertIn("acl tags unreadable: minio GET u/secret/.acl.json: IncompleteRead", line)

    def test_cut_reply_on_an_applied_acl_write_is_confirmed_by_a_re_read(self):
        # the store applied the write but its reply was cut: one fresh read finds the requester
        # listed, so the first click already approves, with one write and one message
        sent = self.record_notifications()
        log = self.capture_log()
        acl_key = "u/secret/.acl.json"
        with OBJECTS_LOCK:
            TAGS[acl_key] = {"ttl": "7"}
            TRUNCATE[("PUT", acl_key)] = 1
        rid, token = self._approve("sam@example.com")
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        self.assertIn("<title>Request approved</title>", page)
        with OBJECTS_LOCK:
            self.assertEqual(TRUNCATE[("PUT", acl_key)], 0)        # the cut reply was sent
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "approve")
            self.assertEqual([s for k, _im, _t, s in PUTS if k == acl_key], [200])
            self.assertEqual(json.loads(OBJECTS[acl_key])["users"].count("sam@example.com"), 1)
            self.assertEqual(TAGS[acl_key], {"ttl": "7"})
        self.assertEqual(len(sent), 1)
        self.assertIn("approved", sent[0][1])
        self.assertIn("acl_note=added (confirmed by a re-read after a lost reply)", log.getvalue())
        self.assertNotIn("ACL write failed", log.getvalue())

    # a write whose outcome is unknown (its reply lost, and the re-read does not show the
    # requester) says so: never "Nothing was changed"; the same link finishes it, and Deny is
    # not a way back
    def _assert_unknown_outcome_page(self, page, reopened=True):
        self.assertIn("<title>Access not confirmed</title>", page)
        self.assertIn("may or may not have been updated", page)
        self.assertIn("Deny does not remove access that was already added", page)
        if reopened:
            self.assertIn("Use the same link again", page)
        self.assertNotIn("Nothing was changed", page)
        self.assertNotIn("Request approved", page)

    def test_lost_reply_on_a_write_the_store_did_not_apply_is_an_unknown_outcome(self):
        sent = self.record_notifications()
        log = self.capture_log()
        acl_key = "u/secret/.acl.json"
        with OBJECTS_LOCK:
            PLAN[("PUT", acl_key)] = ["drop"]
        rid, token = self._approve("uma@example.com")
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self._assert_unknown_outcome_page(page)
        self.assertEqual(sent, [])
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
            self.assertNotIn("uma@example.com", json.loads(OBJECTS[acl_key])["users"])
        lines = [ln for ln in log.getvalue().splitlines() if "ACL write failed" in ln]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("ACL write failed: put failed: minio PUT u/secret/.acl.json:", lines[0])
        self.assertIn("; not listed on a re-read (requester=uma@example.com", lines[0])
        self.assertIn("access list may or may not have been updated)", lines[0])
        st, page, _ = self._post_action("approve", token)          # the store answers again
        self.assertEqual(st, 200, page)
        self.assertIn("uma@example.com", json.loads(OBJECTS[acl_key])["users"])
        self.assertEqual(len(sent), 1)

    def test_lost_reply_and_a_failed_re_read_is_an_unknown_outcome(self):
        # the write was applied, its reply was cut, and the confirming read fails too: the
        # requester already has access, so the page must not say nothing changed; a retry of
        # the same link finds them listed and writes nothing more
        sent = self.record_notifications()
        log = self.capture_log()
        acl_key = "u/secret/.acl.json"
        with OBJECTS_LOCK:
            PLAN[("PUT", acl_key)] = ["cut"]
            PLAN[("GET", acl_key)] = ["ok", "drop"]
        rid, token = self._approve("vic@example.com")
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self._assert_unknown_outcome_page(page)
        self.assertEqual(sent, [])
        with OBJECTS_LOCK:
            self.assertIn("vic@example.com", json.loads(OBJECTS[acl_key])["users"])
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
        self.assertIn("; the confirming read failed too: minio GET u/secret/.acl.json:",
                      log.getvalue())
        self.assertIn("access list may or may not have been updated)", log.getvalue())
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        with OBJECTS_LOCK:
            self.assertEqual([s for k, _im, _t, s in PUTS if k == acl_key], [200])   # one write
            self.assertEqual(json.loads(OBJECTS[acl_key])["users"].count("vic@example.com"), 1)
        self.assertEqual(len(sent), 1)
        self.assertIn("acl_note=already listed", log.getvalue())

    def test_store_5xx_on_the_acl_write_is_an_unknown_outcome(self):
        # a store may fail after applying the write: a 5xx gets the confirming re-read and,
        # unless it shows the requester listed, the unknown-outcome page, never "Nothing was
        # changed"; the same link finishes it. A 4xx (403) is still a known refusal.
        acl_key = "u/secret/.acl.json"
        sent = self.record_notifications()
        log = self.capture_log()
        for code in ("500", "503"):
            rid, token = self._approve(f"yan{code}@example.com")
            with OBJECTS_LOCK:
                PLAN[("PUT", acl_key)] = [code]                       # not applied
            st, page, _ = self._post_action("approve", token)
            self.assertEqual(st, 503, page)
            self._assert_unknown_outcome_page(page)
            self.assertIn(f"ACL write failed: put HTTP {code}; not listed on a re-read", log.getvalue())
            with OBJECTS_LOCK:
                self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
            self.assertEqual(sent, [])
            st, page, _ = self._post_action("approve", token)         # the same link finishes it
            self.assertEqual(st, 200, page)
            self.assertIn(f"yan{code}@example.com", json.loads(OBJECTS[acl_key])["users"])
            sent.clear()
        # applied, then a 503: the re-read lists the requester, so the first click approves
        rid, token = self._approve("zed@example.com")
        with OBJECTS_LOCK:
            PLAN[("PUT", acl_key)] = ["applied 503"]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        self.assertIn("<title>Request approved</title>", page)
        self.assertIn("acl_note=added (confirmed by a re-read after HTTP 503)", log.getvalue())
        self.assertEqual(len(sent), 1)
        # a 403 is a known refusal: "Access not granted", "Nothing was changed"
        rid, token = self._approve("ann@example.com")
        with OBJECTS_LOCK:
            PLAN[("PUT", acl_key)] = ["403"]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self.assertIn("<title>Access not granted</title>", page)
        self.assertIn("Nothing was changed", page)
        self.assertNotIn("may or may not", page)

    def test_only_a_known_refusal_says_nothing_was_changed(self):
        # a write refused with a status code changed nothing and says so; a lost reply never does
        acl_key = "u/secret/.acl.json"
        self.record_notifications()
        _rid, token = self._approve("walt@example.com")
        with OBJECTS_LOCK:
            AFTER_GET[acl_key] = [self.other_writer_adds("o1@example.com"),
                                  self.other_writer_adds("o2@example.com")]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self.assertIn("<title>Access not granted</title>", page)
        self.assertIn("Nothing was changed", page)
        self.assertNotIn("may or may not", page)
        _rid, token = self._approve("xena@example.com")
        with OBJECTS_LOCK:
            PLAN[("PUT", acl_key)] = ["drop"]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self._assert_unknown_outcome_page(page)

    def test_unexpected_exception_in_the_grant_is_a_failed_grant(self):
        sent = self.record_notifications()
        log = self.capture_log()
        rid, token = self._approve("tess@example.com")
        secretish = "Authorization: AWS4-HMAC-SHA256 Credential=leak-marker"
        with mock.patch.object(self.gate, "grant_access", side_effect=RuntimeError(secretish)):
            st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self._assert_unknown_outcome_page(page)       # raised anywhere: maybe after the write
        self.assertEqual(sent, [])
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
        out = log.getvalue()
        self.assertNotIn("leak-marker", out)
        self.assertNotIn("Traceback", out)
        lines = [ln for ln in out.splitlines() if "ACL write failed" in ln]
        self.assertEqual(len(lines), 1, lines)
        self.assertIn("ACL write failed: unexpected RuntimeError (requester=tess@example.com", lines[0])
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        self.assertIn("tess@example.com", json.loads(OBJECTS["u/secret/.acl.json"])["users"])
        self.assertEqual(len(sent), 1)

    # -- the grant comes first, then the request's record: a cut reply or a stop between the
    #    two writes never leaves a request "approved" with no access granted ----------------
    def _approval_state(self, rid, requester):
        with OBJECTS_LOCK:
            status = json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"]
            listed = requester in json.loads(OBJECTS["u/secret/.acl.json"])["users"]
        return status, listed

    def _post_action_or_dropped(self, endpoint, token):
        try:
            return self._post_action(endpoint, token)
        except (OSError, http_client.HTTPException):
            return None, "", {}                       # the connection was dropped unanswered

    def test_cut_reply_on_the_request_record_never_leaves_approved_without_access(self):
        # the store applies the write of the request's new status but its reply is cut
        sent = self.record_notifications()
        rid, token = self._approve("cora@example.com")
        with OBJECTS_LOCK:
            PLAN[("PUT", f"_gate/req/{rid}.json")] = ["cut"]
        st, page, _ = self._post_action_or_dropped("approve", token)
        status, listed = self._approval_state(rid, "cora@example.com")
        if status == "approve":
            self.assertTrue(listed, "the request is recorded as approved and nothing was granted")
        # the access was granted, so that is what the owner and the requester are told
        self.assertEqual((st, status, listed), (200, "approve", True), page)
        self.assertIn("<title>Request approved</title>", page)
        self.assertEqual([to for to, _ in sent], ["cora@example.com"])
        st, page, _ = self._post_action("approve", token)        # the link was used
        self.assertEqual(st, 410, page)
        self.assertIn("already <b>approved</b>", page)

    def test_lost_write_of_the_request_record_leaves_it_open_with_the_access(self):
        # the write of the request's status is lost (not applied, no answer): the access was
        # granted, the request is still pending, and the same link closes it without a
        # second ACL write
        sent = self.record_notifications()
        rid, token = self._approve("dina@example.com")
        with OBJECTS_LOCK:
            PLAN[("PUT", f"_gate/req/{rid}.json")] = ["drop"]
        st, page, _ = self._post_action_or_dropped("approve", token)
        self.assertEqual(self._approval_state(rid, "dina@example.com"), ("pending", True))
        self.assertEqual(st, 200, page)
        self.assertIn("<title>Request approved</title>", page)
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        self.assertEqual(self._approval_state(rid, "dina@example.com"), ("approve", True))
        with OBJECTS_LOCK:
            self.assertEqual([s for k, _im, _t, s in PUTS if k == "u/secret/.acl.json"], [200])
        self.assertEqual(len(sent), 2)                      # told on each click that granted

    def test_a_gate_stopped_between_the_two_writes_never_leaves_approved_without_access(self):
        class Stopped(BaseException):
            """The process ends here (killed, OOM): nothing after it runs."""
        rid, token = self._approve("elio@example.com")
        calls = []

        def stop_on_second_write(name, real):
            def run(*args, **kwargs):
                calls.append(name)
                if len(calls) == 2:
                    raise Stopped(name)
                return real(*args, **kwargs)
            return run
        with mock.patch.object(self.gate, "grant_access",
                               stop_on_second_write("grant", self.gate.grant_access)), \
                mock.patch.object(self.gate.REQUESTS, "mark",
                                  stop_on_second_write("mark", self.gate.REQUESTS.mark)), \
                mock.patch.object(threading, "excepthook", lambda args: None):
            self._post_action_or_dropped("approve", token)
        status, listed = self._approval_state(rid, "elio@example.com")
        if status == "approve":
            self.assertTrue(listed, "the request is recorded as approved and nothing was granted")
        self.assertEqual(calls, ["grant", "mark"])
        self.assertEqual((status, listed), ("pending", True))
        st, page, _ = self._post_action("approve", token)      # the same link finishes it
        self.assertEqual(st, 200, page)
        self.assertEqual(self._approval_state(rid, "elio@example.com"), ("approve", True))

    def _owner_places(self):
        with OBJECTS_LOCK:
            return [p[0] for k in OBJECTS if k.startswith("_gate/owner/")
                    for p in json.loads(OBJECTS[k])["pending"]]

    def test_unreadable_record_at_the_mark_after_a_grant_is_not_already_decided(self):
        # the record is read at the top of the handler, then again inside mark(); when that
        # second read fails after the grant was written, the owner is not told "another
        # decision won": the access is granted and said so, its place is freed, and the same
        # link closes the record without a second ACL write
        sent = self.record_notifications()
        rid, token = self._approve("lou@example.com")
        self.assertTrue(self.gate.REQUESTS.reserve_owner_slot("owner@example.com", rid,
                                                              int(time.time())))
        with OBJECTS_LOCK:
            PLAN[("GET", f"_gate/req/{rid}.json")] = ["ok", "drop"]
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 200, page)
        self.assertIn("<title>Request approved</title>", page)
        self.assertNotIn("Another decision", page)
        self.assertEqual(self._approval_state(rid, "lou@example.com"), ("pending", True))
        self.assertEqual([to for to, _ in sent], ["lou@example.com"])
        self.assertNotIn(rid, self._owner_places())
        st, page, _ = self._post_action("approve", token)        # the same link closes it
        self.assertEqual(st, 200, page)
        self.assertEqual(self._approval_state(rid, "lou@example.com"), ("approve", True))
        with OBJECTS_LOCK:
            self.assertEqual([s for k, _im, _t, s in PUTS if k == "u/secret/.acl.json"], [200])

    def test_unreadable_record_at_the_mark_of_a_deny_is_not_already_decided(self):
        sent = self.record_notifications()
        rid = self._pending_request("max@example.com")
        token = self.gate.make_action_token(rid, "deny", self.gate._KEY, int(time.time()))
        self.assertTrue(self.gate.REQUESTS.reserve_owner_slot("owner@example.com", rid,
                                                              int(time.time())))
        with OBJECTS_LOCK:
            PLAN[("GET", f"_gate/req/{rid}.json")] = ["ok", "drop"]
        st, page, _ = self._post_action("deny", token)
        self.assertEqual(st, 503, page)
        self.assertIn("<title>Decision not confirmed</title>", page)
        self.assertNotIn("Another decision", page)
        self.assertEqual(self._approval_state(rid, "max@example.com"), ("pending", False))
        self.assertEqual(sent, [])
        self.assertIn(rid, self._owner_places())                 # still open: place kept
        st, page, _ = self._post_action("deny", token)           # the same link denies
        self.assertEqual(st, 200, page)
        self.assertEqual(self._approval_state(rid, "max@example.com"), ("deny", False))
        self.assertNotIn(rid, self._owner_places())

    def test_approve_and_deny_at_the_same_time_says_what_happened(self):
        # the owner's Deny is recorded while this approval is granting: the page says both
        sent = self.record_notifications()
        rid, token = self._approve("gus@example.com")
        real_grant = self.gate.grant_access

        def grant_then_a_deny_lands(*args, **kwargs):
            out = real_grant(*args, **kwargs)
            self.gate.REQUESTS.mark(rid, "deny", int(time.time()))
            return out
        with mock.patch.object(self.gate, "grant_access", grant_then_a_deny_lands):
            st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 409, page)
        self.assertIn("<title>Decided twice</title>", page)
        self.assertIn("Deny does not remove access that was already added", page)
        self.assertEqual(self._approval_state(rid, "gus@example.com"), ("deny", True))
        self.assertEqual(sent, [])

    def test_result_page_says_notified_only_when_the_message_went_out(self):
        # without a transport (the default LogNotifier) nobody is told: the pages say so
        for action in ("approve", "deny"):
            rid = self._pending_request(f"hal-{action}@example.com")
            token = self.gate.make_action_token(rid, action, self.gate._KEY, int(time.time()))
            st, page, _ = self._post_action(action, token)
            self.assertEqual(st, 200, page)
            self.assertNotIn("were notified", page, action)
            self.assertNotIn("was notified", page, action)
            self.assertIn("could not be notified", page, action)
        # with a transport that delivers: "notified"
        self.record_notifications()
        rid, token = self._approve("ivy2@example.com")
        st, page, _ = self._post_action("approve", token)
        self.assertIn("They were notified.", page)
        rid = self._pending_request("jon@example.com")
        st, page, _ = self._post_action(
            "deny", self.gate.make_action_token(rid, "deny", self.gate._KEY, int(time.time())))
        self.assertIn("jon@example.com was notified.", page)

    def test_approval_on_an_expired_artifact_says_it_expired(self):
        sent = self.record_notifications()
        with OBJECTS_LOCK:
            acl = json.loads(OBJECTS["u/secret/.acl.json"])
            acl["expires"] = "2020-01-01"
            OBJECTS["u/secret/.acl.json"] = json.dumps(acl).encode()
        rid, token = self._approve("kai@example.com")
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 410, page)
        self.assertIn("<title>Artifact expired</title>", page)
        self.assertNotIn("approved", page)
        self.assertEqual(self._approval_state(rid, "kai@example.com"), ("pending", False))
        with OBJECTS_LOCK:
            self.assertEqual([k for k, *_x in PUTS if k.endswith(".acl.json")], [])
        self.assertEqual(sent, [])

    def test_deny_whose_record_cannot_be_written_says_so(self):
        sent = self.record_notifications()
        rid = self._pending_request("fay@example.com")
        token = self.gate.make_action_token(rid, "deny", self.gate._KEY, int(time.time()))
        with OBJECTS_LOCK:
            PLAN[("PUT", f"_gate/req/{rid}.json")] = ["drop"]
        st, page, _ = self._post_action_or_dropped("deny", token)
        self.assertEqual(st, 503, page)
        self.assertIn("<title>Decision not confirmed</title>", page)
        self.assertEqual(sent, [])
        st, page, _ = self._post_action("deny", token)          # the same link works again
        self.assertEqual(st, 200, page)
        self.assertEqual(self._approval_state(rid, "fay@example.com"), ("deny", False))

    def test_deny_message_unchanged(self):
        sent = self.record_notifications()
        rid = self._pending_request("mike@example.com")
        token = self.gate.make_action_token(rid, "deny", self.gate._KEY, int(time.time()))
        st, page, _ = self._post_action("deny", token)
        self.assertEqual(st, 200)
        self.assertIn("<title>Request denied</title>", page)
        self.assertEqual(len(sent), 1)
        self.assertIn("denied", sent[0][1])
        self.assertNotIn("approved", sent[0][1])
        self.assertEqual([k for k, *_x in PUTS if k.endswith(".acl.json")], [])

    # -- an approval grants the whole artifact: every message says so --------------------
    def test_owner_dm_names_the_whole_artifact(self):
        sent = self.record_notifications()
        USERS["nina"] = ("nina@example.com", "aaaa")
        uri = "/artifacts/u/secret/assets/app.css"
        with OBJECTS_LOCK:
            OBJECTS["u/secret/assets/app.css"] = b"body{}"
        st, page, _ = self.auth(uri, "nina")
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        st, _, _ = http(self.base + "/_gate/request", method="POST",
                        data=urllib.parse.urlencode({"csrf": csrf, "artifact": uri}),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        cookie="sid=nina")
        self.assertEqual(st, 200)
        self.assertEqual([to for to, _ in sent], ["owner@example.com"])
        text = sent[0][1]
        self.assertIn("Requested file: `/artifacts/u/secret/assets/app.css`", text)
        self.assertIn("Approving gives access to the whole artifact `/artifacts/u/secret/`", text)

    def test_confirm_and_result_pages_name_the_whole_artifact(self):
        sent = self.record_notifications()
        rid = self.gate.REQUESTS.create("olga@example.com", "/artifacts/u/secret/assets/app.css",
                                        "owner@example.com", int(time.time()))
        approve = self.gate.make_action_token(rid, "approve", self.gate._KEY, int(time.time()))
        st, page, _ = http(self.base + "/_gate/approve?token=" + urllib.parse.quote(approve, safe=""),
                           cookie="sid=owner")
        self.assertEqual(st, 200)
        self.assertIn("asked for <code>/artifacts/u/secret/assets/app.css</code>", page)
        self.assertIn("access to the whole artifact <code>/artifacts/u/secret/</code>", page)
        deny = self.gate.make_action_token(rid, "deny", self.gate._KEY, int(time.time()))
        st, page, _ = http(self.base + "/_gate/deny?token=" + urllib.parse.quote(deny, safe=""),
                           cookie="sid=owner")
        self.assertEqual(st, 200)
        self.assertNotIn("whole artifact", page)
        st, page, _ = self._post_action("approve", approve)
        self.assertEqual(st, 200)
        self.assertIn("<title>Request approved</title>", page)
        self.assertIn("can now open the whole artifact <code>/artifacts/u/secret/</code>", page)
        self.assertEqual(sent, [("olga@example.com",
                                 "Your access request for `/artifacts/u/secret/assets/app.css` was "
                                 "approved: you can now open the whole artifact `/artifacts/u/secret/`.")])

    def test_key_without_artifact_root_promises_no_owner(self):
        acl = json.dumps({"owner": "alice@example.com", "users": []}).encode()
        with OBJECTS_LOCK:
            OBJECTS["u/.acl.json"] = acl
            OBJECTS["u/loose.html"] = b"x"
        USERS["pete"] = ("pete@example.com", "aaaa")
        for uri in ("/artifacts/u/loose.html", "/artifacts/u/ghost.html", "/artifacts/acl/run.json"):
            st, body, _ = self.auth(uri, "pete")
            self.assertEqual(st, 403, uri)
            self.assertIn("Access required", body)
            self.assertIn("no owner to ask", body)
            self.assertNotIn("Request access", body)
            self.assertNotIn("name=csrf", body)
        st, body, _ = self.auth("/artifacts/u/secret/report.html", "pete")   # a real artifact: the form
        self.assertEqual(st, 403)
        self.assertIn("Request access", body)

    def test_request_access_refuses_paths_the_gate_never_serves(self):
        # even with a valid CSRF token for that exact path (the gate never issues one: no deny
        # page is rendered for these), nothing is recorded, nobody is notified
        sent = self.record_notifications()
        acl = json.dumps({"owner": "owner@example.com", "users": []}).encode()
        with OBJECTS_LOCK:
            OBJECTS["u/secret/../other/x.html"] = b"x"     # the literal key, as a store could hold it
            OBJECTS["u/other/.acl.json"] = acl
            OBJECTS["u/.acl.json"] = acl
            OBJECTS["u/loose.html"] = b"x"
        USERS["quin"] = ("quin@example.com", "aaaa")
        for path in ("/artifacts/u/secret/../other/x.html", "/artifacts/u/secret/%2e%2e/other/x.html",
                     "/artifacts/u/secret/.acl.json", "/artifacts/u/secret/",
                     "/artifacts/u/loose.html", "/artifacts/acl/run.json"):
            csrf = self.gate.make_csrf("quin@example.com", path, self.gate._KEY, int(time.time()))
            st, body, _ = http(self.base + "/_gate/request", method="POST",
                               data=urllib.parse.urlencode({"csrf": csrf, "artifact": path}),
                               headers={"Content-Type": "application/x-www-form-urlencoded"},
                               cookie="sid=quin")
            self.assertEqual(st, 400, path)
            self.assertIn("not inside a published artifact", body)
        with OBJECTS_LOCK:
            self.assertEqual([k for k in OBJECTS if k.startswith("_gate/req/")], [])
        self.assertEqual(sent, [])

    # -- public artifacts, short addresses, no access requests, switching account -------------
    def test_public_artifact_without_a_session_matches_the_plugin_answer(self):
        with OBJECTS_LOCK:
            OBJECTS["u/open/index.html"] = b"x"
            OBJECTS["u/open/.acl.json"] = json.dumps({"public": True}).encode()
        for name, status in (("secret/report.html", 401), ("nothing/index.html", 401),
                             ("open/index.html", 200)):
            self.assertEqual(self.auth("/artifacts/u/" + name, None)[0], status, name)
            st, ans = self.plugin_authz("/artifacts/u/" + name)
            self.assertEqual((st, ans["allowed"]), (200, status == 200), name)
        # a signed-in visitor who is not listed gets the same answer on both
        self.assertEqual(self.auth("/artifacts/u/open/index.html", "alice")[0], 200)
        self.assertTrue(self.plugin_authz("/artifacts/u/open/index.html", sid="alice")[1]["allowed"])
        with mock.patch.object(self.gate, "ADMINS", frozenset({"google:alice@example.org"})):
            self._google_users()
            USERS["g_admin"] = ("alice@example.org", "", True, "google")
            st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="g_admin")
            self.assertEqual((st, ans["allowed"], ans["reason"]), (200, True, "admin"))
            self.assertEqual(self.auth("/artifacts/u/secret/report.html", "g_admin")[0], 200)
            self.assertEqual(self.auth("/artifacts/u/nothing/index.html", "g_admin")[0], 404)

    def test_no_access_requests(self):
        with mock.patch.object(self.gate, "REQUEST_ACCESS", False):
            for path, method in (("/_gate/request", "POST"), ("/_gate/approve", "GET"),
                                 ("/_gate/approve", "POST"), ("/_gate/deny", "GET"),
                                 ("/_gate/deny", "POST")):
                st, _, _ = http(self.base + path, method=method,
                                data="a=b" if method == "POST" else None)
                self.assertEqual(st, 404, (method, path))
            USERS["hank"] = ("hank@example.com", "aaaa")
            st, body, _ = self.auth("/artifacts/u/secret/report.html", "hank")
            self.assertEqual(st, 403)
            self.assertNotIn("<button", body)
            self.assertIn("whoever sent you the link", body)

    def test_short_urls_send_a_visitor_without_session_to_sign_in(self):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a):
                return None
        req = urllib.request.Request(self.auth_base + "/_gate/auth", headers={
            "X-Forwarded-Method": "GET", "X-Forwarded-Uri": "/artifacts/u/x/index.html"})
        self.assertEqual(self.auth("/artifacts/u/x/index.html", None)[0], 401)
        with mock.patch.object(self.gate, "SHORT_URLS", True):
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.build_opener(NoRedirect).open(req, timeout=10)
        self.assertEqual(e.exception.code, 302)
        self.assertEqual(e.exception.headers["Location"],
                         "https://artifacts.test.invalid/oauth2-artifacts/sign_in?rd="
                         "https%3A%2F%2Fartifacts.test.invalid%2Fx")

    def test_denied_page_names_the_account_and_offers_another(self):
        USERS["hank"] = ("hank@example.com", "aaaa")
        USERS["outsider"] = ("out@example.net", "")       # refused: domain not allowed
        with mock.patch.object(self.gate, "SHORT_URLS", True):
            pages = {}
            for name in ("secret", "nothing"):
                st, body, _ = self.auth(f"/artifacts/u/{name}/index.html", "hank")
                self.assertEqual(st, 403)
                self.assertIn("You are signed in as <b>hank@example.com</b>", body)
                self.assertIn(f"sign_out?rd=https%3A%2F%2Fartifacts.test.invalid%2F{name}\">"
                              "Use another account", body)
                self.assertIn("<html lang=en>", body)
                self.assertIn("name=viewport", body)
                pages[name] = re.sub(r'value="[^"]*"', "", body).replace(name, "N")
            self.assertEqual(pages["secret"], pages["nothing"])
        st, body, _ = self.auth("/artifacts/u/secret/report.html", "outsider")
        self.assertEqual(st, 403)
        self.assertIn("Access refused", body)
        self.assertIn("<b>out@example.net</b>", body)
        self.assertIn("Use another account", body)

    def test_unsigned_reads(self):
        with mock.patch.object(self.gate, "UPSTREAM_SIGNING", False):
            st, _, hdrs = self.auth("/artifacts/u/secret/report.html", "owner")
            self.assertEqual(st, 200)
            self.assertNotIn("X-Amz-Date", hdrs)
            self.assertNotIn("Authorization", hdrs)
            self.assertEqual(self.auth("/artifacts/u/secret/report.html?acl", "owner")[0], 404)
            self.assertEqual(self.auth("/artifacts/u/secret/.acl.json", "owner")[0], 404)
            st, _, _ = http(self.auth_base + "/_gate/auth", headers={
                "X-Forwarded-Method": "GET", "x-amz-acl": "x",
                "X-Forwarded-Uri": "/artifacts/u/secret/report.html"}, cookie="sid=owner")
            self.assertEqual(st, 400)

    def test_pub_takes_no_access_request(self):
        # pub/ is anonymous-readable by design: a signed-in visitor denied a pub/ key (missing,
        # or a stray ACL that does not list them) gets the same page with no request form; the
        # request POST is refused on its path, and an approval of an older pending pub/ request
        # writes nothing
        sent = self.record_notifications()
        USERS["hank"] = ("hank@example.com", "aaaa")
        acl = json.dumps({"owner": "owner@example.com", "users": ["alice@example.com"]}).encode()
        with OBJECTS_LOCK:
            OBJECTS["pub/closed/index.html"] = b"x"
            OBJECTS["pub/closed/.acl.json"] = acl
        pages = []
        for uri in ("/artifacts/pub/closed/index.html", "/artifacts/pub/free/ghost.html"):
            st, body, _ = self.auth(uri, "hank")
            self.assertEqual(st, 403, uri)
            self.assertIn("Access required", body, uri)
            self.assertIn("cannot be requested", body, uri)
            self.assertNotIn("Request access", body, uri)
            self.assertNotIn("name=csrf", body, uri)
            # the page names the address twice: as text and, encoded, in the sign_out link
            pages.append(body.replace(uri, "<uri>").replace(urllib.parse.quote(uri, safe=""), "<uri>"))
        self.assertEqual(pages[0], pages[1])                 # missing and closed: one page
        for path in ("/artifacts/pub/closed/index.html", "/artifacts/pub/free/index.html"):
            csrf = self.gate.make_csrf("hank@example.com", path, self.gate._KEY, int(time.time()))
            st, body, _ = http(self.base + "/_gate/request", method="POST",
                               data=urllib.parse.urlencode({"csrf": csrf, "artifact": path}),
                               headers={"Content-Type": "application/x-www-form-urlencoded"},
                               cookie="sid=hank")
            self.assertEqual(st, 400, path)
            self.assertIn("cannot be requested", body)
        with OBJECTS_LOCK:
            self.assertEqual([k for k in OBJECTS if k.startswith("_gate/req/")], [])
        self.assertEqual(sent, [])
        # a pub/ request recorded before this rule: the approval is refused, nothing written
        rid = self.gate.REQUESTS.create("hank@example.com", "/artifacts/pub/closed/index.html",
                                        "owner@example.com", 1_800_000_000)
        token = self.gate.make_action_token(rid, "approve", self.gate._KEY, int(time.time()))
        st, page, _ = self._post_action("approve", token)
        self.assertEqual(st, 503, page)
        self.assertIn("Access not granted", page)
        self.assertIn("Nothing was changed", page)
        with OBJECTS_LOCK:
            self.assertEqual(OBJECTS["pub/closed/.acl.json"], acl)
            self.assertEqual([k for k, *_x in PUTS if k.endswith(".acl.json")], [])
        self.assertEqual(sent, [])

    def test_request_pages_promise_no_message(self):
        # a held or unrecorded request is never sent, so neither the form nor the answer to it
        # promises that the owner is told or that a message will come
        USERS["nia"] = ("nia@example.com", "aaaa")
        st, form, _ = self.auth("/artifacts/u/secret/report.html", "nia")
        self.assertEqual(st, 403)
        self.assertIn("you can ask the artifact's owner for access", form)
        # one answer whether the request was sent, held at the owner's cap, could not be sent,
        # or was not recorded (missing artifact): the same status and body
        answers = []
        with mock.patch.object(self.gate.REQUESTS, "max_pending", 1):
            # no transport yet (LogNotifier): recorded, could not be sent
            answers.append(self._request_access("nia", "/artifacts/u/secret/report.html"))
            sent = self.record_notifications()
            USERS["noa"] = ("noa@example.com", "aaaa")
            answers.append(self._request_access("noa", "/artifacts/u/secret/report.html"))  # sent
            USERS["nel"] = ("nel@example.com", "aaaa")
            answers.append(self._request_access("nel", "/artifacts/u/secret/report.html"))  # held
            answers.append(self._request_access("nel", "/artifacts/u/secret/ghost.html"))   # missing
        self.assertEqual(len(sent), 1)
        self.assertEqual(len({a for a in answers}), 1, answers)
        st, page = answers[0]
        self.assertEqual(st, 200)
        self.assertIn("<p>Your request has been received. If you do not hear back, ask the "
                      "owner directly.</p>", page)
        for text in (form, page):
            for promise in ("will get a message", "is notified", "has been notified",
                            "when the owner decides", "with one click"):
                self.assertNotIn(promise, text)

    def test_request_access_missing_artifact_uniform_response_no_state(self):
        USERS["frank"] = ("frank@example.com", "aaaa")
        st, page, _ = self.auth("/artifacts/u/secret/ghost.html", "frank")
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        st, page2, _ = http(self.base + "/_gate/request", method="POST",
                            data=urllib.parse.urlencode({"csrf": csrf,
                                                         "artifact": "/artifacts/u/secret/ghost.html"}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=frank")
        self.assertEqual(st, 200)
        self.assertIn("Request sent", page2)            # same page as the real request
        with OBJECTS_LOCK:
            self.assertEqual([k for k in OBJECTS if k.startswith("_gate/req/")], [])  # nothing recorded

    def test_request_access_rate_limited(self):
        USERS["gina"] = ("gina@example.com", "aaaa")
        for i in range(2):                                # GATE_RATE_LIMIT_MAX=2
            st, page, _ = self.auth("/artifacts/u/secret/report.html", "gina")
            csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
            st, _, _ = http(self.base + "/_gate/request", method="POST",
                            data=urllib.parse.urlencode({"csrf": csrf,
                                                         "artifact": "/artifacts/u/secret/report.html"}),
                            headers={"Content-Type": "application/x-www-form-urlencoded"},
                            cookie="sid=gina")
            self.assertEqual(st, 200, f"request {i}")
        st, page, _ = self.auth("/artifacts/u/secret/report.html", "gina")
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        st, page, _ = http(self.base + "/_gate/request", method="POST",
                           data=urllib.parse.urlencode({"csrf": csrf,
                                                        "artifact": "/artifacts/u/secret/report.html"}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=gina")
        self.assertEqual(st, 429)
        self.assertIn("Too many requests", page)

    # -- request-access caps: the decoded key, per requester, per owner -------------------
    def _request_access(self, sid, uri):
        """Open `uri` as `sid` (the deny page carries the CSRF token bound to that spelling)
        and send its request-access form: (status, page)."""
        st, page, _ = self.auth(uri, sid)
        self.assertEqual(st, 403, (sid, uri))
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        st, page, _ = http(self.base + "/_gate/request", method="POST",
                           data=urllib.parse.urlencode({"csrf": csrf, "artifact": uri}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie=f"sid={sid}")
        return st, page

    @staticmethod
    def _records():
        with OBJECTS_LOCK:
            return [json.loads(OBJECTS[k]) for k in OBJECTS if k.startswith("_gate/req/")]

    def test_request_access_encoded_variants_share_one_limit(self):
        # six spellings of one file by one requester: GATE_RATE_LIMIT_MAX (2) of them are
        # recorded and sent, under the decoded name; the rest are refused before any store read
        sent = self.record_notifications()
        USERS["rita"] = ("rita@example.com", "aaaa")
        variants = ("/artifacts/u/secret/report.html", "/artifacts/u/secret/%72eport.html",
                    "/artifacts/u/secret/r%65port%2ehtml", "/artifacts/%75/secret/report.html",
                    "/artifacts/u/%73ecret/report.html",
                    "/artifacts/u/secret/%72%65%70%6F%72%74.html")
        codes = [self._request_access("rita", v)[0] for v in variants]
        self.assertEqual(codes, [200, 200, 429, 429, 429, 429])
        self.assertEqual([r["artifact"] for r in self._records()],
                         ["/artifacts/u/secret/report.html"] * 2)
        self.assertEqual([to for to, _ in sent], ["owner@example.com"] * 2)
        for _to, text in sent:
            self.assertIn("Requested file: `/artifacts/u/secret/report.html`", text)

    def test_request_access_per_requester_limit_across_artifacts(self):
        sent = self.record_notifications()
        USERS["rob"] = ("rob@example.com", "aaaa")
        acl = json.dumps({"owner": "owner@example.com", "users": []}).encode()
        with OBJECTS_LOCK:
            for i in range(3):
                OBJECTS[f"u/r{i}/index.html"] = b"x"
                OBJECTS[f"u/r{i}/.acl.json"] = acl
        uris = [f"/artifacts/u/r{i}/index.html" for i in range(3)] + [
            "/artifacts/u/r0/ghost.html",                      # missing: counted all the same
            "/artifacts/u/secret/report.html"]
        with mock.patch.object(self.gate.REQUESTER_LIMITER, "max_n", 4):
            answers = [self._request_access("rob", u) for u in uris]
        self.assertEqual([st for st, _ in answers], [200, 200, 200, 200, 429])
        self.assertIn("many access requests", answers[4][1])
        self.assertEqual(sorted(r["artifact"] for r in self._records()), uris[:3])
        self.assertEqual(len(sent), 3)
        # another requester has their own count
        USERS["ros"] = ("ros@example.com", "aaaa")
        self.assertEqual(self._request_access("ros", "/artifacts/u/secret/report.html")[0], 200)

    def test_owner_pending_cap_records_but_does_not_send(self):
        sent = self.record_notifications()
        log = self.capture_log()
        uri = "/artifacts/u/secret/report.html"
        names = ("ola", "pia", "quy", "ria")
        for n in names:
            USERS[n] = (f"{n}@example.com", "aaaa")
        with mock.patch.object(self.gate.REQUESTS, "max_pending", 2):
            self.assertEqual([self._request_access(n, uri)[0] for n in names[:3]], [200] * 3)
            recs = self._records()
            self.assertEqual(len(recs), 3)                      # every request is recorded
            self.assertEqual(len(sent), 2)                      # the owner is sent two
            held = [ln for ln in log.getvalue().splitlines() if " held: " in ln]
            self.assertEqual(len(held), 1, held)
            self.assertIn("requester=quy@example.com", held[0])
            self.assertIn("the owner already has 2 open requests (recorded, no notification sent)",
                          held[0])
            # the owner decides one: its place frees up and the next request is sent
            first = next(r for r in recs if r["requester"] == "ola@example.com")
            token = self.gate.make_action_token(first["id"], "deny", self.gate._KEY, int(time.time()))
            self.assertEqual(self._post_action("deny", token)[0], 200)
            self.assertEqual(self._request_access(names[3], uri)[0], 200)
        to_owner = [t for to, t in sent if to == "owner@example.com"]
        self.assertEqual(len(to_owner), 3)
        self.assertIn("Requester: `ria@example.com`", to_owner[-1])

    def test_unsent_request_holds_no_owner_place(self):
        # a message that could not be sent (no transport, Slack error) leaves no open request
        # behind, so it never fills the owner's places
        uri = "/artifacts/u/secret/report.html"
        with mock.patch.object(self.gate.REQUESTS, "max_pending", 1):
            for n in ("sia", "tom"):
                USERS[n] = (f"{n}@example.com", "aaaa")
                self.assertEqual(self._request_access(n, uri)[0], 200)
        with OBJECTS_LOCK:
            index = [json.loads(OBJECTS[k]) for k in OBJECTS if k.startswith("_gate/owner/")]
        self.assertEqual(len(self._records()), 2)
        self.assertEqual([i["pending"] for i in index], [[]])

    def test_csrf_rejected_on_foreign_or_stale_token(self):
        USERS["hank"] = ("hank@example.com", "aaaa")
        st, page, _ = self.auth("/artifacts/u/secret/report.html", "hank")
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        # hank replays his token but claims another artifact
        st, _, _ = http(self.base + "/_gate/request", method="POST",
                        data=urllib.parse.urlencode({"csrf": csrf,
                                                     "artifact": "/artifacts/u/secret/other.html"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        cookie="sid=hank")
        self.assertEqual(st, 403)
        # bob steals hank's token
        st, _, _ = http(self.base + "/_gate/request", method="POST",
                        data=urllib.parse.urlencode({"csrf": csrf,
                                                     "artifact": "/artifacts/u/secret/report.html"}),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        cookie="sid=bob")
        self.assertEqual(st, 403)

    def test_healthz(self):
        st, body, _ = http(self.base + "/_gate/healthz")
        self.assertEqual((st, body), (200, "ok"))

    def test_gate_pages_have_csp_and_no_store(self):
        USERS["ivy"] = ("ivy@example.com", "aaaa")
        st, _, hdrs = self.auth("/artifacts/u/secret/report.html", "ivy")
        self.assertEqual(st, 403)
        self.assertIn("default-src 'none'", hdrs.get("Content-Security-Policy", ""))
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")

    def test_expired_acl_denies(self):
        OBJECTS["u/secret/.acl.json"] = json.dumps(
            {"owner": "owner@example.com", "users": ["alice@example.com"],
             "expires": "2020-01-01"}).encode()
        self.gate._acl_cache.clear()
        st, _, _ = self.auth("/artifacts/u/secret/report.html", "alice")
        self.assertEqual(st, 403)


    def test_keepalive_connection_stays_in_sync_after_405(self):
        # Regression (found live): the gate's 405 path answered without reading the
        # request body. Traefik reuses backend keep-alive connections and BaseHTTPRequestHandler
        # does not drain bodies, so the leftover body byte became the first byte of the NEXT
        # request line on that connection (in the cluster: method 'xPOST' -> 501). A body the
        # gate does not read now closes the connection after the answer (Connection: close), so
        # the next request starts on a fresh connection and still gets its real 405, never a 501
        # from a corrupted request line.
        hostport = self.base.split("//", 1)[1]
        conn = http_client.HTTPConnection(hostport, timeout=10)
        self.addCleanup(conn.close)
        conn.request("PUT", "/artifacts/x.txt", body="x")
        r = conn.getresponse()
        self.assertEqual(r.status, 405)
        self.assertEqual(r.getheader("Connection"), "close")
        r.read()
        conn.request("POST", "/artifacts/x.txt", body="y")
        r = conn.getresponse()
        self.assertEqual(r.status, 405,
                         "second request on the reused connection was corrupted by an unread body")
        r.read()


    # -- plugin authorization API (docs/plugins.md) -----------------------------------
    def plugin_authz(self, artifact, sid=None, flag=None, method="POST", ctype="application/json",
                     bearer=None):
        saved = self.gate.ANONYMOUS_PUB_ENABLED
        if flag is not None:
            self.gate.ANONYMOUS_PUB_ENABLED = flag
        self.addCleanup(setattr, self.gate, "ANONYMOUS_PUB_ENABLED", saved)
        hdrs = {"Content-Type": ctype}
        if bearer:
            hdrs["Authorization"] = f"Bearer {bearer}"
        st, body, _ = http(self.auth_base + "/_gate/plugin/authz", method=method,
                           data=json.dumps({"artifact": artifact}), headers=hdrs,
                           cookie=f"sid={sid}" if sid else None)
        try:
            return st, json.loads(body)
        except ValueError:
            return st, body

    def test_plugin_authz_allow_user(self):
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="alice")
        self.assertEqual(st, 200)
        self.assertTrue(ans["allowed"], ans)
        self.assertEqual(ans["user"]["id"], "alice@example.com")
        self.assertEqual(ans["user"]["name"], "Alice Example")   # id_token `name` claim
        self.assertFalse(ans["user"]["anonymous"])
        self.assertEqual(ans["artifact"]["key"], "u/secret/report.html")

    def test_plugin_authz_name_falls_back_to_email(self):
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="owner")
        self.assertEqual((st, ans["allowed"]), (200, True))
        self.assertEqual(ans["user"]["name"], "owner@example.com")   # no id_token from the proxy

    def test_plugin_authz_expired_not_leaked_to_strangers(self):
        OBJECTS["u/secret/.acl.json"] = json.dumps(
            {"owner": "owner@example.com", "users": ["alice@example.com"],
             "expires": "2020-01-01"}).encode()
        self.gate._acl_cache.clear()
        # bob is in no listed group: same answer as for a live artifact he is not on
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="bob")
        self.assertEqual((st, ans["allowed"], ans["reason"]), (200, False, "denied"))
        self.assertEqual((ans["artifact"]["expires"], ans["artifact"]["ttl"]), (None, None))

    def test_plugin_authz_allow_group_member(self):
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="bob")
        self.assertEqual((st, ans["allowed"]), (200, True))
        self.assertEqual(ans["reason"], "group")

    def test_plugin_authz_bearer_token_accepted(self):
        # the gate forwards the visitor's Authorization bearer to oauth2-proxy (fake proxy maps
        # Bearer <sid> to the same user): identity still comes from the proxy's response only.
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", bearer="alice")
        self.assertEqual((st, ans["allowed"]), (200, True))
        self.assertEqual(ans["user"]["id"], "alice@example.com")

    def test_plugin_authz_deny_no_acl_outside_pub(self):
        st, ans = self.plugin_authz("/artifacts/u/noteam/x.html", sid="alice")
        self.assertEqual(st, 200)
        self.assertFalse(ans["allowed"])
        self.assertEqual(ans["reason"], "denied")

    def test_plugin_authz_stranger_cannot_tell_acl_from_no_acl(self):
        # a stranger gets one answer for a directory without an ACL and for an ACL that does not
        # list them; the gate's log keeps the detailed reason
        USERS["stranger"] = ("stranger@example.com", "99999999-2222-4333-8444-555555555555")
        OBJECTS["u/noacl/report.html"] = b"x"
        log = self.capture_log()
        _, no_acl = self.plugin_authz("/artifacts/u/noacl/report.html", sid="stranger")
        _, listed_not_me = self.plugin_authz("/artifacts/u/secret/report.html", sid="stranger")
        _, missing = self.plugin_authz("/artifacts/u/secret/ghost.html", sid="stranger")
        for ans in (no_acl, listed_not_me, missing):
            self.assertEqual((ans["allowed"], ans["reason"]), (False, "denied"), ans)
            self.assertEqual((ans["artifact"]["expires"], ans["artifact"]["ttl"]), (None, None))
        lines = [ln for ln in log.getvalue().splitlines() if "plugin-authz user=stranger@" in ln]
        self.assertEqual(len(lines), 3, lines)
        self.assertIn("reason=denied detail=no-acl: deny by default", lines[0])
        self.assertIn("reason=denied detail=not-listed", lines[1])

    def test_malformed_acl_is_the_uniform_deny_for_a_stranger(self):
        # an ACL file that is not JSON must not tell a stranger "this artifact has a broken ACL"
        USERS["rita"] = ("rita@example.com", "99999999-2222-4333-8444-555555555555")
        uri = "/artifacts/u/secret/report.html"
        _, listed_not_me = self.plugin_authz(uri, sid="rita")
        st, page_valid, _ = self.auth(uri, "rita")
        self.assertEqual(st, 403)
        with OBJECTS_LOCK:
            OBJECTS["u/secret/.acl.json"] = b'{"owner": "owner@example.com", "users": [broken'
        self.gate._acl_cache.clear()
        log = self.capture_log()
        st, broken = self.plugin_authz(uri, sid="rita")
        self.assertEqual(st, 200)
        self.assertEqual(broken, listed_not_me)
        self.assertEqual((broken["allowed"], broken["reason"]), (False, "denied"))
        self.assertIn("detail=acl-error (malformed JSON)", log.getvalue())
        # nobody is let in by an ACL that cannot be read, the owner included: same answer shape
        _, owner = self.plugin_authz(uri, sid="owner")
        self.assertEqual((owner["allowed"], owner["reason"]), (False, "denied"))
        # forwardAuth already answered it with the same deny page as any other refusal
        st, page_broken, h = self.auth(uri, "rita")
        self.assertEqual(st, 403)
        self.assertNotIn("Authorization", h)
        strip = lambda p: re.sub(r'name=csrf value="[^"]+"', "", p)
        self.assertEqual(strip(page_broken), strip(page_valid))

    # An ACL that sets `owner` to something other than a string, `users` / `groups` to
    # something other than a list, or `expires` to something that is not a date the gate can
    # read, is unusable like one that is not JSON: every endpoint gives its uniform answer
    # (never a dropped connection) and nobody is let in by it
    BAD_ACL_FIELDS = [("owner", 5), ("owner", True), ("owner", 1.5),
                      ("owner", ["owner@example.com"]), ("owner", {"id": "owner@example.com"}),
                      ("users", 5), ("users", True), ("users", "alice@example.com"),
                      ("users", {"alice@example.com": True}),
                      ("groups", 5), ("groups", True),
                      ("groups", "11111111-2222-4333-8444-555555555555"),
                      ("groups", {"11111111-2222-4333-8444-555555555555": True})]
    # set but unreadable, so far ignored as "no expiry" (the artifact stayed open): one value
    # of each JSON type, and strings in another format
    BAD_ACL_EXPIRES = [("expires", 1577836800), ("expires", 1577836800.5), ("expires", True),
                       ("expires", ["2020-01-01"]), ("expires", {"date": "2020-01-01"}),
                       ("expires", "garbage"), ("expires", "2020/01/01"),
                       ("expires", "01-01-2020")]

    def _acl_with(self, field, value, expires=None):
        acl = {"owner": "owner@example.com", "users": ["alice@example.com"],
               "groups": ["11111111-2222-4333-8444-555555555555"], "expires": expires}
        acl[field] = value
        with OBJECTS_LOCK:
            OBJECTS["u/secret/.acl.json"] = json.dumps(acl).encode()
        self.gate._acl_cache.clear()

    def _auth_or_dropped(self, uri, sid):
        try:
            return self.auth(uri, sid)
        except (OSError, http_client.HTTPException):
            return None, "", {}

    def test_acl_field_of_the_wrong_type_gets_the_uniform_answers(self):
        sent = self.record_notifications()
        uri = "/artifacts/u/secret/report.html"
        USERS["sid"] = ("sid@example.com", "99999999-2222-4333-8444-555555555555")
        strip = lambda p: re.sub(r'name=csrf value="[^"]+"', "", p)
        st, page_valid, _ = self.auth(uri, "sid")
        self.assertEqual(st, 403)
        _, plugin_valid = self.plugin_authz(uri, sid="sid")
        st, sent_page = self._request_access("sid", uri)
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            for k in [k for k in OBJECTS if k.startswith("_gate/")]:
                del OBJECTS[k]
        sent.clear()
        cases = [(f, v, None) for f, v in self.BAD_ACL_FIELDS + self.BAD_ACL_EXPIRES] + [
            (f, v, "2020-01-01") for f, v in self.BAD_ACL_FIELDS if f == "owner"]
        with mock.patch.object(self.gate.RATE_LIMITER, "max_n", 1000), \
                mock.patch.object(self.gate.REQUESTER_LIMITER, "max_n", 1000):
            for field, value, expires in cases:
                case = (field, value, expires)
                with self.subTest(field=field, value=value, expires=expires):
                    self._acl_with(field, value, expires)
                    # forwardAuth: the stranger gets the same 403 form as on a valid ACL, and the
                    # people the ACL names (owner, listed user, group member) get it too
                    st, page, h = self._auth_or_dropped(uri, "sid")
                    self.assertEqual(st, 403, case)
                    self.assertEqual(strip(page), strip(page_valid), case)
                    self.assertNotIn("Authorization", h, case)
                    for who in ("owner", "alice", "bob"):
                        self.assertEqual(self._auth_or_dropped(uri, who)[0], 403, (case, who))
                    # the form's POST: the same 200 page as any other request, nothing recorded
                    form = re.search(r'name=csrf value="([^"]+)"', page)
                    self.assertIsNotNone(form, case)
                    csrf = form.group(1)
                    try:
                        st, body, _ = http(self.base + "/_gate/request", method="POST",
                                           data=urllib.parse.urlencode({"csrf": csrf, "artifact": uri}),
                                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                                           cookie="sid=sid")
                    except (OSError, http_client.HTTPException):
                        st, body = None, ""
                    self.assertEqual((st, body), (200, sent_page), case)
                    with OBJECTS_LOCK:
                        self.assertEqual([k for k in OBJECTS if k.startswith(("_gate/req/",
                                                                              "_gate/owner/"))],
                                         [], case)
                    # the plugin: `denied`, the same answer as for a stranger on a valid ACL, and
                    # `denied` for the people the ACL names too
                    st, ans = self.plugin_authz(uri, sid="sid")
                    self.assertEqual((st, ans), (200, plugin_valid), case)
                    for who in ("owner", "alice", "bob"):
                        st, ans = self.plugin_authz(uri, sid=who)
                        self.assertEqual((st, ans["allowed"], ans["reason"]), (200, False, "denied"),
                                         (case, who))
        self.assertEqual(sent, [])

    def test_acl_fields_unset_or_empty_still_mean_none(self):
        # null, "", [] and 0 are "no owner / nobody listed / no expiry", as before: not
        # malformed; an `expires` the gate can read still works as before
        uri = "/artifacts/u/secret/report.html"
        for field, value in (("owner", None), ("owner", ""), ("users", None), ("users", []),
                             ("groups", None), ("groups", []), ("expires", None),
                             ("expires", ""), ("expires", 0), ("expires", False),
                             ("expires", "2999-12-31"), ("expires", "2999-12-31T10:00:00+02:00")):
            self._acl_with(field, value)
            st, ans = self.plugin_authz(uri, sid="alice" if field != "users" else "bob")
            self.assertEqual((st, ans["allowed"]), (200, True), (field, value))
        # entries of the wrong type inside the lists are skipped as before
        self._acl_with("users", [5, None, {"a": 1}, "alice@example.com"])
        self.assertTrue(self.plugin_authz(uri, sid="alice")[1]["allowed"])

    def test_plugin_authz_store_outage_is_still_acl_error(self):
        # unreadable store (the same for every key): reported as acl-error, fail closed
        with mock.patch.object(self.gate.MINIO, "get", side_effect=ConnectionError("down")):
            st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="alice")
        self.assertEqual((st, ans["allowed"], ans["reason"]), (200, False, "acl-error"))

    def test_plugin_authz_deny_expired(self):
        OBJECTS["u/secret/.acl.json"] = json.dumps(
            {"owner": "owner@example.com", "users": ["alice@example.com"],
             "expires": "2020-01-01"}).encode()
        self.gate._acl_cache.clear()
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="alice")
        self.assertEqual((st, ans["allowed"]), (200, False))
        self.assertEqual(ans["reason"], "expired")

    def test_plugin_authz_expiry_from_acl(self):
        OBJECTS["u/secret/.acl.json"] = json.dumps(
            {"owner": "owner@example.com", "users": ["alice@example.com"],
             "expires": "2030-01-02"}).encode()
        self.gate._acl_cache.clear()
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="alice")
        self.assertTrue(ans["allowed"])
        self.assertTrue(ans["artifact"]["expires"].startswith("2030-01-02"))

    def test_plugin_authz_expiry_from_ttl_tag(self):
        # no ACL expires: ttl tag + Last-Modified compose the ILM expiry (docs/plugins.md §4)
        TAGS["u/secret/report.html"] = {"ttl": "7"}
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", sid="alice")
        self.assertTrue(ans["allowed"])
        self.assertEqual(ans["artifact"]["ttl"], 7)
        from datetime import datetime, timezone
        from email.utils import parsedate_to_datetime
        lm = parsedate_to_datetime(LAST_MODIFIED).timestamp()
        self.assertEqual(ans["artifact"]["expires"],
                         datetime.fromtimestamp(lm + 7 * 86400, timezone.utc).isoformat())

    def test_plugin_authz_anonymous_pub_flag_on(self):
        st, ans = self.plugin_authz("/artifacts/pub/free/index.html", flag=True)
        self.assertEqual(st, 200)
        self.assertTrue(ans["allowed"], ans)
        self.assertTrue(ans["user"]["anonymous"])

    def test_plugin_authz_anonymous_pub_flag_off(self):
        st, ans = self.plugin_authz("/artifacts/pub/free/index.html", flag=False)
        self.assertEqual(st, 200)
        self.assertFalse(ans["allowed"])
        self.assertEqual(ans["reason"], "unauthenticated")

    def test_plugin_authz_anonymous_outside_pub_denied_even_flag_on(self):
        st, ans = self.plugin_authz("/artifacts/u/secret/report.html", flag=True)
        self.assertEqual(st, 200)
        self.assertFalse(ans["allowed"])
        self.assertEqual(ans["reason"], "unauthenticated")

    def test_plugin_authz_anonymous_never_allows_a_key_the_edge_refuses(self):
        # existing objects whose literal keys carry a character the anonymous edge refuses: the
        # plugin's anonymous answer is `unauthenticated`, like /_gate/pub-auth's refusal
        with OBJECTS_LOCK:
            OBJECTS["pub/a;b/x.html"] = b"x"
            OBJECTS["pub/%2e%2e/x.html"] = b"x"
            OBJECTS["pub/50%off.html"] = b"x"
        st, ans = self.plugin_authz("/artifacts/pub/free/index.html", flag=True)    # control
        self.assertEqual((st, ans["allowed"], ans["reason"]),
                         (200, True, "pub: anonymous (anonymous-pub enabled)"))
        for art in ("/artifacts/pub/a;b/x.html", "/artifacts/pub/a%3Bb/x.html",
                    "/artifacts/pub/%252e%252e/x.html", "/artifacts/pub/50%25off.html"):
            st, ans = self.plugin_authz(art, flag=True)
            self.assertEqual((st, ans["allowed"], ans["reason"]), (200, False, "unauthenticated"),
                             art)
            self.assertEqual(self.pub_auth(art)[0], 404, art)          # the edge agrees
        # a signed-in caller is decided as before (decide(), literal key)
        st, ans = self.plugin_authz("/artifacts/pub/a;b/x.html", sid="alice")
        self.assertEqual((st, ans["allowed"]), (200, True))

    def test_plugin_authz_refuses_a_key_that_is_not_utf8(self):
        # the edge reads a key decoded once and strictly; a key whose bytes are not UTF-8 is
        # refused here too (400) instead of being decided with U+FFFD in place of the bytes
        with OBJECTS_LOCK:
            OBJECTS["pub/ok\ufffdx"] = b"x"
        for sid in (None, "alice"):
            for bad in ("/artifacts/pub/ok%efx", "/artifacts/pub/ok%ff", "/artifacts/u/secret/r%c3"):
                st, ans = self.plugin_authz(bad, sid=sid, flag=True)
                self.assertEqual(st, 400, (sid, bad, ans))
                self.assertEqual(ans, {"error": "artifact path not allowed"}, (sid, bad))
            # the valid spelling of that character is decided as before
            st, ans = self.plugin_authz("/artifacts/pub/ok%EF%BF%BDx", sid=sid, flag=True)
            self.assertEqual((st, ans["artifact"]["key"]), (200, "pub/ok\ufffdx"), sid)
        st, ans = self.plugin_authz("/artifacts/pub/caf%C3%A9", sid="alice")
        self.assertEqual((st, ans["artifact"]["key"]), (200, "pub/caf\u00e9"))

    def test_plugin_authz_pub_signed_in_allowed(self):
        st, ans = self.plugin_authz("/artifacts/pub/free/index.html", sid="alice")
        self.assertEqual((st, ans["allowed"]), (200, True))

    def test_plugin_authz_traversal_400(self):
        for art in ("/artifacts/pub/../u/secret/report.html",
                    "/artifacts/u/secret/../../etc/passwd"):
            st, ans = self.plugin_authz(art, sid="alice")
            self.assertEqual(st, 400, art)

    def test_plugin_authz_plugins_prefix_400(self):
        # the core never serves plugin storage, not even to plugins themselves
        st, _ = self.plugin_authz("/artifacts/_plugins/canvas/x.bin", sid="alice")
        self.assertEqual(st, 400)
        st, _ = self.plugin_authz("/artifacts/_plugins/canvas/x.bin")
        self.assertEqual(st, 400)

    def test_plugin_authz_state_prefix_400(self):
        st, _ = self.plugin_authz("/artifacts/_gate/req/x.json", sid="alice")
        self.assertEqual(st, 400)

    def test_plugin_authz_acl_file_400(self):
        st, _ = self.plugin_authz("/artifacts/u/secret/.acl.json", sid="alice")
        self.assertEqual(st, 400)

    def test_plugin_authz_bad_artifact_400(self):
        st, _ = self.plugin_authz("/elsewhere/x.html", sid="alice")
        self.assertEqual(st, 400)
        st, _ = self.plugin_authz("not-a-path", sid="alice")
        self.assertEqual(st, 400)

    def test_plugin_authz_not_on_public_listener(self):
        # fail-closed listener split: the public listener 404s the decision endpoints
        st, _, _ = http(self.base + "/_gate/plugin/authz", method="POST",
                     data=json.dumps({"artifact": "/artifacts/u/secret/report.html"}),
                     headers={"Content-Type": "application/json"}, cookie="sid=alice")
        self.assertEqual(st, 404)

    def test_plugin_authz_get_not_allowed(self):
        st, body, _ = http(self.auth_base + "/_gate/plugin/authz", cookie="sid=alice")
        self.assertEqual(st, 405)
        self.assertEqual(json.loads(body), {"error": "POST required"})
        # a GET carrying a body is refused before routing (a GET takes no body)
        st, _ = self.plugin_authz("/artifacts/u/secret/report.html", sid="alice", method="GET")
        self.assertEqual(st, 400)

    def test_plugin_authz_proxy_error_fails_closed(self):
        st, _ = self.plugin_authz("/artifacts/pub/free/index.html", sid="prefonly", flag=True)
        self.assertEqual(st, 500)

    def test_plugin_authz_allowed_but_object_missing(self):
        st, ans = self.plugin_authz("/artifacts/u/secret/ghost.html", sid="alice")
        self.assertEqual((st, ans["allowed"]), (200, False))
        self.assertEqual(ans["reason"], "object-missing")

    # -- hardening: request bodies, forwarded URI, logs, page headers -----------------
    def capture_log(self):
        buf = io.StringIO()
        handler = logging.StreamHandler(buf)
        handler.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
        lg = logging.getLogger("artifact-gate")
        lg.addHandler(handler)
        self.addCleanup(lg.removeHandler, handler)
        self.addCleanup(lg.setLevel, lg.level)
        lg.setLevel(logging.INFO)
        return buf

    @staticmethod
    def raw(port, data, timeout=5.0):
        """Send raw bytes; return (status, {header: value}, socket). status None = no answer."""
        sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
        sock.sendall(data)
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                got = sock.recv(65536)
                if not got:
                    break
                buf += got
        except OSError:
            pass
        if not buf.startswith(b"HTTP/1.1 "):
            return None, {}, sock
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
        hdrs = {k.lower(): v for k, _, v in (ln.partition(": ") for ln in head[1:])}
        return int(head[0].split()[1]), hdrs, sock

    def port_of(self, server):
        return server.server_address[1]

    def test_post_endpoint_refuses_chunked_body(self):
        pub, dec = self.port_of(self.gate_public), self.port_of(self.gate_auth)
        for port, path in ((pub, "/_gate/request"), (pub, "/_gate/approve"), (pub, "/_gate/deny"),
                           (dec, "/_gate/plugin/authz")):
            for te in ("chunked", "gzip, chunked", "identity"):
                st, h, sock = self.raw(port, (
                    f"POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: {te}\r\n"
                    "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                    "5\r\ncsrf=\r\n0\r\n\r\n").encode())
                sock.close()
                self.assertEqual((st, h.get("connection")), (411, "close"), (path, te))
        # Content-Length together with Transfer-Encoding: refused the same way, never guessed
        st, h, sock = self.raw(pub, b"POST /_gate/request HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n"
                                    b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        sock.close()
        self.assertEqual(st, 411)

    def test_chunked_body_is_never_read_into_memory(self):
        # F1: a chunk-size line of -1 used to read the connection to its end into memory
        # (7d00000: 125 MB claimed and allocated). The refusal comes before any body byte is read.
        for size_line in (b"-1", b"7d00000"):
            tracemalloc.start()
            try:
                tracemalloc.reset_peak()
                base = tracemalloc.get_traced_memory()[0]
                st, h, sock = self.raw(self.port_of(self.gate_public),
                                       b"POST /_gate/request HTTP/1.1\r\nHost: x\r\n"
                                       b"Transfer-Encoding: chunked\r\n\r\n" + size_line + b"\r\n",
                                       timeout=3)
                piece, sent = b"\0" * 65536, 0
                try:
                    for _ in range(128):             # 8 MiB more, if the gate still reads
                        sock.sendall(piece)
                        sent += len(piece)
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass                              # the gate closed the connection: refused
                time.sleep(0.3)
                peak = tracemalloc.get_traced_memory()[1] - base
            finally:
                tracemalloc.stop()
                sock.close()
            self.assertLess(peak, 2 * 1024 * 1024, (size_line, peak, sent))
            self.assertEqual(st, 411, size_line)

    def test_post_endpoint_refuses_missing_bad_or_large_length(self):
        pub, dec = self.port_of(self.gate_public), self.port_of(self.gate_auth)
        cases = [
            (b"", 411),                                              # no length at all
            (b"Content-Length: -1\r\n", 400),
            (b"Content-Length: +5\r\n", 400),
            (b"Content-Length: 5x\r\n", 400),
            (b"Content-Length: 1, 1\r\n", 400),
            (b"Content-Length: 1\r\nContent-Length: 1\r\n", 400),
            (b"Content-Length: 99999999999\r\n", 400),
            (b"Content-Length: 16385\r\n", 413),                     # POST_BODY_MAX + 1
            (b"Content-Length: 314572800\r\n", 413),                 # 300 MB declared, 0 sent
        ]
        for port, path in ((pub, "/_gate/request"), (dec, "/_gate/plugin/authz")):
            for hdr, want in cases:
                st, h, sock = self.raw(port, b"POST " + path.encode() + b" HTTP/1.1\r\nHost: x\r\n"
                                       + hdr + b"\r\n", timeout=3)
                sock.close()
                self.assertEqual((st, h.get("connection")), (want, "close"), (path, hdr))
                if path.endswith("authz"):
                    self.assertEqual(h.get("content-type"), "application/json")
        self.assertEqual(self.gate.POST_BODY_MAX, 16 * 1024)

    def test_post_endpoint_body_read_exactly_and_connection_reused(self):
        # an accepted body (at the limit) is read in full: the next request on the same
        # connection is parsed from the right byte
        hostport = self.base.split("//", 1)[1]
        conn = http_client.HTTPConnection(hostport, timeout=10)
        self.addCleanup(conn.close)
        prefix = "artifact=/artifacts/u/secret/report.html&csrf="
        body = prefix + "x" * (16 * 1024 - len(prefix))     # exactly POST_BODY_MAX bytes
        conn.request("POST", "/_gate/request", body=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = conn.getresponse()
        r.read()
        self.assertEqual(r.status, 401)                     # read, parsed, no session
        sock = conn.sock
        conn.request("GET", "/_gate/healthz")
        r = conn.getresponse()
        self.assertEqual((r.status, r.read()), (200, b"ok"))
        self.assertIs(conn.sock, sock, "the connection was not reused")

    def test_body_on_a_method_that_takes_none_is_refused(self):
        pub, dec = self.port_of(self.gate_public), self.port_of(self.gate_auth)
        fwd = (b"X-Forwarded-Method: GET\r\nX-Forwarded-Uri: /artifacts/pub/free/index.html\r\n"
               b"Cookie: sid=alice\r\n")
        for method in (b"GET", b"HEAD"):
            for body in (b"Content-Length: 5\r\n\r\nhello", b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"):
                st, h, sock = self.raw(dec, method + b" /_gate/auth HTTP/1.1\r\nHost: x\r\n" + fwd + body)
                sock.close()
                self.assertEqual((st, h.get("connection")), (400, "close"), (method, body))
                self.assertNotIn("authorization", h)
        # Content-Length: 0 is no body: the same forwardAuth is answered as usual
        st, h, sock = self.raw(dec, b"GET /_gate/auth HTTP/1.1\r\nHost: x\r\n" + fwd
                               + b"Content-Length: 0\r\n\r\n")
        sock.close()
        self.assertEqual(st, 200)
        # writes are never served: 405 as before, and with a body the connection closes unread
        for method in (b"PUT", b"DELETE", b"PATCH", b"OPTIONS", b"POST"):
            st, h, sock = self.raw(pub, method + b" /artifacts/x.txt HTTP/1.1\r\nHost: x\r\n"
                                   b"Transfer-Encoding: chunked\r\n\r\n-1\r\n")
            sock.close()
            self.assertEqual((st, h.get("connection")), (405, "close"), method)
            st, h, sock = self.raw(pub, method + b" /artifacts/x.txt HTTP/1.1\r\nHost: x\r\n"
                                   b"Content-Length: 314572800\r\n\r\n")
            sock.close()
            self.assertEqual((st, h.get("connection")), (405, "close"), method)
        st, h, sock = self.raw(pub, b"PUT /artifacts/x.txt HTTP/1.1\r\nHost: x\r\n\r\n")
        sock.close()
        self.assertEqual((st, h.get("connection")), (405, None))   # no body: keep-alive

    def test_stalled_body_times_out(self):
        # a client that stops sending holds the connection for GateHandler.timeout at most:
        # then the body is late, so 408 and the connection is closed
        self.assertEqual(self.gate.GateHandler.timeout, 30)

        class Quick(self.gate.GateHandler):
            timeout = 1

        srv = serve(Quick, "public")
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        sock = socket.create_connection(("127.0.0.1", srv.server_address[1]), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(b"POST /_gate/request HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\ncsrf=")
        t0 = time.monotonic()
        got = b""
        try:
            while True:
                piece = sock.recv(4096)
                if not piece:
                    break
                got += piece
        except socket.timeout:
            self.fail("the gate kept waiting for the rest of the body")
        self.assertTrue(got.startswith(b"HTTP/1.1 408 "), got[:80])
        self.assertIn(b"\r\nConnection: close\r\n", got)
        self.assertLess(time.monotonic() - t0, 4)

    def _drip(self, port, head, drip, until):
        """Send `head`, then one byte of `drip` every 0.25 s until the gate answers or closes,
        or `until` seconds pass. (seconds to the first answer byte or the close, the bytes
        received, whether the gate closed)."""
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(head)
        t0 = time.monotonic()
        got, closed, i, answered = b"", False, 0, None
        while time.monotonic() - t0 < until:
            try:
                sock.sendall(drip[i % len(drip):i % len(drip) + 1])
                i += 1
            except OSError:
                closed = True
                break
            sock.settimeout(0.25)
            try:
                piece = sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                closed = True
                break
            if answered is None:
                answered = time.monotonic() - t0
            if not piece:
                closed = True
                break
            got += piece
        return (answered if answered is not None else time.monotonic() - t0), got, closed

    def test_dripped_body_is_cut_at_the_deadline(self):
        # one body byte every 0.25 s never trips the 30 s read timeout; the total body
        # deadline (POST_BODY_SECONDS, 1.5 s here) does: 408, then the connection closes
        for port, path in ((self.port_of(self.gate_public), "/_gate/request"),
                           (self.port_of(self.gate_auth), "/_gate/plugin/authz")):
            with mock.patch.object(self.gate, "POST_BODY_SECONDS", 1.5, create=True):
                took, got, closed = self._drip(
                    port, f"POST {path} HTTP/1.1\r\nHost: x\r\nContent-Length: 16384\r\n\r\n".encode(),
                    b"artifact=x&", until=8)
            self.assertTrue(got.startswith(b"HTTP/1.1 408 "), (path, got[:80]))
            self.assertTrue(closed, path)
            self.assertLess(took, 1.5 + 1.5, path)            # the deadline plus a margin
        self.assertEqual(self.gate.POST_BODY_SECONDS, 10)
        self.assertEqual(self.gate.GateHandler.timeout, 30)

    def test_dripped_request_head_is_cut_at_the_deadline(self):
        # a request line and headers sent one byte every 0.25 s: closed at the head deadline
        # (REQUEST_HEAD_SECONDS, 1.5 s here) without an answer, as for an idle connection
        head = b"GET /_gate/healthz HTTP/1.1\r\nHost: x\r\n" + b"X-Pad: " + b"a" * 200
        with mock.patch.object(self.gate, "REQUEST_HEAD_SECONDS", 1.5, create=True):
            took, got, closed = self._drip(self.port_of(self.gate_public), b"", head, until=8)
            self.assertEqual((got, closed), (b"", True))
            self.assertLess(took, 1.5 + 1.5)
            # an idle connection: the same deadline
            sock = socket.create_connection(("127.0.0.1", self.port_of(self.gate_public)), timeout=5)
            self.addCleanup(sock.close)
            t0 = time.monotonic()
            self.assertEqual(sock.recv(10), b"")
            self.assertLess(time.monotonic() - t0, 1.5 + 1.5)
            # a request that arrives in time is answered, and the next one on the same
            # connection gets its own deadline
            conn = http_client.HTTPConnection(self.base.split("//", 1)[1], timeout=5)
            self.addCleanup(conn.close)
            for _ in range(2):
                conn.request("GET", "/_gate/healthz")
                r = conn.getresponse()
                self.assertEqual((r.status, r.read()), (200, b"ok"))
                time.sleep(1.0)
        self.assertEqual(self.gate.REQUEST_HEAD_SECONDS, 30)

    def test_targets_urlsplit_cannot_read_answer_400(self):
        # urlsplit raises ValueError on some client text (`//[x`, `http://[x/`): each handler
        # that parses one answers 400 instead of dropping the connection unanswered
        for bad in ("//[x", "http://[x/", "//[::1/artifacts/u/secret/report.html"):
            st, body, _ = http(self.base + "/_gate/request", method="POST",
                               data=urllib.parse.urlencode({"csrf": "x", "artifact": bad}),
                               headers={"Content-Type": "application/x-www-form-urlencoded"},
                               cookie="sid=alice")
            self.assertEqual(st, 400, bad)
            self.assertIn("not inside a published artifact", body, bad)
            st, ans = self.plugin_authz(bad, sid="alice")
            self.assertEqual(st, 400, bad)
            self.assertIn("error", ans, bad)
        for port in (self.port_of(self.gate_public), self.port_of(self.gate_auth)):
            for target in (b"http://[x/", b"http://[x/_gate/healthz"):
                st, h, sock = self.raw(port, b"GET " + target + b" HTTP/1.1\r\nHost: x\r\n\r\n")
                sock.close()
                self.assertEqual((st, h.get("connection")), (400, "close"), (port, target))
        # the listeners still answer afterwards
        self.assertEqual(http(self.base + "/_gate/healthz")[:2], (200, "ok"))

    def test_http_layer_error_pages_cannot_be_framed(self):
        # answers the HTTP layer writes itself (send_error: an unsupported method, a malformed
        # request line, a line or header block too long) carry the same headers as every gate
        # page. (A request line whose version cannot be read, or HTTP/2.0, is answered the
        # HTTP/0.9 way by http.server, with no header block at all.)
        long_line = b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\n\r\n"
        many_headers = b"GET /_gate/healthz HTTP/1.1\r\n" + b"".join(
            b"X-H%d: v\r\n" % i for i in range(120)) + b"\r\n"
        cases = ((b"PROPFIND /artifacts/x HTTP/1.1\r\nHost: x\r\n\r\n", 501),
                 (b"GET / extra HTTP/1.1\r\n\r\n", 400),

                 (long_line, 414),
                 (many_headers, 431))
        for port in (self.port_of(self.gate_public), self.port_of(self.gate_auth)):
            for data, want in cases:
                st, h, sock = self.raw(port, data)
                sock.close()
                self.assertEqual(st, want, data[:40])
                self.assertEqual(h.get("x-frame-options"), "DENY", data[:40])
                self.assertIn("frame-ancestors 'none'", h.get("content-security-policy", ""), data[:40])
                self.assertIn("default-src 'none'", h.get("content-security-policy", ""), data[:40])
                self.assertEqual(h.get("cache-control"), "no-store", data[:40])
                self.assertEqual(h.get("server"), "artifact-gate/1.0", data[:40])
                self.assertEqual(h.get("connection"), "close", data[:40])
                self.assertEqual(h.get("content-type"), "text/html; charset=utf-8", data[:40])
        # the echoed request text is escaped, never markup
        st, h, sock = self.raw(self.port_of(self.gate_public),
                               b"<script>x</script> / HTTP/1.1\r\n\r\n", timeout=3)
        rest = b""
        try:
            while True:
                piece = sock.recv(65536)
                if not piece:
                    break
                rest += piece
        except OSError:
            pass
        sock.close()
        self.assertEqual(st, 501)
        self.assertNotIn(b"<script>", rest)

    def test_content_length_takes_only_space_and_tab_around_it(self):
        # str.strip() also removes Unicode whitespace (NBSP, U+001C..U+001F): such a length
        # is malformed (400), while spaces and tabs around the digits stay accepted
        pub = self.port_of(self.gate_public)
        for hdr in (b"Content-Length: \xa05\r\n", b"Content-Length: 5\xa0\r\n",
                    b"Content-Length: 5\x1c\r\n", b"Content-Length: \x1f5\r\n",
                    b"Content-Length: 5\x85\r\n"):
            st, h, sock = self.raw(pub, b"POST /_gate/request HTTP/1.1\r\nHost: x\r\n" + hdr
                                   + b"\r\ncsrf=", timeout=3)
            sock.close()
            self.assertEqual((st, h.get("connection")), (400, "close"), hdr)
        body = b"artifact=/artifacts/u/secret/report.html"
        st, h, sock = self.raw(pub, b"POST /_gate/request HTTP/1.1\r\nHost: x\r\n"
                               b"Content-Length: \t%d \t\r\n\r\n" % len(body) + body, timeout=3)
        sock.close()
        self.assertEqual((st, h.get("connection")), (401, None))   # read, parsed, no session

    def test_forwarded_uri_read_two_ways_is_refused(self):
        # L1: "#frag" was decided as pub/free/index.html and signed as ".../index.html#frag";
        # "//host/..." and "http://host/..." put a host into one reading of the path
        for uri in ("/artifacts/pub/free/index.html#frag", "/artifacts/u/secret/report.html#x",
                    "//evil.example/artifacts/pub/free/index.html",
                    "http://evil.example/artifacts/pub/free/index.html",
                    "/artifacts/pub/free/in dex.html", "/artifacts/pub/free/index.html\x7f"):
            st, body, h = self._auth_h(uri, "alice")
            self.assertEqual(st, 404, uri)
            self.assertIn("Nothing here", body, uri)
            self.assertNotIn("Authorization", h, uri)
        st, _, h = self._auth_h("/artifacts/pub/free/index.html", "alice")
        self.assertEqual(st, 200)
        self.assertIn("Authorization", h)

    def test_action_token_never_in_the_log(self):
        log = self.capture_log()
        token = self.gate.make_action_token("ab" * 16, "approve", self.gate._KEY, int(time.time()))
        st, _, _ = http(self.base + "/_gate/approve?token=" + urllib.parse.quote(token, safe=""),
                        cookie="sid=owner")
        self.assertEqual(st, 410)                            # no such request: still logged
        st, _, sock = self.raw(self.port_of(self.gate_public),
                               f"GET /_gate/deny?token={token} extra HTTP/1.1\r\n\r\n".encode())
        sock.close()
        self.assertEqual(st, 400)          # "Bad request syntax (<request line>)", logged too
        out = log.getvalue()
        self.assertIn('"GET /_gate/approve?<redacted> HTTP/1.1" 410', out)
        self.assertIn("token=<redacted>", out)
        self.assertNotIn(token, out)
        self.assertNotIn(token.split(".")[1], out)

    def test_client_values_cannot_forge_log_lines(self):
        log = self.capture_log()
        forged = "INFO action=approve id=deadbeef by=owner@example.com"
        self._auth_h("/artifacts/u/secret/x%0A" + urllib.parse.quote(forged), "alice")
        self._auth_h("/artifacts/u/secret/report.html?x=%0A" + urllib.parse.quote(forged), "alice")
        # urlsplit drops \n from the form value; other line breaks of str.splitlines() remain.
        # Two log lines carry the form's path: the CSRF refusal (a path inside an artifact, u/x/)
        # and the shape refusal before it (a path with no artifact root, u/x<sep>...)
        for sep in ("\x0b", "\x1e", "\x85", "\u2028"):
            for prefix in ("/artifacts/u/x/", "/artifacts/u/x"):
                http(self.base + "/_gate/request", method="POST",
                     data=urllib.parse.urlencode({"csrf": "bad", "artifact": prefix + sep + forged}),
                     headers={"Content-Type": "application/x-www-form-urlencoded"}, cookie="sid=alice")
        lines = log.getvalue().splitlines()
        self.assertFalse([ln for ln in lines if ln.startswith(forged)], lines)
        self.assertTrue([ln for ln in lines if "key=u/secret/x\\x0aINFO action" in ln], lines)
        self.assertEqual(len([ln for ln in lines if "csrf rejected" in ln and "u/x/\\" in ln]), 4,
                         lines)
        self.assertEqual(len([ln for ln in lines
                              if "request-access refused" in ln and "u/x\\" in ln]), 4, lines)

    def test_gate_pages_cannot_be_framed(self):
        USERS["fran"] = ("fran@example.com", "aaaa")
        answers = [self.auth("/artifacts/u/secret/report.html", "fran"),          # 403 deny page
                   self.auth("/artifacts/u/secret/.acl.json", "fran"),            # 404
                   http(self.base + "/artifacts/x", method="DELETE"),                # 405
                   http(self.base + "/_gate/approve?token=x"),                       # 410
                   http(self.base + "/_gate/healthz")]                               # 200
        st, _ = self.plugin_authz("/artifacts/u/secret/report.html", sid="fran")
        self.assertEqual(st, 200)
        for st, _, h in answers:
            self.assertIn("frame-ancestors 'none'", h.get("Content-Security-Policy", ""), st)
            self.assertIn("default-src 'none'", h.get("Content-Security-Policy", ""), st)
            self.assertEqual(h.get("X-Frame-Options"), "DENY", st)
            self.assertEqual(h.get("Server"), "artifact-gate/1.0", st)  # no Python version

    # -- ACL at the artifact root, keys without one, _mcp/, refused identities ----------
    def test_subfolder_files_answer_to_the_root_acl(self):
        # a zip with subfolders is one artifact: every depth opens for who the root ACL lists
        # and closes for everyone when they are removed from it
        with OBJECTS_LOCK:
            OBJECTS["u/secret/assets/css/app.css"] = b"body{}"
            OBJECTS["g/team-a/run1/index.html"] = b"<h1>g</h1>"
            OBJECTS["g/team-a/run1/a/b/c.js"] = b"1"
            OBJECTS["g/team-a/run1/.acl.json"] = json.dumps(
                {"owner": "owner@example.com", "groups": ["11111111-2222-4333-8444-555555555555"]}).encode()
        for uri, sid in (("/artifacts/u/secret/assets/css/app.css", "alice"),
                         ("/artifacts/u/secret/assets/css/app.css", "bob"),
                         ("/artifacts/g/team-a/run1/index.html", "bob"),
                         ("/artifacts/g/team-a/run1/a/b/c.js", "bob")):
            st, _, h = self._auth_h(uri, sid)
            self.assertEqual(st, 200, (uri, sid))
            self.assertIn("Authorization", h)
            st, ans = self.plugin_authz(uri, sid=sid)
            self.assertEqual((st, ans["allowed"]), (200, True), (uri, sid))
        USERS["carol4"] = ("carol4@example.com", "aaaa")
        st, body, _ = self.auth("/artifacts/u/secret/assets/css/app.css", "carol4")
        self.assertEqual(st, 403)
        self.assertIn("Request access", body)
        with OBJECTS_LOCK:
            OBJECTS["u/secret/.acl.json"] = json.dumps(
                {"owner": "owner@example.com", "users": [], "groups": []}).encode()
        self.gate._acl_cache.clear()                     # the 15 s cache, not the rule
        for uri in ("/artifacts/u/secret/report.html", "/artifacts/u/secret/assets/css/app.css"):
            st, _, _ = self.auth(uri, "alice")
            self.assertEqual(st, 403, uri)

    def test_stray_nested_acl_never_consulted_or_served(self):
        USERS["mallory"] = ("mallory@example.com", "aaaa")
        with OBJECTS_LOCK:
            OBJECTS["u/secret/sub/x.html"] = b"x"
            OBJECTS["u/secret/sub/.acl.json"] = json.dumps(
                {"owner": "mallory@example.com", "users": ["mallory@example.com"]}).encode()
        st, _, h = self._auth_h("/artifacts/u/secret/sub/x.html", "mallory")
        self.assertEqual(st, 403)
        self.assertNotIn("Authorization", h)
        _, ans = self.plugin_authz("/artifacts/u/secret/sub/x.html", sid="mallory")
        self.assertEqual((ans["allowed"], ans["reason"]), (False, "denied"))
        st, _, _ = self.auth("/artifacts/u/secret/sub/x.html", "alice")   # listed at the root
        self.assertEqual(st, 200)
        for sid in ("mallory", "alice"):
            st, body, _ = self.auth("/artifacts/u/secret/sub/.acl.json", sid)
            self.assertEqual(st, 404, sid)
            self.assertIn("Nothing here", body)
            st, _ = self.plugin_authz("/artifacts/u/secret/sub/.acl.json", sid=sid)
            self.assertEqual(st, 400, sid)

    def test_stray_pub_root_acl_closes_every_depth(self):
        # a stray ACL at a pub root (no publisher writes one) narrows the whole run for signed-in
        # visitors and closes it to anonymous ones, at every depth; a deeper one is never read
        USERS["carol"] = ("carol@example.com", "aaaa")
        with OBJECTS_LOCK:
            OBJECTS["pub/free/sub/x.html"] = b"x"
            OBJECTS["pub/free/.acl.json"] = json.dumps(
                {"owner": "owner@example.com", "users": ["alice@example.com"]}).encode()
            OBJECTS["pub/free/sub/.acl.json"] = json.dumps(
                {"owner": "carol@example.com", "users": ["carol@example.com"]}).encode()
        for uri in ("/artifacts/pub/free/index.html", "/artifacts/pub/free/sub/x.html"):
            st, _, h = self._auth_h(uri, "carol")
            self.assertEqual(st, 403, uri)
            self.assertNotIn("Authorization", h, uri)
            st, _, h = self._auth_h(uri, "alice")
            self.assertEqual(st, 200, uri)
            self.assertIn("Authorization", h, uri)
            _, ans = self.plugin_authz(uri, flag=True)                      # anonymous
            self.assertEqual((ans["allowed"], ans["reason"]), (False, "denied"), uri)
            _, ans = self.plugin_authz(uri, sid="carol")
            self.assertEqual((ans["allowed"], ans["reason"]), (False, "denied"), uri)

    # -- the anonymous pub/ decision: GET /_gate/pub-auth (decision listener) ------------
    def pub_auth(self, uri, method="GET", headers=None, cookie=None, flag=True, port=None):
        saved = self.gate.ANONYMOUS_PUB_ENABLED
        self.gate.ANONYMOUS_PUB_ENABLED = flag
        self.addCleanup(setattr, self.gate, "ANONYMOUS_PUB_ENABLED", saved)
        base = self.auth_base if port is None else f"http://127.0.0.1:{port}"
        h = {"X-Forwarded-Method": method, "X-Forwarded-Uri": uri,
             "X-Forwarded-Host": "artifacts.test.invalid"}
        h.update(headers or {})
        return http(base + "/_gate/pub-auth", headers=h, cookie=cookie)

    @staticmethod
    def _shape(st, body, h):
        # status, headers and body of an answer, Date aside (it moves with the clock)
        return st, body, tuple(sorted((k.lower(), v) for k, v in h.items() if k.lower() != "date"))

    def test_pub_auth_allows_an_existing_pub_key_without_acl_and_signs_it(self):
        uri = "/artifacts/pub/free/index.html"
        for method in ("GET", "HEAD"):
            st, body, h = self.pub_auth(uri, method)          # no cookie: anonymous
            self.assertEqual((st, body), (200, "ok"), method)
            want = self.gate.upstream_auth_headers(method, "artifacts.test.invalid", uri,
                                                   "reader", "reader-secret",
                                                   amzdate=h["X-Amz-Date"])
            self.assertEqual(h["Authorization"], want["Authorization"], method)
            self.assertIn("Credential=reader/", h["Authorization"])
        # a single-file pub artifact (the MCP's layout) too
        with OBJECTS_LOCK:
            OBJECTS["pub/mcp-report-0123abcd.html"] = b"<h1>mcp</h1>"
        self.assertEqual(self.pub_auth("/artifacts/pub/mcp-report-0123abcd.html")[0], 200)
        # /_gate/auth stays the signed-in decision: never 200 without a session
        saved = self.gate.ANONYMOUS_PUB_ENABLED
        self.gate.ANONYMOUS_PUB_ENABLED = True
        self.addCleanup(setattr, self.gate, "ANONYMOUS_PUB_ENABLED", saved)
        for method in ("GET", "HEAD"):
            st, _, h = self.auth(uri, None, method=method)
            self.assertEqual(st, 401, method)
            self.assertNotIn("Authorization", h)

    def test_pub_auth_one_uniform_answer_for_everything_it_refuses(self):
        # one answer: the same status, headers and body for a missing key, a key whose pub root
        # has an ACL, a listing, an .acl.json, _gate/, _mcp/, a malformed path, a query, a write
        # and a client S3 header; GET and HEAD alike; no login redirect, nothing from the store
        self.assertEqual(self.pub_auth("/artifacts/pub/free/index.html")[0], 200)   # control
        with OBJECTS_LOCK:
            OBJECTS["pub/closed/index.html"] = b"x"
            OBJECTS["pub/closed/.acl.json"] = json.dumps(
                {"owner": "owner@example.com", "users": ["alice@example.com"]}).encode()
        cases = [("/artifacts/pub/free/ghost.html", {}), ("/artifacts/pub/closed/index.html", {}),
                 ("/artifacts/pub/free/", {}), ("/artifacts/pub/free/.acl.json", {}),
                 ("/artifacts/pub/closed/.acl.json", {}), ("/artifacts/_gate/req/x.json", {}),
                 ("/artifacts/_mcp/x.json", {}), ("/artifacts/pub/free/index.html#x", {}),
                 ("/artifacts/pub/free/index.html?x=1", {}), ("//evil/artifacts/pub/free/x", {}),
                 ("/artifacts/u/secret/report.html", {}),
                 ("/artifacts/pub/free/index.html", {"X-Amz-Checksum-Mode": "ENABLED"})]
        shapes = set()
        for uri, extra in cases:
            for method in ("GET", "HEAD"):
                st, body, h = self.pub_auth(uri, method, headers=extra)
                self.assertEqual(st, 404, (uri, method))
                self.assertNotIn("Location", h)
                self.assertNotIn("Authorization", h)
                self.assertTrue(h["Content-Type"].startswith("text/html"), uri)
                self.assertNotIn("NoSuchKey", body)
                self.assertNotIn("<?xml", body)
                shapes.add(self._shape(st, body, h))
        for method in ("PUT", "DELETE", "POST"):
            shapes.add(self._shape(*self.pub_auth("/artifacts/pub/free/index.html", method)))
        self.assertEqual(len(shapes), 1, shapes)

    def test_pub_auth_never_lets_a_c29_spelling_through(self):
        # canaries in u/, g/, acl/ and _gate/ without an ACL; each probe spelling is refused
        # before the store is read, and never carries a signature
        self.assertEqual(self.pub_auth("/artifacts/pub/free/index.html")[0], 200)   # control
        with OBJECTS_LOCK:
            for k in ("u/canary/c.html", "g/team-a/canary/c.html", "acl/canary.html",
                      "_gate/canary.json"):
                OBJECTS[k] = b"CANARY"
        for t in ("u/canary/c.html", "g/team-a/canary/c.html", "acl/canary.html",
                  "_gate/canary.json"):
            for s in ("pub/../{}", "pub/%2e%2e/{}", "pub/%252e%252e/{}", "pub//../{}",
                      "pub/x;/../{}", "pub/free/..%2f..%2f{}", "pub/free/%5c..%5c{}"):
                uri = "/artifacts/" + s.format(t)
                st, body, h = self.pub_auth(uri)
                self.assertEqual(st, 404, uri)
                self.assertNotIn("CANARY", body)
                self.assertNotIn("Authorization", h, uri)

    def test_pub_auth_ignores_sessions_and_spoofed_targets(self):
        # a session changes nothing (with no default view no identity is asked), and a forwarded
        # URI aimed at u/ or g/ gets the uniform answer even from a visitor the ACL lists
        self.assertEqual(self.pub_auth("/artifacts/pub/free/index.html", cookie="sid=alice")[0],
                         200)
        with OBJECTS_LOCK:
            OBJECTS["g/team-a/run1/index.html"] = b"g"
            OBJECTS["pub/closed/index.html"] = b"x"
            OBJECTS["pub/closed/.acl.json"] = json.dumps(
                {"owner": "alice@example.com", "users": ["alice@example.com"]}).encode()
        for uri in ("/artifacts/u/secret/report.html", "/artifacts/g/team-a/run1/index.html",
                    "/artifacts/pub/closed/index.html"):
            for cookie in (None, "sid=alice", "sid=owner"):
                st, body, h = self.pub_auth(uri, cookie=cookie)
                self.assertEqual(st, 404, (uri, cookie))
                self.assertNotIn("Authorization", h)
                self.assertIn("Nothing here", body)

    def test_pub_auth_only_on_the_decision_listener_and_only_when_enabled(self):
        uri = "/artifacts/pub/free/index.html"
        self.assertEqual(self.pub_auth(uri)[0], 200)                           # control
        st, _, h = self.pub_auth(uri, port=self.port_of(self.gate_public))
        self.assertEqual(st, 404)
        self.assertNotIn("Authorization", h)
        st, _, h = self.pub_auth(uri, flag=False)
        self.assertEqual(st, 404)
        self.assertNotIn("Authorization", h)

    def test_pub_signed_in_reason_says_anonymous_read_by_design(self):
        st, ans = self.plugin_authz("/artifacts/pub/free/index.html", sid="alice")
        self.assertEqual((st, ans["allowed"], ans["reason"]),
                         (200, True, "pub: no ACL (anonymous read by design)"))

    def test_null_acl_at_a_pub_root_fails_closed(self):
        # a pub/ root ACL whose body is the JSON literal `null` is an unusable ACL, not "no ACL":
        # the anonymous decision, the plugin's anonymous answer and the signed-in decision all
        # refuse, as for any other malformed ACL
        self.assertEqual(self.pub_auth("/artifacts/pub/free/index.html")[0], 200)   # control
        for body in (b"null", b" null "):
            self.gate._acl_cache.clear()
            with OBJECTS_LOCK:
                OBJECTS["pub/free/.acl.json"] = body
            st, page, h = self.pub_auth("/artifacts/pub/free/index.html")
            self.assertEqual(st, 404, body)
            self.assertIn("Nothing here", page)
            self.assertNotIn("Authorization", h)
            _, ans = self.plugin_authz("/artifacts/pub/free/index.html", flag=True)    # anonymous
            self.assertEqual((ans["allowed"], ans["reason"]), (False, "denied"), body)
            _, ans = self.plugin_authz("/artifacts/pub/free/index.html", sid="alice")
            self.assertEqual((ans["allowed"], ans["reason"]), (False, "denied"), body)
            st, _, h = self._auth_h("/artifacts/pub/free/index.html", "alice")       # signed in
            self.assertEqual(st, 403, body)
            self.assertNotIn("Authorization", h)

    def test_keys_without_artifact_root_denied(self):
        # an ACL where the old per-directory lookup would find one lets nobody in
        acl = json.dumps({"owner": "alice@example.com", "users": ["alice@example.com"]}).encode()
        keys = ["u/x.html", "g/team-a/x.html", "acl/run.json", "other/run/x.html", "x.html"]
        with OBJECTS_LOCK:
            for d in ("u/", "g/team-a/", "acl/", "other/run/", ""):
                OBJECTS[d + ".acl.json"] = acl
            for k in keys:
                OBJECTS[k] = b"x"
        for k in keys:
            st, body, h = self._auth_h("/artifacts/" + k, "alice")
            self.assertEqual(st, 403, k)
            self.assertIn("Access required", body, k)
            self.assertNotIn("Authorization", h, k)
            st, ans = self.plugin_authz("/artifacts/" + k, sid="alice")
            self.assertEqual((st, ans["allowed"], ans["reason"]), (200, False, "denied"), k)

    def test_mcp_prefix_is_bad_path(self):
        with OBJECTS_LOCK:
            OBJECTS["_mcp/sessions/x.json"] = b"{}"
            OBJECTS["_mcp/sessions/.acl.json"] = json.dumps({"owner": "alice@example.com"}).encode()
        for sid in ("alice", None):
            st, body, h = self._auth_h("/artifacts/_mcp/sessions/x.json", sid)
            self.assertEqual(st, 404, sid)
            self.assertIn("Nothing here", body)
            self.assertNotIn("Authorization", h)
        st, _ = self.plugin_authz("/artifacts/_mcp/sessions/x.json", sid="alice")
        self.assertEqual(st, 400)

    def test_approval_for_a_nested_file_writes_only_the_root_acl(self):
        USERS["dora"] = ("dora@example.com", "aaaa")
        with OBJECTS_LOCK:
            OBJECTS["u/secret/assets/app.css"] = b"body{}"
        uri = "/artifacts/u/secret/assets/app.css"
        st, page, _ = self.auth(uri, "dora")
        self.assertEqual(st, 403)
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        st, page, _ = http(self.base + "/_gate/request", method="POST",
                           data=urllib.parse.urlencode({"csrf": csrf, "artifact": uri}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=dora")
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            req_keys = [k for k in OBJECTS if k.startswith("_gate/req/")]
            acls_before = sorted(k for k in OBJECTS if k.endswith(".acl.json"))
        self.assertEqual(len(req_keys), 1)              # the root ACL's owner is asked
        rec = json.loads(OBJECTS[req_keys[0]])
        self.assertEqual((rec["owner"], rec["artifact"]), ("owner@example.com", uri))
        token = self.gate.make_action_token(rec["id"], "approve", self.gate._KEY, int(time.time()))
        st, _, _ = self._post_action("approve", token)
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            acls_after = sorted(k for k in OBJECTS if k.endswith(".acl.json"))
            root = json.loads(OBJECTS["u/secret/.acl.json"])
        self.assertEqual(acls_after, acls_before)       # no ACL object created
        self.assertEqual(acls_after, ["u/secret/.acl.json"])
        self.assertIn("dora@example.com", root["users"])
        for u in (uri, "/artifacts/u/secret/report.html"):
            st, _, _ = self.auth(u, "dora")
            self.assertEqual(st, 200, u)

    def test_guest_identity_refused_on_every_endpoint(self):
        guest = "guest_example.org#EXT#@tenant.example"
        USERS["guest"] = (guest, "11111111-2222-4333-8444-555555555555")
        with OBJECTS_LOCK:
            acl = json.loads(OBJECTS["u/secret/.acl.json"])
            acl["users"].append(guest.lower())          # listed, and in the listed group
            OBJECTS["u/secret/.acl.json"] = json.dumps(acl).encode()
        log = self.capture_log()
        for uri in ("/artifacts/u/secret/report.html", "/artifacts/pub/free/index.html"):
            st, body, h = self._auth_h(uri, "guest")
            self.assertEqual(st, 403, uri)
            self.assertIn("Access refused", body)
            self.assertNotIn("Request access", body)
            self.assertNotIn("Authorization", h)
            st, ans = self.plugin_authz(uri, sid="guest", flag=True)
            self.assertEqual((st, ans["allowed"], ans["reason"], ans["user"]["id"]),
                             (200, False, "denied", None), uri)
        st, body, _ = http(self.base + "/_gate/request", method="POST",
                           data=urllib.parse.urlencode({"csrf": "x",
                                                        "artifact": "/artifacts/u/secret/report.html"}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=guest")
        self.assertEqual(st, 403)
        self.assertIn("Access refused", body)
        rid = self._pending_request("dave@example.com")
        token = self.gate.make_action_token(rid, "approve", self.gate._KEY, int(time.time()))
        st, body, _ = http(self.base + "/_gate/approve?token=" + urllib.parse.quote(token, safe=""),
                           cookie="sid=guest")
        self.assertEqual(st, 403)
        self.assertIn("Access refused", body)
        st, _, _ = http(self.base + "/_gate/approve", method="POST",
                        data=urllib.parse.urlencode({"token": token}),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        cookie="sid=guest")
        self.assertEqual(st, 403)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[f"_gate/req/{rid}.json"])["status"], "pending")
        self.assertIn("identity refused (guest account)", log.getvalue())


    # -- the default plugin view (docs/plugins.md §6) -------------------------------------
    VIEW_HOST = "artifacts.test.invalid"      # PUBLIC_HOST of this suite
    VIEW_BASE = "https://artifacts.test.invalid/_canvas/artifacts/"

    class FixedHealth:
        """Stands in for the plugin's health check: always `up`, counting the calls."""

        def __init__(self, up=True):
            self.up, self.calls = up, 0

        def available(self):
            self.calls += 1
            return self.up

    def nav(self, uri, sid=None, dest="document", mode="navigate", method="GET",
            host=VIEW_HOST, endpoint="/_gate/auth", extra=None, view="/_canvas/", flag=None,
            health=None):
        """One forwardAuth call as Traefik makes it for a browser request (the visitor's
        Sec-Fetch-* and Cookie headers passed along), with the default view set to `view`
        ("" = off) and its plugin's health check `health` (default: always up). http.client,
        so a 302 is returned as is and never followed."""
        saved = (self.gate.DEFAULT_VIEW_PREFIX, self.gate.ANONYMOUS_PUB_ENABLED,
                 self.gate.DEFAULT_VIEW_HEALTH)
        self.gate.DEFAULT_VIEW_PREFIX = view
        self.gate.DEFAULT_VIEW_HEALTH = self.FixedHealth() if health is None else health
        if flag is not None:
            self.gate.ANONYMOUS_PUB_ENABLED = flag
        self.addCleanup(setattr, self.gate, "DEFAULT_VIEW_PREFIX", saved[0])
        self.addCleanup(setattr, self.gate, "ANONYMOUS_PUB_ENABLED", saved[1])
        self.addCleanup(setattr, self.gate, "DEFAULT_VIEW_HEALTH", saved[2])
        h = {"X-Forwarded-Method": method, "X-Forwarded-Uri": uri}
        for name, value in (("X-Forwarded-Host", host), ("Sec-Fetch-Dest", dest),
                            ("Sec-Fetch-Mode", mode), ("Cookie", f"sid={sid}" if sid else None)):
            if value is not None:
                h[name] = value
        h.update(extra or {})
        conn = http_client.HTTPConnection("127.0.0.1", self.port_of(self.gate_auth), timeout=10)
        try:
            conn.request("GET", endpoint, headers=h)
            r = conn.getresponse()
            return r.status, r.read().decode("utf-8", "replace"), dict(r.getheaders())
        finally:
            conn.close()

    def _view_objects(self):
        with OBJECTS_LOCK:
            OBJECTS["u/secret/data.json"] = b"{}"
            OBJECTS["u/secret/app.css"] = b"body{}"
            OBJECTS["u/secret/sub/page.htm"] = b"<p>sub</p>"
            OBJECTS["g/team-a/run1/index.html"] = b"<h1>g</h1>"
            OBJECTS["g/team-a/run1/.acl.json"] = json.dumps(
                {"owner": "owner@example.com",
                 "groups": ["11111111-2222-4333-8444-555555555555"]}).encode()

    def _assert_redirect(self, ans, key):
        st, body, h = ans
        self.assertEqual(st, 302, (key, body))
        self.assertEqual(h.get("Location"), self.VIEW_BASE + key)
        self.assertEqual(body, "")
        self.assertEqual(h.get("Cache-Control"), "no-store")      # never cached by the browser
        for name in ("Authorization", "X-Amz-Date", "X-Amz-Content-Sha256"):
            self.assertNotIn(name, h, key)                        # nothing signed on a redirect

    def _assert_signed(self, ans, uri, method="GET", host=VIEW_HOST, pairs=()):
        st, body, h = ans
        self.assertEqual((st, body), (200, "ok"), uri)
        self.assertNotIn("Location", h, uri)
        path = uri.split("?", 1)[0]
        want = self.gate.sigv4_headers(method, host, urllib.parse.unquote(path), list(pairs), None,
                                       b"", "reader", "reader-secret", amzdate=h["X-Amz-Date"])
        self.assertEqual(h["Authorization"], want["Authorization"], uri)

    def test_default_view_redirects_a_signed_in_navigation_to_an_html_artifact(self):
        self._view_objects()
        for uri, sid in (("/artifacts/u/secret/report.html", "alice"),      # listed user
                         ("/artifacts/u/secret/report.html", "owner"),      # owner
                         ("/artifacts/u/secret/report.html", "bob"),        # group member
                         ("/artifacts/u/secret/sub/page.htm", "alice"),     # nested, .htm
                         ("/artifacts/g/team-a/run1/index.html", "bob"),    # g/ by group
                         ("/artifacts/pub/free/index.html", "alice")):      # pub/ via /_gate/auth
            with self.subTest(uri=uri, sid=sid):
                self._assert_redirect(self.nav(uri, sid), uri[len("/artifacts/"):])

    def test_default_view_off_changes_nothing(self):
        self._view_objects()
        for uri, sid in (("/artifacts/u/secret/report.html", "alice"),
                         ("/artifacts/g/team-a/run1/index.html", "bob"),
                         ("/artifacts/pub/free/index.html", "alice")):
            self._assert_signed(self.nav(uri, sid, view=""), uri)
        # the one exception: the opt-out query is served (the plain page) with or without it
        self._assert_signed(self.nav("/artifacts/u/secret/report.html?raw=1", "alice", view=""),
                            "/artifacts/u/secret/report.html?raw=1", pairs=[("raw", "1")])

    def test_default_view_leaves_every_other_allowed_read_as_it_was(self):
        self._view_objects()
        uri = "/artifacts/u/secret/report.html"
        self._assert_redirect(self.nav(uri, "alice"), "u/secret/report.html")   # control
        cases = [
            ("iframe (the plugin's own frame)", dict(dest="iframe")),
            ("frame", dict(dest="frame")),
            ("embed", dict(dest="embed", mode="no-cors")),
            ("subresource", dict(dest="script", mode="no-cors")),
            ("fetch", dict(dest="empty", mode="cors")),
            ("document but not navigate", dict(mode="no-cors")),
            ("curl: no Sec-Fetch-*", dict(dest=None, mode=None)),
            ("only Sec-Fetch-Dest", dict(mode=None)),
            ("HEAD", dict(method="HEAD")),
            ("another host", dict(host="other.example.org")),
            ("a host list", dict(host="other.example.org, " + self.VIEW_HOST)),
        ]
        for name, kw in cases:
            with self.subTest(name):
                host = kw.get("host", self.VIEW_HOST).split(",")[0].strip()
                self._assert_signed(self.nav(uri, "alice", **kw), uri,
                                    method=kw.get("method", "GET"), host=host)
        for other in ("/artifacts/u/secret/data.json", "/artifacts/u/secret/app.css"):
            self._assert_signed(self.nav(other, "alice"), other)                  # not HTML

    def test_default_view_raw_opt_out(self):
        uri = "/artifacts/u/secret/report.html"
        for view in ("/_canvas/", ""):                          # whatever the setting
            self._assert_signed(self.nav(uri + "?raw=1", "alice", view=view), uri + "?raw=1",
                                pairs=[("raw", "1")])
        self._assert_signed(self.nav(uri + "?raw=1", "alice", method="HEAD"), uri + "?raw=1",
                            method="HEAD", pairs=[("raw", "1")])
        self._assert_signed(self.nav(uri + "?raw=1", "alice", dest="iframe"), uri + "?raw=1",
                            pairs=[("raw", "1")])
        for q in ("raw=2", "raw=1&raw=1", "RAW=1", "raw", "raw=%31", "raw=1&acl", "x=1", "",
                  "&raw=1", "raw=1&response-content-type=text/plain"):
            for view in ("/_canvas/", ""):
                st, body, h = self.nav(uri + "?" + q, "alice", view=view)
                self.assertEqual(st, 404, (q, view))
                self.assertIn("Nothing here", body, q)
                self.assertNotIn("Authorization", h, q)
                self.assertNotIn("Location", h, q)
        # the opt-out never opens a read the visitor could not make
        USERS["carol5"] = ("carol5@example.com", "aaaa")
        st, body, h = self.nav(uri + "?raw=1", "carol5")
        self.assertEqual(st, 403)
        self.assertNotIn("Authorization", h)

    @staticmethod
    def _view_shape(ans):
        st, body, h = ans
        body = re.sub(r'name=csrf value="[^"]*"', 'name=csrf value=""', body)
        return st, body, tuple(sorted((k.lower(), v) for k, v in h.items() if k.lower() != "date"))

    def test_default_view_refusals_are_the_same_answer_as_without_it(self):
        # every refusal is decided before the default view is asked: the same status, headers
        # and body with and without it, so a redirect never tells a stranger an artifact exists
        self._view_objects()
        USERS["carol4"] = ("carol4@example.com", "aaaa")
        USERS["guest4"] = ("guest4_example.org#EXT#@tenant.example", "")
        cases = [("/artifacts/u/secret/report.html", None),            # anonymous: 401
                 ("/artifacts/u/secret/report.html", "carol4"),         # not listed: 403
                 ("/artifacts/u/secret/ghost.html", "carol4"),          # missing, stranger
                 ("/artifacts/u/secret/ghost.html", "alice"),           # missing, listed
                 ("/artifacts/g/team-a/run1/index.html", "alice"),      # g/ not a member
                 ("/artifacts/pub/free/ghost.html", "alice"),           # pub/ missing
                 ("/artifacts/u/x.html", "alice"),                      # no artifact root
                 ("/artifacts/u/secret/report.html", "guest4"),         # refused identity
                 ("/artifacts/u/secret/.acl.json", "alice"),            # never served
                 ("/artifacts/u/secret/", "alice"),                     # listing
                 ("/artifacts/_plugins/canvas/x.html", "alice"),        # plugin storage
                 ("//evil.example/artifacts/u/secret/report.html", "alice"),
                 ("/artifacts/u/secret/report.html#x", "alice"),
                 ("/artifacts/u/secret/report.html?x=1", "alice")]
        with OBJECTS_LOCK:
            OBJECTS["u/x.html"] = b"x"
            OBJECTS["_plugins/canvas/x.html"] = b"x"
        for uri, sid in cases:
            with self.subTest(uri=uri, sid=sid):
                on = self.nav(uri, sid)
                off = self.nav(uri, sid, view="")
                self.assertIn(on[0], (401, 403, 404))
                self.assertNotIn("Location", on[2])
                self.assertNotIn("Authorization", on[2])
                self.assertEqual(self._view_shape(on), self._view_shape(off))

    def test_default_view_location_is_this_host_and_the_decided_key_only(self):
        # keys shaped like an open redirect: the Location keeps the host, the plugin prefix and
        # the bucket, has no query or fragment, and decodes once to the key that was decided
        keys = ("u/secret/x/@evil.example.html", "u/secret/x/%2F%2Fevil.example.html",
                "u/secret/x/\\evil.example\\a.html", "u/secret/x/a b?c#d é.html",
                "u/secret/x/https:evil.example.html", "u/secret/x/\r\nSet-Cookie: a=b.html")
        with OBJECTS_LOCK:
            for k in keys:
                OBJECTS[k] = b"x"
        for key in keys:
            with self.subTest(key=key):
                uri = "/artifacts/" + urllib.parse.quote(key, safe="/")
                st, _, h = self.nav(uri, "alice")
                self.assertEqual(st, 302)
                parts = urllib.parse.urlsplit(h["Location"])
                self.assertEqual((parts.scheme, parts.netloc, parts.query, parts.fragment),
                                 ("https", self.VIEW_HOST, "", ""))
                self.assertTrue(parts.path.startswith("/_canvas/artifacts/"))
                self.assertEqual(urllib.parse.unquote(parts.path[len("/_canvas/artifacts/"):]), key)
                self.assertNotIn("Set-Cookie", h)
        # a forwarded host is never written into the Location: another host gets no redirect
        for host in ("evil.example", "evil.example, " + self.VIEW_HOST, None):
            st, _, h = self.nav("/artifacts/u/secret/report.html", "alice", host=host)
            self.assertEqual(st, 200, host)
            self.assertNotIn("Location", h, host)
        # traversal spellings stay refused, never redirected
        for uri in ("/artifacts/u/secret/..%2F..%2Fpub/free/index.html",
                    "/artifacts/u/secret/%2e%2e/%2e%2e/pub/free/index.html",
                    "/artifacts/pub/free/..%2F..%2Fu/secret/report.html"):
            st, _, h = self.nav(uri, "alice")
            self.assertEqual(st, 404, uri)
            self.assertNotIn("Location", h, uri)

    def test_default_view_on_the_anonymous_pub_route(self):
        # /_gate/pub-auth (pub/ through the gate): the decision asks no identity; the default
        # view does, and only for an allowed read that meets every other condition
        uri = "/artifacts/pub/free/index.html"
        pub = dict(endpoint="/_gate/pub-auth", flag=True)
        self._assert_signed(self.nav(uri, None, **pub), uri)                 # anonymous: plain
        self._assert_redirect(self.nav(uri, "alice", **pub), "pub/free/index.html")
        self._assert_signed(self.nav(uri, "nobody", **pub), uri)             # no valid session
        USERS["guest5"] = ("guest5_example.org#EXT#@tenant.example", "")
        self._assert_signed(self.nav(uri, "guest5", **pub), uri)             # refused identity
        for kw in (dict(dest="iframe"), dict(dest=None, mode=None), dict(method="HEAD"),
                   dict(host="other.example.org")):
            host = kw.get("host", self.VIEW_HOST)
            self._assert_signed(self.nav(uri, "alice", **kw, **pub), uri,
                                method=kw.get("method", "GET"), host=host)
        self._assert_signed(self.nav(uri + "?raw=1", "alice", **pub), uri + "?raw=1",
                            pairs=[("raw", "1")])
        self._assert_signed(self.nav(uri + "?raw=1", None, **pub), uri + "?raw=1",
                            pairs=[("raw", "1")])
        # off: a session changes nothing, and `?raw=1` is still the plain page
        self._assert_signed(self.nav(uri + "?raw=1", "alice", view="", **pub), uri + "?raw=1",
                            pairs=[("raw", "1")])
        self._assert_signed(self.nav(uri, "alice", view="", **pub), uri)
        # the proxy is not asked for a visitor without a cookie, and its failure serves the page
        with mock.patch.object(self.gate.GateHandler, "_authenticate",
                               side_effect=AssertionError("asked the proxy")):
            self._assert_signed(self.nav(uri, None, **pub), uri)
        with mock.patch.object(self.gate, "OAUTH2_AUTH_URL", "http://127.0.0.1:9/oauth2/auth"):
            self._assert_signed(self.nav(uri, "alice", **pub), uri)
        # refusals: the one uniform 404, session or not, view or not
        with OBJECTS_LOCK:
            OBJECTS["pub/closed/index.html"] = b"x"
            OBJECTS["pub/closed/.acl.json"] = json.dumps(
                {"owner": "alice@example.com", "users": ["alice@example.com"]}).encode()
        shapes = set()
        for bad in ("/artifacts/pub/free/ghost.html", "/artifacts/pub/closed/index.html",
                    "/artifacts/u/secret/report.html", "/artifacts/pub/free/"):
            for sid in (None, "alice"):
                for view in ("/_canvas/", ""):
                    ans = self.nav(bad, sid, view=view, **pub)
                    self.assertEqual(ans[0], 404, (bad, sid, view))
                    shapes.add(self._shape(*ans))
        self.assertEqual(len(shapes), 1, shapes)


    # -- the default view's health check and the login-proxy wait (docs/plugins.md §6) --------
    class PluginStub:
        """The plugin's Service: `GET /_canvas/healthz` answers as `mode` says (up, down,
        redirect); counts the requests it gets."""

        def __init__(self):
            self.mode, self.hits = "up", 0
            outer = self

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *a):
                    pass

                def do_GET(self):  # noqa: N802
                    outer.hits += 1
                    status = {"up": 200, "down": 503, "redirect": 302}[outer.mode]
                    self.send_response(status)
                    if status == 302:
                        self.send_header("Location", "http://127.0.0.1:9/elsewhere")
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()

            self.server = serve(Handler)
            self.port = self.server.server_address[1]

        def close(self):
            self.server.shutdown()
            self.server.server_close()

    def _wait(self, cond, timeout=4.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end and not cond():
            time.sleep(0.01)
        self.assertTrue(cond())

    def test_default_view_follows_the_plugin_health(self):
        # the real health check, its refresher running, against a stub plugin: unknown before
        # the first result (plain page), up (302), down or redirecting (plain page), up again,
        # gone (plain page); every plain answer is the signed read, as with no default view
        plugin = self.PluginStub()
        self.addCleanup(plugin.close)
        health = self.gate.DefaultViewHealth("127.0.0.1", plugin.port, "/_canvas/healthz",
                                             ttl=0.1, deadline=0.5, max_age=5.0)
        self.addCleanup(health.stop)
        uri, key = "/artifacts/u/secret/report.html", "u/secret/report.html"
        self._assert_signed(self.nav(uri, "alice", health=health), uri)    # not started: plain
        self.assertEqual(health.probes, 0)                    # a request never probes
        health.start()
        self._wait(health.available)
        self._assert_redirect(self.nav(uri, "alice", health=health), key)
        for mode in ("down", "redirect", "up"):
            plugin.mode = mode
            self._wait(lambda: health.available() == (mode == "up"))
            ans = self.nav(uri, "alice", health=health)
            if mode == "up":
                self._assert_redirect(ans, key)
            else:
                self._assert_signed(ans, uri)
        plugin.close()                                        # gone: connection refused
        self._wait(lambda: not health.available())
        self._assert_signed(self.nav(uri, "alice", health=health), uri)

    def test_default_view_health_order(self):
        # /_gate/auth: nothing refused, or that would not redirect anyway, asks the health
        # check. /_gate/pub-auth: the health check (a free read) comes before the session, so a
        # plugin that is down costs no login-proxy call; both only after the read was allowed
        self._view_objects()
        USERS["carol6"] = ("carol6@example.com", "aaaa")
        uri = "/artifacts/u/secret/report.html"
        for args, kw in (((uri, None), {}), ((uri, "carol6"), {}),
                         (("/artifacts/u/secret/ghost.html", "alice"), {}),
                         ((uri, "alice"), dict(dest="iframe")), ((uri, "alice"), dict(method="HEAD")),
                         ((uri, "alice"), dict(dest=None, mode=None)),
                         (("/artifacts/u/secret/data.json", "alice"), {}),
                         ((uri + "?raw=1", "alice"), {}), ((uri, "alice"), dict(host="other.example")),
                         ((uri, "alice"), dict(view=""))):
            spy = self.FixedHealth()
            self.nav(*args, health=spy, **kw)
            self.assertEqual(spy.calls, 0, (args, kw))
        spy = self.FixedHealth()
        self._assert_redirect(self.nav(uri, "alice", health=spy), "u/secret/report.html")
        self.assertEqual(spy.calls, 1)
        down = self.FixedHealth(up=False)
        self._assert_signed(self.nav(uri, "alice", health=down), uri)       # down: plain page
        self.assertEqual(down.calls, 1)
        pub = dict(endpoint="/_gate/pub-auth", flag=True)
        pub_uri = "/artifacts/pub/free/index.html"
        USERS["guest6"] = ("guest6_example.org#EXT#@tenant.example", "")
        # plugin down: plain page and no login-proxy call, whatever the visitor sends
        for sid in (None, "nobody", "guest6", "alice"):
            down, before = self.FixedHealth(up=False), PROXY_CALLS[0]
            self._assert_signed(self.nav(pub_uri, sid, health=down, **pub), pub_uri)
            self.assertEqual((down.calls, PROXY_CALLS[0] - before), (1, 0), sid)
        # plugin up: the session decides; a visitor with no cookie still costs no proxy call
        for sid, calls in ((None, 0), ("nobody", 1), ("guest6", 1)):
            spy, before = self.FixedHealth(), PROXY_CALLS[0]
            self._assert_signed(self.nav(pub_uri, sid, health=spy, **pub), pub_uri)
            self.assertEqual((spy.calls, PROXY_CALLS[0] - before), (1, calls), sid)
        spy, before = self.FixedHealth(), PROXY_CALLS[0]
        self._assert_redirect(self.nav(pub_uri, "alice", health=spy, **pub), "pub/free/index.html")
        self.assertEqual((spy.calls, PROXY_CALLS[0] - before), (1, 1))
        # a refused pub/ read never gets as far as the health check or the proxy
        spy, before = self.FixedHealth(), PROXY_CALLS[0]
        self.assertEqual(self.nav("/artifacts/pub/free/ghost.html", "alice", health=spy, **pub)[0], 404)
        self.assertEqual((spy.calls, PROXY_CALLS[0] - before), (0, 0))

    def test_default_view_pub_route_does_not_wait_on_a_hung_login_proxy(self):
        # a login proxy that accepts the connection and never answers: the anonymous pub/ read
        # is served plain after SIGNED_IN_TIMEOUT (2 s), not after a decision's 10 s
        hung = socket.socket()
        hung.bind(("127.0.0.1", 0))
        hung.listen(16)
        held = []

        def accept():
            while True:
                try:
                    held.append(hung.accept()[0])
                except OSError:
                    return
        threading.Thread(target=accept, daemon=True).start()

        def cleanup():
            hung.close()
            for c in held:
                c.close()
        self.addCleanup(cleanup)
        self.assertEqual(self.gate.SIGNED_IN_TIMEOUT, 2)
        uri = "/artifacts/pub/free/index.html"
        spy = self.FixedHealth()
        with mock.patch.object(self.gate, "OAUTH2_AUTH_URL",
                               f"http://127.0.0.1:{hung.getsockname()[1]}/oauth2-artifacts/auth"):
            t0 = time.monotonic()
            ans = self.nav(uri, "alice", endpoint="/_gate/pub-auth", flag=True, health=spy)
            took = time.monotonic() - t0
        self._assert_signed(ans, uri)
        self.assertEqual(spy.calls, 1)                        # the plugin is up
        self.assertTrue(held)                                 # the proxy was asked
        self.assertLess(took, 3.0, took)
        self.assertGreater(took, 1.5, took)                   # and the 2 s timeout ended it


    # -- provider-qualified identity: Google access and write paths -----------------------
    @staticmethod
    def _normalize_deny(body):
        body = re.sub(r"signed in as <b>[^<]*</b>", "signed in as <b></b>", body)
        return re.sub(r'name=csrf value="[^"]*"', 'name=csrf value=""', body)

    def _google_objects(self):
        with OBJECTS_LOCK:
            OBJECTS["u/gok/index.html"] = b"x"
            OBJECTS["u/gok/.acl.json"] = json.dumps({
                "owner": "owner@example.com", "users": ["google:alice@example.org"],
                "groups": [], "expires": None}).encode()
            OBJECTS["u/gbare/index.html"] = b"x"
            OBJECTS["u/gbare/.acl.json"] = json.dumps({
                "owner": "owner@example.com", "users": ["alice@example.org"],
                "groups": [], "expires": None}).encode()
            OBJECTS["u/gowner/index.html"] = b"x"
            OBJECTS["u/gowner/.acl.json"] = json.dumps({
                "owner": "google:alice@example.org",
                "users": ["google:alice@example.org"], "groups": [], "expires": None}).encode()
            OBJECTS["pub/gpub/index.html"] = b"x"
            OBJECTS["pub/gpubacl/index.html"] = b"x"
            OBJECTS["pub/gpubacl/.acl.json"] = json.dumps({
                "owner": "owner@example.com", "users": ["google:alice@example.org"],
                "groups": [], "expires": None}).encode()
            OBJECTS["g/team/grun/index.html"] = b"x"
            OBJECTS["g/team/grun/.acl.json"] = json.dumps({
                "owner": "owner@example.com", "users": ["google:alice@example.org"],
                "groups": [], "expires": None}).encode()

    def _google_users(self):
        USERS.update({
            "g_alice": ("alice@example.org", "", True, "google"),
            "g_bob": ("bob@example.org", "", True, "google"),
            "g_out": ("out@example.net", "", True, "google"),
            "g_guest": ("guest_example.org#EXT#@example.org", "", True, "google"),
            "g_noconn": ("noconn@example.com", "", True, None),
            "g_unk": ("unk@example.com", "", True, "other-id"),
            "g_mismatch": ("mismatch@example.com", "", True, "microsoft",
                           {"token_email": "other@example.com"}),
            "g_unverified": ("unverified@example.com", "", True, "microsoft",
                             {"email_verified": False}),
        })

    def test_google_access_matrix(self):
        self._google_objects()
        self._google_users()
        buf = self.capture_log()
        cases = [
            ("listed_google_u", "g_alice", "/artifacts/u/gok/index.html",
             200, None, "authz"),
            ("unlisted_google_u", "g_bob", "/artifacts/u/gok/index.html",
             403, "google-denied:not-listed", "authz"),
            ("bare_entry_not_google", "g_alice", "/artifacts/u/gbare/index.html",
             403, "google-denied:not-listed", "authz"),
            ("outside_domain_uniform", "g_out", "/artifacts/u/gok/index.html",
             403, "reason=domain-not-allowed", "identity"),
            ("google_pub_no_acl", "g_alice", "/artifacts/pub/gpub/index.html",
             403, "google-denied:pub", "authz"),
            ("google_pub_acl_listed", "g_alice", "/artifacts/pub/gpubacl/index.html",
             403, "google-denied:pub", "authz"),
            ("google_group_artifact", "g_alice", "/artifacts/g/team/grun/index.html",
             403, "google-denied:group-artifact", "authz"),
            ("google_owner_listed", "g_alice", "/artifacts/u/gowner/index.html",
             403, "google-denied:owner", "authz"),
            ("guest_refused", "g_guest", "/artifacts/u/gok/index.html",
             403, "reason=identity-malformed", "identity"),
            ("provider_missing", "g_noconn", "/artifacts/u/gok/index.html",
             403, "reason=provider-missing", "identity"),
            ("provider_unknown", "g_unk", "/artifacts/u/gok/index.html",
             403, "reason=provider-unknown", "identity"),
            ("token_email_mismatch", "g_mismatch", "/artifacts/u/gok/index.html",
             403, "reason=token-email-mismatch", "identity"),
            ("email_unverified", "g_unverified", "/artifacts/u/gok/index.html",
             403, "reason=email-unverified", "identity"),
        ]
        for name, sid, uri, want_status, want_reason, kind in cases:
            start = len(buf.getvalue())
            st, _body, _hdrs = self.auth(uri, sid)
            segment = buf.getvalue()[start:]
            self.assertEqual(st, want_status, name)
            if want_reason:
                self.assertIn(want_reason, segment, name)
            reason = "-"
            for line in segment.splitlines():
                if want_reason and want_reason in line:
                    m = re.search(r"reason=([^\s]+)", line)
                    reason = m.group(1) if m else want_reason.lstrip("reason=")
                    break
            print("MATRIX", name, "sid=" + sid, "uri=" + uri,
                  "status=" + str(st), "reason=" + reason)
        # an outside-domain identity gets the same uniform 403 page for every key
        for uri in ("/artifacts/u/gok/index.html", "/artifacts/u/gowner/index.html"):
            st, body, _ = self.auth(uri, "g_out")
            self.assertEqual(st, 403)
            self.assertIn("Access refused", body)
        # a listed Google identity is also allowed by the plugin authz answer
        st, ans = self.plugin_authz("/artifacts/u/gok/index.html", sid="g_alice")
        self.assertEqual((st, ans["allowed"], ans["reason"], ans["user"]["id"]),
                         (200, True, "user", "google:alice@example.org"))
        st, ans = self.plugin_authz("/artifacts/u/gok/index.html", sid="g_bob")
        self.assertEqual((st, ans["allowed"], ans["reason"]), (200, False, "denied"))

    def test_google_request_approve_flow_and_write_logs(self):
        self._google_objects()
        self._google_users()
        USERS["g_req"] = ("carol@example.org", "", True, "google")
        USERS["plainstr"] = ("stranger@example.com", "")
        with OBJECTS_LOCK:
            OBJECTS["u/gflow/report.html"] = b"x"
            OBJECTS["u/gflow/.acl.json"] = json.dumps({
                "owner": "owner@example.com", "users": [], "groups": [],
                "expires": None}).encode()
        buf = self.capture_log()
        # the 403 page for an unlisted Google user equals the one for a Microsoft stranger
        st_g, body_g, _ = self.auth("/artifacts/u/gflow/report.html", "g_bob")
        st_m, body_m, _ = self.auth("/artifacts/u/gflow/report.html", "plainstr")
        self.assertEqual((st_g, st_m), (403, 403))
        self.assertEqual(self._normalize_deny(body_g), self._normalize_deny(body_m))
        # 1) the Google user requests access from the deny page
        st, page, _ = self.auth("/artifacts/u/gflow/report.html", "g_req")
        self.assertEqual(st, 403)
        csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
        st, page, _ = http(self.base + "/_gate/request", method="POST",
                           data=urllib.parse.urlencode({
                               "csrf": csrf, "artifact": "/artifacts/u/gflow/report.html"}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=g_req")
        self.assertEqual(st, 200)
        self.assertIn("Request sent", page)
        with OBJECTS_LOCK:
            req_keys = [k for k in OBJECTS if k.startswith("_gate/req/")]
        self.assertEqual(len(req_keys), 1)
        rec = json.loads(OBJECTS[req_keys[0]])
        self.assertEqual(rec["requester"], "google:carol@example.org")
        self.assertEqual(rec["provider"], "google")
        # 2) a Google session cannot act on the owner's approve link
        token = self.gate.make_action_token(rec["id"], "approve", self.gate._KEY,
                                            int(time.time()))
        url = self.base + "/_gate/approve?token=" + urllib.parse.quote(token, safe="")
        st, body, _ = http(url, cookie="sid=g_alice")
        self.assertEqual(st, 403)
        self.assertIn("Not the owner", body)
        with OBJECTS_LOCK:
            self.assertEqual(json.loads(OBJECTS[req_keys[0]])["status"], "pending")
        # 3) the Microsoft owner confirms and approves
        st, page, _ = http(url, cookie="sid=owner")
        self.assertEqual(st, 200)
        self.assertIn("Confirm", page)
        st, page, _ = http(url, method="POST",
                           data=urllib.parse.urlencode({"token": token}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=owner")
        self.assertEqual(st, 200)
        with OBJECTS_LOCK:
            acl = json.loads(OBJECTS["u/gflow/.acl.json"])
        self.assertEqual(acl["users"], ["google:carol@example.org"])
        self.assertEqual(acl["owner"], "owner@example.com")
        self.assertNotIn("carol@example.org", acl["users"])
        # 4) the next Google read is allowed and plugins see the canonical identity
        st, _, _ = self.auth("/artifacts/u/gflow/report.html", "g_req")
        self.assertEqual(st, 200)
        st, ans = self.plugin_authz("/artifacts/u/gflow/report.html", sid="g_req")
        self.assertEqual((st, ans["allowed"], ans["reason"], ans["user"]["id"]),
                         (200, True, "user", "google:carol@example.org"))
        out = buf.getvalue()
        self.assertIn("requester=google:carol@example.org provider=google", out)
        self.assertIn("action=approve", out)
        self.assertIn("requester=google:carol@example.org requester_provider=google", out)
        self.assertIn("authz user=google:carol@example.org provider=google", out)

    def test_google_spoofed_headers_and_mismatched_token_cannot_read_or_write(self):
        self._google_objects()
        self._google_users()
        with OBJECTS_LOCK:
            before_keys = set(OBJECTS)
            acl_before = OBJECTS["u/gok/.acl.json"]
        # a visitor header claiming another identity is ignored; the proxy answer decides
        st, _, _ = http(self.auth_base + "/_gate/auth",
                        headers={"X-Forwarded-Method": "GET",
                                 "X-Forwarded-Uri": "/artifacts/u/gok/index.html",
                                 "X-Auth-Request-Email": "google:alice@example.org",
                                 "X-Auth-Request-Groups": ""},
                        cookie="sid=g_bob")
        self.assertEqual(st, 403)
        # a mismatched id_token is refused for reads and writes, with no state change
        st, page, _ = self.auth("/artifacts/u/gok/index.html", "g_mismatch")
        self.assertEqual(st, 403)
        self.assertIn("Access refused", page)
        st, ans = self.plugin_authz("/artifacts/u/gok/index.html", sid="g_mismatch")
        self.assertEqual((st, ans["allowed"], ans["user"]["id"]), (200, False, None))
        st, page, _ = http(self.base + "/_gate/request", method="POST",
                           data=urllib.parse.urlencode({
                               "csrf": "x", "artifact": "/artifacts/u/gok/index.html"}),
                           headers={"Content-Type": "application/x-www-form-urlencoded"},
                           cookie="sid=g_mismatch")
        self.assertEqual(st, 403)
        self.assertIn("Access refused", page)
        with OBJECTS_LOCK:
            self.assertEqual(set(OBJECTS), before_keys)
            self.assertEqual(OBJECTS["u/gok/.acl.json"], acl_before)

    def test_google_session_logs_carry_canonical_identity_without_token_secret(self):
        self._google_objects()
        self._google_users()
        sentinel = "agent-sentinel-SECRET-value"
        USERS["g_sentinel"] = ("alice@example.org", "", True, "google",
                               {"signature": sentinel})
        buf = self.capture_log()
        st, _, hdrs = http(
            self.auth_base + "/_gate/auth",
            headers={"X-Forwarded-Method": "GET",
                     "X-Forwarded-Uri": "/artifacts/u/gok/index.html"},
            cookie="sid=g_sentinel; extra=" + sentinel)
        self.assertEqual(st, 200)
        self.assertNotIn(sentinel, " ".join(str(v) for v in hdrs.values()))
        st, ans = self.plugin_authz("/artifacts/u/gok/index.html", sid="g_sentinel")
        self.assertEqual((st, ans["allowed"], ans["user"]["id"]),
                         (200, True, "google:alice@example.org"))
        out = buf.getvalue()
        self.assertIn("authz user=google:alice@example.org provider=google", out)
        hits = [ln for ln in out.splitlines() if sentinel in ln]
        self.assertEqual(hits, [])
        print("SENTINEL_GREP hits=" + str(len(hits)))

    # -- the share panel (panel.py) with the real expiry container (lifecycle.py) -----------
    ADMIN = "g_alice"
    ORIGIN = "https://artifacts.test.invalid"

    def _panel_setup(self):
        import lifecycle
        from http.server import HTTPServer
        self._google_users()
        server = HTTPServer(("127.0.0.1", 0), lifecycle.Handler)
        server.s3 = self.gate.MinioClient(self.gate.MINIO_ENDPOINT, "lifecycle", "s", "artifacts")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        for name, value in (("ADMINS", frozenset({"google:alice@example.org"})),
                            ("LIFECYCLE_URL", f"http://127.0.0.1:{server.server_address[1]}")):
            patch = mock.patch.object(self.gate, name, value)
            patch.start()
            self.addCleanup(patch.stop)
        with OBJECTS_LOCK:
            OBJECTS["u/e2e-panel/index.html"] = b"<h1>panel</h1>"
            OBJECTS["u/e2e-panel/a/b.css"] = b"body{}"
            OBJECTS["u/e2e-panel/.acl.json"] = json.dumps(
                {"owner": "google:alice@example.org", "users": [], "groups": [], "expires": None}).encode()
        LIFECYCLE[0] = (b"<LifecycleConfiguration><Rule><ID>noncurrent-u-7d</ID></Rule>"
                        b"</LifecycleConfiguration>")

    def panel(self, path, form=None, sid=ADMIN, origin=ORIGIN, method=None):
        """(status, body, headers) of one panel request; a redirect is not followed."""
        headers = {"Cookie": f"sid={sid}"} if sid else {}
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            if origin:
                headers["Origin"] = origin
        conn = http_client.HTTPConnection("127.0.0.1", self.port_of(self.gate_public), timeout=30)
        try:
            conn.request(method or ("POST" if form is not None else "GET"), path, body=body, headers=headers)
            r = conn.getresponse()
            return r.status, r.read().decode(), dict(r.getheaders())
        finally:
            conn.close()

    def csrf(self, path="/e2e-panel/admin"):
        return re.search(r'name=csrf value="([^"]+)"', self.panel(path)[1]).group(1)

    def change(self, action, name="e2e-panel", **fields):
        return self.panel(f"/{name}/admin", {"csrf": self.csrf(), "action": action, **fields})

    @staticmethod
    def acl(name="e2e-panel"):
        with OBJECTS_LOCK:
            return json.loads(OBJECTS[f"u/{name}/.acl.json"])

    @staticmethod
    def keys(name):
        with OBJECTS_LOCK:
            return sorted(k for k in OBJECTS if k.startswith(f"u/{name}/"))

    def reads(self, sid):
        return self.auth("/artifacts/u/e2e-panel/index.html", sid)[0]

    def test_panel_private_shared_public(self):
        self._panel_setup()
        self.assertEqual((self.reads("g_bob"), self.reads(None)), (403, 401))
        st, _, h = self.change("access", mode="people", emails="bob@example.org")
        self.assertEqual((st, h["Location"]), (303, "/e2e-panel/admin?saved=access"))
        self.assertEqual(self.acl()["users"], ["google:bob@example.org"])
        self.assertEqual((self.reads("g_bob"), self.reads("alice"), self.reads(None)), (200, 403, 401))
        self.assertIn("you and 1 person can open it", self.panel(h["Location"])[1])
        self.assertEqual(self.change("access", mode="public", emails="bob@example.org")[0], 303)
        self.assertEqual(self.reads(None), 200)
        # an email typed without choosing its option saves nothing
        st, page, _ = self.change("access", mode="private", emails="new@example.org")
        self.assertEqual(st, 422)
        self.assertIn("new@example.org</textarea>", page)
        self.assertTrue(self.acl()["public"])
        self.assertIn("is not a full email", self.change("access", mode="people", emails="a@b")[1])
        self.assertEqual(self.change("access", mode="private", emails="bob@example.org")[0], 303)
        self.assertEqual((self.acl()["users"], self.acl()["public"]), ([], False))
        self.assertEqual((self.reads("g_bob"), self.reads(None)), (403, 401))

    def test_panel_is_for_the_administrator_only(self):
        self._panel_setup()
        for path in ("/admin", "/e2e-panel/admin"):
            for sid in ("g_bob", "alice"):
                st, page, _ = self.panel(path, sid=sid)
                self.assertEqual(st, 403, (path, sid))
                self.assertIn("Use another account", page)
            st, _, h = self.panel(path, sid=None)
            self.assertEqual(st, 302)
            self.assertIn("/oauth2-artifacts/sign_in?rd=", h["Location"])
        st, page, _ = self.panel("/admin")
        self.assertEqual(st, 200)
        self.assertIn('aria-label="Manage e2e-panel"', page)
        self.assertEqual(self.panel("/nothing/admin")[0], 404)
        with OBJECTS_LOCK:
            OBJECTS["u/gone/.acl.json"] = b"{}"                 # only an ACL: does not exist
        self.assertEqual(self.panel("/gone/admin")[0], 404)
        self.assertNotIn("gone", self.panel("/admin")[1])
        with mock.patch.object(self.gate, "ADMINS", frozenset()):
            self.assertEqual(self.panel("/admin")[0], 404)

    def test_panel_refuses_a_hostile_artifact(self):
        self._panel_setup()
        token = self.csrf()
        before = self.acl()
        form = {"action": "access", "mode": "public", "emails": ""}
        for sid in (self.ADMIN, None):
            for origin in ("null", "https://s3.e-dani.com", None):
                st, _, _ = self.panel("/e2e-panel/admin", {**form, "csrf": token}, sid=sid, origin=origin)
                self.assertEqual(st, 403, (sid, origin))
        for bad in ("", "x.y"):
            self.assertEqual(self.panel("/e2e-panel/admin", {**form, "csrf": bad})[0], 403)
        self.assertEqual(self.acl(), before)

    def test_panel_does_not_overwrite_another_writer(self):
        self._panel_setup()
        token = self.csrf()

        def other():
            acl = json.loads(OBJECTS["u/e2e-panel/.acl.json"])
            OBJECTS["u/e2e-panel/.acl.json"] = json.dumps({**acl, "users": ["google:x@example.org"]}).encode()
        with OBJECTS_LOCK:
            AFTER_GET["u/e2e-panel/.acl.json"] = [lambda: None, other]
        st, page, _ = self.panel("/e2e-panel/admin", {"csrf": token, "action": "access", "mode": "public"})
        self.assertEqual(st, 412)
        self.assertIn("changed while this page was open", page)
        self.assertEqual(self.acl()["users"], ["google:x@example.org"])
        self.assertNotIn("public", self.acl())

    def test_panel_expiry(self):
        self._panel_setup()
        keys = self.keys("e2e-panel")
        with OBJECTS_LOCK:
            PLAN[("COPY", "u/e2e-panel/index.html")] = ["error200"]
        st, page, _ = self.change("expiry", expires="days", days="45", days_was="")
        self.assertEqual(st, 503)
        self.assertIn("only partly applied", page)
        self.assertIsNotNone(self.acl()["expires"])              # from no end date is shorter: ACL first
        self.assertEqual(self.change("expiry", expires="days", days="45", days_was="")[0], 303)
        self.assertEqual([TAGS[k] for k in keys], [{"ttl": "45"}] * len(keys))
        self.assertEqual(sorted(MODIFIED), [k for k in keys if not k.endswith(".acl.json")])
        self.assertIn(b"<ID>ttl-45d</ID>", LIFECYCLE[0])
        self.assertIn(b"<ID>noncurrent-u-7d</ID>", LIFECYCLE[0])
        day = time.strftime("%Y-%m-%d", time.gmtime(time.time() + 45 * 86400))
        self.assertEqual(self.acl()["expires"], day)
        # longer: the date is written last, so the old one rules when a copy fails
        with OBJECTS_LOCK:
            PLAN[("COPY", "u/e2e-panel/index.html")] = ["500"]
        st, page, _ = self.change("expiry", expires="days", days="90", days_was="45")
        self.assertIn("still expires on", page)
        self.assertEqual(self.acl()["expires"], day)
        # shorter: the ACL first, so the new date rules even when a copy fails
        with OBJECTS_LOCK:
            PLAN[("COPY", "u/e2e-panel/a/b.css")] = ["500"]
        st, page, _ = self.change("expiry", expires="days", days="7", days_was="45")
        self.assertIn("already closes on", page)
        self.assertNotEqual(self.acl()["expires"], day)
        st, page, _ = self.change("expiry", expires="never", days="9", days_was="7")
        self.assertEqual(st, 422)
        for bad in ("0", "3651", "1.5", ""):
            self.assertEqual(self.change("expiry", expires="days", days=bad)[0], 422, bad)
        self.assertEqual(self.change("expiry", expires="never", days="7", days_was="7")[0], 303)
        self.assertEqual([TAGS.get(k) for k in keys], [None] * len(keys))
        self.assertIsNone(self.acl()["expires"])

    def test_panel_extends_an_expired_artifact(self):
        self._panel_setup()
        with OBJECTS_LOCK:
            OBJECTS["u/e2e-panel/.acl.json"] = json.dumps({"expires": "2020-01-01"}).encode()
        self.assertIn("This artifact expired on 1 January 2020", self.panel("/e2e-panel/admin")[1])
        self.assertEqual(self.change("expiry", expires="days", days="30", days_was="30")[0], 303)
        self.assertEqual(self.reads(self.ADMIN), 200)

    def test_panel_rename(self):
        self._panel_setup()
        self.assertEqual(self.change("expiry", expires="days", days="45")[0], 303)
        with OBJECTS_LOCK:
            OBJECTS["u/taken/index.html"] = b"x"
        before = dict(OBJECTS)
        st, page, _ = self.change("rename", new="taken")
        self.assertEqual(st, 422)
        self.assertIn("already in use", page)
        self.assertEqual(OBJECTS, before)
        for bad in ("admin", "No", "e2e-panel"):
            self.assertEqual(self.change("rename", new=bad)[0], 422, bad)
        with OBJECTS_LOCK:
            PLAN[("COPY", "u/new-name/index.html")] = ["error200"]
        st, page, _ = self.change("rename", new="new-name")
        self.assertEqual(st, 503)
        self.assertEqual(self.acl("new-name")["renaming_from"], "e2e-panel")
        self.assertEqual(len(self.keys("e2e-panel")), 3)           # nothing deleted
        for path in ("/e2e-panel/admin", "/new-name/admin"):
            self.assertIn("Finish moving to new-name", self.panel(path)[1], path)
        self.assertIn("Moving from e2e-panel", self.panel("/admin")[1])
        self.assertEqual(self.change("access", mode="public")[0], 409)
        st, _, h = self.change("rename", new="new-name")
        self.assertEqual((st, h["Location"]), (303, "/new-name/admin?saved=address"))
        self.assertEqual(self.keys("e2e-panel"), [])
        self.assertNotIn("renaming_from", self.acl("new-name"))
        self.assertEqual([TAGS[k] for k in self.keys("new-name")], [{"ttl": "45"}] * 3)
        self.assertEqual(self.panel("/e2e-panel/admin")[0], 404)
        self.assertEqual(self.auth("/artifacts/u/e2e-panel/index.html", self.ADMIN)[0], 404)
        self.assertEqual(self.auth("/artifacts/u/new-name/index.html", self.ADMIN)[0], 200)

    def test_panel_rename_without_expiry_has_no_tag_and_no_rule(self):
        self._panel_setup()
        with OBJECTS_LOCK:
            TAGS["u/e2e-panel/index.html"] = {"ttl": "7"}       # the copy would keep it
        rules = LIFECYCLE[0]
        self.assertEqual(self.change("rename", new="forever")[0], 303)
        self.assertEqual([TAGS.get(k) for k in self.keys("forever")], [None] * 3)
        self.assertEqual(LIFECYCLE[0], rules)

    def test_panel_links_a_single_file_artifact_to_its_file(self):
        self._panel_setup()
        with OBJECTS_LOCK:
            OBJECTS["u/e2e-pdf/e2e-pdf.pdf"] = b"%PDF"
            OBJECTS["u/e2e-pdf/.acl.json"] = b"{}"
        self.assertIn('href="/e2e-pdf/e2e-pdf.pdf">e2e-pdf</a>', self.panel("/admin")[1])
        page = self.panel("/e2e-pdf/admin")[1]
        self.assertIn('href="/e2e-pdf/e2e-pdf.pdf">Open artifact', page)
        self.assertIn(f"{self.ORIGIN}/e2e-pdf/e2e-pdf.pdf</code>", page)
        self.assertEqual(self.change("rename", name="e2e-pdf", new="doc")[0], 303)
        self.assertIn(f"{self.ORIGIN}/doc/e2e-pdf.pdf</code>", self.panel("/doc/admin")[1])
        self.assertIn('href="/doc/e2e-pdf.pdf">doc</a>', self.panel("/admin")[1])

    def test_panel_keeps_both_identities_of_one_address(self):
        self._panel_setup()
        both = ["bob@example.org", "google:bob@example.org"]
        with OBJECTS_LOCK:
            OBJECTS["u/e2e-panel/.acl.json"] = json.dumps({"users": both}).encode()
        self.assertIn(">\nbob@example.org</textarea>", self.panel("/e2e-panel/admin")[1])
        self.assertEqual(self.change("access", mode="people", emails="bob@example.org")[0], 303)
        self.assertEqual(self.acl()["users"], both)

    def test_panel_offers_no_manage_for_a_name_it_cannot_open(self):
        self._panel_setup()
        with OBJECTS_LOCK:
            OBJECTS["u/Informe_v.1/index.html"] = b"x"
            OBJECTS["u/Informe_v.1/.acl.json"] = b"{}"
        page = self.panel("/admin")[1]
        self.assertIn("<b class=name>Informe_v.1</b>", page)
        self.assertIn("cannot be managed here", page)
        self.assertNotIn("Manage Informe_v.1", page)

    def test_panel_lists_the_older_artifacts(self):
        self._panel_setup()
        with OBJECTS_LOCK:
            OBJECTS["lan/index.json"] = json.dumps({"artifacts": [
                {"url": "https://s3.e-dani.com/artifacts/lan/a.html", "title": "Old <one>"},
                {"url": "javascript:alert(1)", "title": "no"},
                {"url": "https://x/expired", "expiresAt": "2020-01-01"}]}).encode()
        page = self.panel("/admin")[1]
        self.assertIn("Older artifacts (1)", page)
        self.assertIn("Old &lt;one&gt;", page)
        self.assertNotIn("javascript:", page)
        with OBJECTS_LOCK:
            OBJECTS["lan/index.json"] = b"{"
        self.assertIn("could not be loaded", self.panel("/admin")[1])

    # -- admin mode on opening an artifact (INFRA-2437) ----------------------------------
    def index(self, sid=ADMIN):
        # Backend request after forwardAuth: even a forged routing hint is not a session.
        return http(self.base + "/artifacts/u/e2e-panel/index.html",
                    headers={"Host": self.VIEW_HOST, "Sec-Fetch-Dest": "document",
                             "Sec-Fetch-Mode": "navigate", "X-Artifact-View": "admin"},
                    cookie=f"sid={sid}" if sid else None)

    def test_admin_mode_opens_the_artifact_itself(self):
        self._panel_setup()
        uri = "/artifacts/u/e2e-panel/index.html"
        with mock.patch.object(self.gate, "UPSTREAM_SIGNING", False):
            st, _, h = self.nav(uri, self.ADMIN, view="")
        self.assertEqual((st, h["X-Artifact-View"]), (200, "admin"))
        for name in ("Location", "Authorization", "X-Amz-Date", "X-Amz-Content-Sha256"):
            self.assertNotIn(name, h)
        st, body, h = self.index()
        self.assertEqual(st, 200)
        self.assertNotIn("Location", h)
        self.assertEqual(h["Content-Security-Policy"], "sandbox allow-scripts allow-downloads")
        self.assertEqual(h["Cache-Control"], "no-store")
        self.assertEqual(int(h["Content-Length"]), len(body.encode()))
        self.assertTrue(body.startswith("<h1>panel</h1><artifact-admin>"))
        self.assertIn("Only me &middot; no end date", body)
        self.assertIn(f'href="{self.ORIGIN}/e2e-panel/admin"', body)
        for token in ("<iframe", "<form", "csrf", "@example.org"):
            self.assertNotIn(token, body)
        st, page, h = self.panel("/e2e-panel/admin")
        self.assertEqual(st, 200)
        self.assertNotIn("<iframe", page)
        self.assertIn('href="/e2e-panel">Open artifact', page)
        for field in ("Who can open it", "How long it lasts", "Address"):
            self.assertIn(field, page)
        self.assertEqual(h["Content-Security-Policy"], self.gate.PAGE_CSP)
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        # Explicit raw reads still go straight to the object store.
        st, _, h = self.nav(uri + "?raw=1", self.ADMIN, view="")
        self.assertEqual(st, 200)
        self.assertIn("Authorization", h)

    def test_admin_mode_keeps_scripts_styles_and_non_html_intact(self):
        self._panel_setup()
        key = "u/e2e-panel/index.html"
        doc = ('<!doctype html><base href="https://other.invalid/"><style>a{display:none}</style>'
               '<body><script>const text = "</body>";</script><p>café</p></body></html>')
        OBJECTS[key] = doc.encode()
        CTYPES[key] = "Text/HTML; charset=utf-8"
        st, body, h = self.index()
        self.assertEqual((st, h["Content-Type"]), (200, CTYPES[key]))
        self.assertTrue(body.startswith(doc + "<artifact-admin>"))
        for mime in ("application/json", "text/htmlish", "application/octet-stream"):
            CTYPES[key] = mime
            st, body, h = self.index()
            self.assertEqual((st, body, h["Content-Type"]), (200, doc, mime))

    def test_admin_mode_saves_a_change_like_the_panel_route(self):
        self._panel_setup()
        self.assertIn(f'href="{self.ORIGIN}/e2e-panel/admin"', self.index()[1])
        st, _, h = self.change("access", mode="public", emails="")
        self.assertEqual((st, h["Location"]), (303, "/e2e-panel/admin?saved=access"))
        self.assertTrue(self.acl()["public"])
        self.assertIn("it is public", self.panel(h["Location"])[1])
        self.assertIn("Public &middot;", self.index()[1])
        st, _, h = self.change("access", mode="private", emails="")
        self.assertEqual((st, h["Location"]), (303, "/e2e-panel/admin?saved=access"))
        self.assertEqual((self.acl()["users"], self.acl()["public"]), ([], False))
        self.assertIn("Only me &middot;", self.index()[1])
        st, _, h = self.change("expiry", expires="days", days="30", days_was="")
        self.assertEqual((st, h["Location"]), (303, "/e2e-panel/admin?saved=duration"))
        self.assertIsNotNone(self.acl()["expires"])
        st, _, h = self.change("expiry", expires="never", days="30", days_was="30")
        self.assertEqual((st, h["Location"]), (303, "/e2e-panel/admin?saved=duration"))
        self.assertIsNone(self.acl()["expires"])

    def test_admin_mode_is_only_for_administrators(self):
        self._panel_setup()
        with OBJECTS_LOCK:
            acl = json.loads(OBJECTS["u/e2e-panel/.acl.json"])
            acl["users"] = ["google:bob@example.org"]
            OBJECTS["u/e2e-panel/.acl.json"] = json.dumps(acl).encode()
        uri = "/artifacts/u/e2e-panel/index.html"
        # a signed-in non-administrator: today's signed read, no redirect, no panel data
        st, body, h = self.nav(uri, "g_bob", view="")
        self.assertEqual(st, 200)
        self.assertNotIn("Location", h)
        self.assertIn("Authorization", h)
        self.assertNotIn("X-Artifact-View", h)
        for sid in (None, "g_bob", "alice"):
            self.assertEqual(self.index(sid)[0], 403)
        with mock.patch.object(self.gate, "ADMINS", frozenset()):
            self.assertNotIn("X-Artifact-View", self.nav(uri, "g_bob", view="")[2])
            self.assertNotIn("artifact-admin", self.index()[1])
        for name in ("/admin", "Who can open it", "csrf"):
            self.assertNotIn(name, body)
        # anonymous: today's 401, no redirect and no panel data
        st, body, h = self.nav(uri, None, view="")
        self.assertEqual(st, 401)
        self.assertNotIn("Location", h)
        self.assertNotIn("/admin", body)
        # the panel page itself stays closed to them (403 / sign-in redirect as today)
        for sid, code in (("g_bob", 403), ("alice", 403), (None, 302)):
            st, page, _ = self.panel("/e2e-panel/admin", sid=sid)
            self.assertEqual(st, code, sid)
            for name in ("Who can open it", "?raw=1", "name=csrf"):
                self.assertNotIn(name, page, (sid, name))
        # an administrator the artifact refuses (expired) gets the refusal, never the panel
        with OBJECTS_LOCK:
            OBJECTS["u/e2e-panel/.acl.json"] = json.dumps({"expires": "2020-01-01"}).encode()
        self.gate._acl_cache.clear()
        st, _, h = self.nav(uri, self.ADMIN, view="")
        self.assertEqual(st, 403)
        self.assertNotIn("Location", h)

    def test_admin_mode_leaves_every_other_read_as_it_was(self):
        self._panel_setup()
        uri = "/artifacts/u/e2e-panel/index.html"
        for kw in (dict(dest="iframe"), dict(dest="frame"), dict(dest="script", mode="no-cors"),
                   dict(dest=None, mode=None), dict(method="HEAD"), dict(host="other.example.org")):
            st, _, h = self.nav(uri, self.ADMIN, view="", **kw)
            self.assertEqual(st, 200, kw)
            self.assertNotIn("Location", h, kw)
            self.assertIn("Authorization", h, kw)
        for q in ("?raw=1", "?", "?x=1"):
            st, _, h = self.nav(uri + q, self.ADMIN, view="")
            self.assertNotEqual(st, 302, q)
            self.assertNotIn("Location", h, q)
        with OBJECTS_LOCK:
            OBJECTS["u/e2e-panel/sub/page.html"] = b"<p>x</p>"
            OBJECTS["u/e2e-panel/a/b.css"] = b"x"
            OBJECTS["u/admin/index.html"] = b"x"
        for uri2 in ("/artifacts/u/e2e-panel/sub/page.html", "/artifacts/u/e2e-panel/a/b.css",
                     "/artifacts/u/admin/index.html"):
            st, _, h = self.nav(uri2, self.ADMIN, view="")
            self.assertEqual(st, 200, uri2)
            self.assertNotIn("Location", h, uri2)
        # Keep signing for proxies that serve the plain object, even on an admin read.
        st, _, h = self.nav(uri, self.ADMIN, view="/_canvas/")
        self.assertIn("Authorization", h)
        self.assertEqual((st, h["X-Artifact-View"]), (200, "admin"))

    def test_admin_mode_on_a_public_artifact(self):
        self._panel_setup()
        with OBJECTS_LOCK:
            OBJECTS["u/e2e-panel/.acl.json"] = json.dumps({"public": True}).encode()
        uri = "/artifacts/u/e2e-panel/index.html"
        before = PROXY_CALLS[0]
        st, _, h = self.nav(uri, None, view="")
        self.assertEqual(st, 200)
        self.assertNotIn("Location", h)
        self.assertNotIn("X-Artifact-View", h)
        self.assertEqual(PROXY_CALLS[0], before)             # anonymous: proxy is not asked
        st, _, h = self.nav(uri, "g_bob", view="")
        self.assertEqual(st, 200)
        self.assertNotIn("Location", h)
        self.assertNotIn("X-Artifact-View", h)
        for sid in (None, "g_bob"):
            self.assertEqual(self.index(sid)[0], 403)
        st, _, h = self.nav(uri, self.ADMIN, view="")
        self.assertEqual((st, h["X-Artifact-View"]), (200, "admin"))
        self.assertIn("Public &middot;", self.index()[1])


if __name__ == "__main__":
    unittest.main()
