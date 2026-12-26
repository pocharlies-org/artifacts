#!/usr/bin/env python3
"""Administrator, public artifacts, any Google account and no Microsoft connector: every row of
fixtures/acl_cases.json through the forwardAuth decision (_authz_for). The gate is loaded with
upstream signing off and no read-signing user.

Run:  python3 -I -m unittest discover -s tests -p 'test_*.py'
"""
import base64
import importlib.util
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENV = {
    "MINIO_ACCESS_KEY": "gate", "MINIO_SECRET_KEY": "gate-secret",
    "OAUTH2_AUTH_URL": "http://127.0.0.1:9/oauth2-artifacts/auth",
    "HMAC_KEY_B64": "a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=",
    "GATE_DEX_CONNECTOR_GOOGLE": "google",
    "GATE_GOOGLE_ANY_ACCOUNT": "true",
    "GATE_UPSTREAM_SIGNING": "false",
    "GATE_ADMINS": "Admin@example.org",
}


def load(env):
    sys.path.insert(0, os.path.join(ROOT, "gate"))
    spec = importlib.util.spec_from_file_location("gate_access", os.path.join(ROOT, "gate", "gate.py"))
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, env, clear=True):
        spec.loader.exec_module(module)
    return module


gate = load(ENV)


class Store:
    def __init__(self, acl, exists):
        self.acl, self.exists = acl, exists

    def get(self, key):
        if self.acl is None:
            return 404, b""
        return 200, (self.acl if isinstance(self.acl, str) else json.dumps(self.acl)).encode()

    def head(self, key):
        return 200 if self.exists else 404


def session(email, connector):
    claims = {"email": email, "email_verified": True,
              "federated_claims": {"connector_id": connector}}
    body = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return {"X-Auth-Request-Email": email, "Authorization": f"Bearer e30.{body}.sig"}


class AccessCases(unittest.TestCase):
    def decide_case(self, case):
        handler = object.__new__(gate.GateHandler)

        def authenticate():
            if case["session"] is None:
                return None, [], 401
            identity, provider, reason = gate._derive_session_identity(
                session(case["session"], case.get("connector", "google")))
            if reason:
                return None, [], 403
            handler._provider = provider
            return identity, [], None

        handler._authenticate = authenticate
        gate._acl_cache.clear()
        key = case.get("key", "u/demo/index.html")
        with mock.patch.object(gate, "MINIO", Store(case["acl"], case.get("exists", True))):
            return handler._authz_for("/artifacts/" + key)[0]

    def test_every_case(self):
        with open(os.path.join(ROOT, "tests", "fixtures", "acl_cases.json")) as f:
            cases = json.load(f)
        for case in cases:
            with self.subTest(case["name"]):
                self.assertEqual(self.decide_case(case), case["expect"])

    def test_unsigned_reads_keep_the_refusals(self):
        self.assertEqual(gate.allowed_read_headers("GET", "h", "/artifacts/u/a/index.html"), {})
        for uri in ("/artifacts/u/a/index.html?acl", "//h/artifacts/u/a/index.html"):
            self.assertIsNone(gate.allowed_read_headers("GET", "h", uri), uri)

    def test_short_path(self):
        self.assertEqual(gate.short_path("u/x/index.html"), "/x")
        self.assertEqual(gate.short_path("u/x/a b.pdf"), "/x/a%20b.pdf")
        self.assertEqual(gate.short_path("u/x/sub/index.html"), "/x/sub/index.html")
        self.assertIsNone(gate.short_path("g/t/r/index.html"))

    def test_bad_values_refuse_to_start(self):
        for name, value in (("GATE_ADMINS", "not-an-email"), ("GATE_SHORT_URLS", "1"),
                            ("GATE_UPSTREAM_SIGNING", "no")):
            with self.subTest(name), self.assertRaises(RuntimeError):
                load({**ENV, name: value})


if __name__ == "__main__":
    unittest.main()
