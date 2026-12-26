#!/usr/bin/env python3
"""Unit tests for the gate identity model: ASCII fold and address grammar, canonical Google
identity, per-provider domain lists and closed connector map, fail-closed provider derivation,
Google access rules, display names and canonical write paths.

Run:  python3 -I -m unittest discover -s tests -p 'test_gate_identity.py' -v
"""

import base64
import hashlib
import importlib.util
import io
import json
import logging
import os
import subprocess
import sys
import unittest
from email.message import Message
from unittest import mock

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_PATH = os.path.join(_ROOT, "gate", "gate.py")
sys.path.insert(0, os.path.join(_ROOT, "gate"))
NOW = 1_800_000_000
KEY = b"k" * 32

_BASE_ENV = {
    "MINIO_ACCESS_KEY": "test-ak",
    "MINIO_SECRET_KEY": "test-sk-not-a-secret",
    "GATE_READ_ACCESS_KEY": "test-read-ak",
    "GATE_READ_SECRET_KEY": "test-read-sk-not-a-secret",
    "OAUTH2_AUTH_URL": "http://oauth2.test.invalid/oauth2-artifacts/auth",
    "HMAC_KEY_B64": base64.b64encode(KEY).decode(),
    "GATE_PORT": "0",
    "GATE_AUTH_PORT": "0",
    "GATE_MICROSOFT_DOMAINS": "example.com",
    "GATE_GOOGLE_DOMAINS": "example.org",
    "GATE_DEX_CONNECTOR_MICROSOFT": "microsoft",
    "GATE_DEX_CONNECTOR_GOOGLE": "google",
}
_LOADED = [0]


def load_gate(**env):
    """Fresh gate module instance with env overrides applied only for the import."""
    merged = {**_BASE_ENV, **env}
    saved = {k: os.environ.get(k) for k in merged}
    os.environ.update(merged)
    try:
        _LOADED[0] += 1
        name = f"artifact_gate_identity_{_LOADED[0]}"
        spec = importlib.util.spec_from_file_location(name, _PATH)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _b64u(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def make_token(email="alice@example.com", name=None, connector="microsoft",
               email_verified=True, token_email=None, include_connector=True,
               signature="sig", extra=None):
    claims = {"email": token_email if token_email is not None else email,
              "email_verified": email_verified}
    if include_connector and connector is not None:
        claims["federated_claims"] = {"connector_id": connector}
    if name is not None:
        claims["name"] = name
    if extra:
        claims.update(extra)
    return f"{_b64u({'alg': 'RS256'})}.{_b64u(claims)}.{signature}"


def auth_headers(email=None, token=None, groups=None):
    hdrs = Message()
    if email is not None:
        hdrs["X-Auth-Request-Email"] = email
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if groups is not None:
        hdrs["X-Auth-Request-Groups"] = groups
    return hdrs


class AddressGrammarTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate = load_gate()

    def test_ascii_fold_folds_only_ascii(self):
        fold = self.gate._ascii_fold
        self.assertEqual(fold("Alice@EXAMPLE.Org"), "alice@example.org")
        for ch in ("K", "İ", "ı", "ſ", "Ａ", "é"):
            self.assertEqual(fold("a" + ch + "B"), "a" + ch + "b", repr(ch))

    def test_valid_addresses_are_folded_and_accepted(self):
        parse = self.gate.parse_identity_address
        cases = {
            "Alice@Example.Org": "alice@example.org",
            "o'brien@example.org": "o'brien@example.org",
            "a.b_c+d-e@example.org": "a.b_c+d-e@example.org",
            "a@b.example.org": "a@b.example.org",
            "0@a1.example.org": "0@a1.example.org",
        }
        for raw, want in cases.items():
            self.assertEqual(parse(raw), want, raw)
        domain = "@example.org"
        at254 = "a" * (254 - len(domain)) + domain
        self.assertEqual(len(at254), 254)
        self.assertEqual(parse(at254), at254)

    def test_invalid_addresses_are_refused(self):
        parse = self.gate.parse_identity_address
        domain = "@example.org"
        at255 = "a" * (255 - len(domain)) + domain
        bad = [
            None, 42, "", "alice", "@example.org", "alice@", "alice@example",
            "alice@.example.org", "alice@example..org", ".alice@example.org",
            "alice..b@example.org", "a b@example.org", " alice@example.org",
            "alice@example.org ", "\talice@example.org", "alice@example.org\n",
            "partner#EXT#@example.org", "a#b@example.org", "a/b@example.org",
            "a?b@example.org", "a%b@example.org", "$search@example.org",
            "a' or 'a'='a", "alice@@example.org", "alice@example.org@example.org",
            "a'--@x", "alice@-example.org", "alice@example-.org",
            "alice@example.org-", "alice@example_o.org", at255,
            "aliceK@example.org", "İlice@example.org",
            "aliceı@example.org", "alice@exampleſorg",
            "Ａlice@example.org", "alice​@example.org",
            "alice @example.org", "café@example.org",
            "a\x00@example.org", "a\r@example.org",
        ]
        for raw in bad:
            self.assertIsNone(parse(raw), repr(raw))

    def test_canonical_google_identity(self):
        canon = self.gate.canonical_google_identity
        self.assertEqual(canon("Alice@Example.Org"), "google:alice@example.org")
        self.assertEqual(canon("o'brien@example.org"), "google:o'brien@example.org")
        for bad in (None, "", "alice", "alice@example", "x#EXT#@example.org",
                    "a..b@example.org", "aliceK@example.org"):
            self.assertIsNone(canon(bad), repr(bad))

    def test_grammar_uses_no_unicode_folding_regex(self):
        src = open(_PATH, encoding="utf-8").read()
        self.assertNotIn("IGNORECASE", src)
        self.assertIsNone(__import__("re").search(r"re\.I\b", src))


class StartupConfigTest(unittest.TestCase):
    def test_valid_lists_and_connectors_load(self):
        mod = load_gate(GATE_MICROSOFT_DOMAINS="example.com,example.org,example.com",
                        GATE_GOOGLE_DOMAINS="example.org,example.net",
                        GATE_DEX_CONNECTOR_MICROSOFT="ms-conn",
                        GATE_DEX_CONNECTOR_GOOGLE="gg-conn")
        self.assertEqual(mod.MICROSOFT_DOMAINS, ("example.com", "example.org"))
        self.assertEqual(mod.GOOGLE_DOMAINS, ("example.org", "example.net"))
        self.assertEqual(mod.DEX_CONNECTOR_PROVIDERS,
                         {"ms-conn": "microsoft", "gg-conn": "google"})

    def test_google_domains_malformed_refuses_startup(self):
        bad = ["*", "*.example.org", "example.org,", ",example.org",
               "example.org,,example.net", "example", "Example.org", "example .org",
               "exa_mple.org", "example.org;x", "example\\.org",
               "exämple.org", "Kexample.org", "localhost"]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                load_gate(GATE_GOOGLE_DOMAINS=value)

    def test_microsoft_domains_malformed_refuses_startup(self):
        for value in ("*", "example.org,", "Example.com", "exämple.org", "example"):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                load_gate(GATE_MICROSOFT_DOMAINS=value)

    def test_empty_domain_lists_are_allowed_and_disable_providers(self):
        mod = load_gate(GATE_MICROSOFT_DOMAINS="", GATE_GOOGLE_DOMAINS="",
                        GATE_DEX_CONNECTOR_GOOGLE="")
        self.assertEqual(mod.MICROSOFT_DOMAINS, ())
        self.assertEqual(mod.GOOGLE_DOMAINS, ())
        self.assertEqual(mod.DEX_CONNECTOR_PROVIDERS, {"microsoft": "microsoft"})

    def test_connector_env_validated_and_unset_fails_closed(self):
        for value in ("Bad", "-x", "a_b", "a b", "x" * 33):
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                load_gate(GATE_DEX_CONNECTOR_MICROSOFT=value)
        with self.assertRaises(RuntimeError):
            load_gate(GATE_DEX_CONNECTOR_MICROSOFT="same",
                      GATE_DEX_CONNECTOR_GOOGLE="same")
        # an unset connector id leaves that provider unmapped (never defaulted to Microsoft)
        mod = load_gate(GATE_DEX_CONNECTOR_MICROSOFT="", GATE_DEX_CONNECTOR_GOOGLE="")
        self.assertEqual(mod.DEX_CONNECTOR_PROVIDERS, {})
        hdrs = auth_headers("alice@example.com", make_token())
        self.assertEqual(mod._derive_session_identity(hdrs),
                         (None, None, "provider-unknown"))

    def test_starts_with_only_the_legacy_env_and_fails_closed(self):
        mod = load_gate(GATE_MICROSOFT_DOMAINS="", GATE_GOOGLE_DOMAINS="",
                        GATE_DEX_CONNECTOR_MICROSOFT="", GATE_DEX_CONNECTOR_GOOGLE="")
        self.assertEqual(mod.MICROSOFT_DOMAINS, ())
        self.assertEqual(mod.GOOGLE_DOMAINS, ())
        hdrs = auth_headers("alice@example.com", make_token())
        self.assertEqual(mod._derive_session_identity(hdrs),
                         (None, None, "provider-unknown"))

    def test_malformed_env_exits_nonzero_at_startup(self):
        code = (
            "import importlib.util;"
            f"import sys;sys.path.insert(0,{os.path.dirname(_PATH)!r});"
            f"spec=importlib.util.spec_from_file_location('g',{_PATH!r});"
            "m=importlib.util.module_from_spec(spec);"
            "spec.loader.exec_module(m)"
        )
        env = {**_BASE_ENV, "GATE_GOOGLE_DOMAINS": "*", "PATH": os.environ.get("PATH", "")}
        proc = subprocess.run([sys.executable, "-I", "-c", code], env=env,
                              capture_output=True, text=True)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("GATE_GOOGLE_DOMAINS", proc.stderr)


class SessionIdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate = load_gate()

    def derive(self, hdrs):
        return self.gate._derive_session_identity(hdrs)

    def test_microsoft_session_bare_lowercase_identity(self):
        hdrs = auth_headers("Alice@Example.COM",
                            make_token("Alice@Example.COM", connector="microsoft"))
        self.assertEqual(self.derive(hdrs), ("alice@example.com", "microsoft", None))

    def test_google_session_canonical_identity(self):
        hdrs = auth_headers("Alice@Example.ORG",
                            make_token("Alice@Example.ORG", connector="google"))
        self.assertEqual(self.derive(hdrs),
                         ("google:alice@example.org", "google", None))

    def test_provider_not_inferred_from_domain(self):
        mod = load_gate(GATE_MICROSOFT_DOMAINS="example.com,example.org",
                        GATE_GOOGLE_DOMAINS="example.org")
        hdrs = auth_headers("alice@example.org",
                            make_token("alice@example.org", connector="microsoft"))
        self.assertEqual(mod._derive_session_identity(hdrs),
                         ("alice@example.org", "microsoft", None))

    def test_missing_or_unknown_provider_fails_closed(self):
        cases = [
            auth_headers("alice@example.com"),
            auth_headers("alice@example.com", "not-a-jwt"),
            auth_headers("alice@example.com", "a.%%%.c"),
            auth_headers("alice@example.com", make_token(include_connector=False)),
            auth_headers("alice@example.com", make_token(connector="")),
            auth_headers("alice@example.com", make_token(connector=None)),
            auth_headers("alice@example.com",
                         make_token(extra={"federated_claims": "not-a-dict"})),
        ]
        for hdrs in cases:
            self.assertEqual(self.derive(hdrs), (None, None, "provider-missing"), hdrs)
        unknown = auth_headers("alice@example.com", make_token(connector="other-id"))
        self.assertEqual(self.derive(unknown), (None, None, "provider-unknown"))

    def test_token_email_mismatch_and_unverified_refused(self):
        mismatched = auth_headers("alice@example.com",
                                  make_token(token_email="bob@example.com"))
        self.assertEqual(self.derive(mismatched),
                         (None, "microsoft", "token-email-mismatch"))
        missing = auth_headers("alice@example.com",
                               make_token(extra={"email": None}))
        self.assertEqual(self.derive(missing),
                         (None, "microsoft", "token-email-mismatch"))
        for verified in (False, None, "true", 1):
            hdrs = auth_headers("alice@example.com",
                                make_token(email_verified=verified))
            self.assertEqual(self.derive(hdrs),
                             (None, "microsoft", "email-unverified"), repr(verified))

    def test_malformed_and_guest_identities_refused(self):
        for email in ("alice_example.org#EXT#@example.com", "aliceK@example.com",
                      "alice", "alice@example", "a..b@example.com", "a b@example.com"):
            hdrs = auth_headers(email, make_token(email))
            self.assertEqual(self.derive(hdrs),
                             (None, "microsoft", "identity-malformed"), repr(email))

    def test_domain_list_enforced_per_provider(self):
        ms_out = auth_headers("alice@example.org",
                              make_token("alice@example.org", connector="microsoft"))
        self.assertEqual(self.derive(ms_out),
                         (None, "microsoft", "domain-not-allowed"))
        gg_out = auth_headers("alice@example.com",
                              make_token("alice@example.com", connector="google"))
        self.assertEqual(self.derive(gg_out),
                         (None, "google", "domain-not-allowed"))
        gg_other = auth_headers("alice@example.net",
                                make_token("alice@example.net", connector="google"))
        self.assertEqual(self.derive(gg_other),
                         (None, "google", "domain-not-allowed"))

    def test_empty_domain_lists_disable_their_provider(self):
        class Resp:
            def __init__(self, status, hdrs):
                self.status, self.headers = status, hdrs

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def status(mod, hdrs):
            handler = object.__new__(mod.GateHandler)
            handler.headers = Message()
            with mock.patch.object(mod.urllib.request, "urlopen",
                                   return_value=Resp(202, hdrs)):
                return handler._authenticate()[2]

        ms_mod = load_gate(GATE_MICROSOFT_DOMAINS="")
        hdrs = auth_headers("alice@example.com", make_token())
        self.assertEqual(ms_mod._derive_session_identity(hdrs),
                         (None, "microsoft", "domain-not-allowed"))
        self.assertEqual(status(ms_mod, hdrs), 403)
        gg_mod = load_gate(GATE_GOOGLE_DOMAINS="")
        gh = auth_headers("alice@example.org",
                          make_token("alice@example.org", connector="google"))
        self.assertEqual(gg_mod._derive_session_identity(gh),
                         (None, "google", "domain-not-allowed"))
        self.assertEqual(status(gg_mod, gh), 403)

    def test_authenticate_status_codes_and_uniform_refusals(self):
        class Resp:
            def __init__(self, status, hdrs):
                self.status, self.headers = status, hdrs

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def run(hdrs, status=202):
            handler = object.__new__(self.gate.GateHandler)
            handler.headers = Message()
            with mock.patch.object(self.gate.urllib.request, "urlopen",
                                   return_value=Resp(status, hdrs)):
                return handler._authenticate()

        ok_hdrs = auth_headers("Alice@Example.COM",
                               make_token("Alice@Example.COM", name="Alice Example"))
        handler = object.__new__(self.gate.GateHandler)
        handler.headers = Message()
        with mock.patch.object(self.gate.urllib.request, "urlopen",
                               return_value=Resp(202, ok_hdrs)):
            self.assertEqual(handler._authenticate(),
                             ("alice@example.com", [], None))
            self.assertEqual(handler._provider, "microsoft")
            self.assertEqual(handler._display_name, "Alice Example")
        self.assertEqual(run(auth_headers(), 401), (None, [], 401))
        self.assertEqual(run(auth_headers(), 503), (None, [], 500))
        # a 202 without X-Auth-Request-Email stays a proxy contract break (500)
        self.assertEqual(run(auth_headers(None, make_token()), 202), (None, [], 500))
        # provider failures are uniform 403
        for hdrs in (auth_headers("alice@example.com"),
                     auth_headers("alice@example.com", make_token(connector="other-id")),
                     auth_headers("alice@example.com",
                                  make_token(token_email="bob@example.com")),
                     auth_headers("alice@example.com", make_token(email_verified=False)),
                     auth_headers("alice_example.org#EXT#@example.com",
                                  make_token("alice_example.org#EXT#@example.com")),
                     auth_headers("alice@example.net", make_token("alice@example.net"))):
            self.assertEqual(run(hdrs), (None, [], 403), repr(hdrs))

    def test_refusal_logs_carry_reason_provider_identity_and_no_token(self):
        class Resp:
            def __init__(self, status, hdrs):
                self.status, self.headers = status, hdrs

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        sentinel = "sentinel-SECRET-token-value"
        buf = io.StringIO()
        lg = logging.getLogger("artifact-gate")
        sh = logging.StreamHandler(buf)
        sh.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
        lg.addHandler(sh)
        self.addCleanup(lg.removeHandler, sh)
        self.addCleanup(lg.setLevel, lg.level)
        lg.setLevel(logging.INFO)
        cases = [
            (auth_headers("alice@example.com",
                          make_token(connector="unknown-id", signature=sentinel)),
             "provider-unknown", "provider=unknown"),
            (auth_headers("alice@example.com",
                          make_token(token_email="bob@example.com", signature=sentinel)),
             "token-email-mismatch", "provider=microsoft"),
            (auth_headers("alice@example.net",
                          make_token("alice@example.net", signature=sentinel)),
             "domain-not-allowed", "user=alice@example.net"),
            (auth_headers("alice_example.org#EXT#@example.com",
                          make_token("alice_example.org#EXT#@example.com",
                                     signature=sentinel)),
             "identity-malformed", "identity refused (guest account)"),
        ]
        for hdrs, reason, extra in cases:
            buf.truncate(0)
            buf.seek(0)
            handler = object.__new__(self.gate.GateHandler)
            handler.headers = Message()
            with mock.patch.object(self.gate.urllib.request, "urlopen",
                                   return_value=Resp(202, hdrs)):
                self.assertEqual(handler._authenticate(), (None, [], 403))
            out = buf.getvalue()
            self.assertIn("reason=" + reason, out)
            self.assertIn(extra, out)
            self.assertNotIn(sentinel, out)
            self.assertNotIn("Bearer ", out)


class DecideAccessTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate = load_gate()

    def decide(self, email, groups, key, acl, provider="microsoft"):
        return self.gate.decide(email, groups, key, acl, NOW, provider=provider)

    def test_legacy_microsoft_acl_and_groups_unchanged(self):
        acl = {"owner": "own@example.org", "users": ["x@example.org"],
               "groups": ["00000000-0000-4000-8000-0000000000aa"]}
        self.assertEqual(self.decide("x@example.org", [], "u/r/x.html", acl),
                         (True, "user"))
        self.assertEqual(self.decide("X@EXAMPLE.ORG", [], "u/r/x.html", acl),
                         (True, "user"))
        self.assertEqual(self.decide("own@example.org", [], "u/r/x.html", acl),
                         (True, "owner"))
        users_only = {"owner": "own@example.org", "users": ["x@example.org"]}
        self.assertEqual(self.decide("x@example.com", [], "u/r/x.html", users_only),
                         (False, "not-listed"))
        group = "00000000-0000-4000-8000-0000000000aa"
        self.assertEqual(self.decide("x@example.com", [group], "u/r/x.html", acl),
                         (True, "group"))
        self.assertIn("overage",
                      self.decide("x@example.com", [], "u/r/x.html", acl)[1])
        # a mail address distinct from the UPN entry never matches that UPN entry
        upn_acl = {"owner": "own@example.org", "users": ["user@example.org"]}
        self.assertTrue(self.decide("user@example.org", [], "u/r/x", upn_acl)[0])
        self.assertFalse(self.decide("user@example.com", [], "u/r/x", upn_acl)[0])

    def test_google_listed_allowed_on_u_artifact(self):
        acl = {"owner": "own@example.com", "users": ["google:alice@example.org"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", acl, provider="google"),
                         (True, "user"))
        upper = {"owner": "own@example.com",
                 "users": ["GOOGLE:Alice@Example.ORG"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", upper, provider="google"),
                         (True, "user"))
        bare_other = {"owner": "own@example.com",
                      "users": ["alice@example.org", "google:alice@example.org"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", bare_other, provider="google"),
                         (True, "user"))

    def test_google_unlisted_bare_and_malformed_denied(self):
        bare = {"owner": "own@example.com", "users": ["alice@example.org"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", bare, provider="google"),
                         (False, "google-denied:not-listed"))
        empty = {"owner": "own@example.com", "users": []}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", empty, provider="google"),
                         (False, "google-denied:not-listed"))
        self.assertEqual(self.decide("alice@example.org", [],
                                     "u/run/index.html", bare, provider="google"),
                         (False, "google-denied:not-listed"))
        self.assertFalse(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", None, provider="google")[0])

    def test_microsoft_never_matches_google_entry(self):
        acl = {"owner": "own@example.com", "users": ["google:alice@example.org"]}
        self.assertEqual(self.decide("alice@example.org", [], "u/run/index.html", acl),
                         (False, "not-listed"))
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", acl),
                         (False, "not-listed"))

    def test_google_denied_on_owner_even_when_listed(self):
        acl = {"owner": "google:alice@example.org",
               "users": ["google:alice@example.org"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", acl, provider="google"),
                         (False, "google-denied:owner"))
        listed_only = {"owner": "own@example.com",
                       "users": ["google:alice@example.org"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", listed_only,
                                     provider="google"),
                         (True, "user"))

    def test_google_denied_on_pub_keys(self):
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "pub/run/x.html", None, provider="google"),
                         (False, "google-denied:pub"))
        acl = {"owner": "own@example.com",
               "users": ["google:alice@example.org"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "pub/run/x.html", acl, provider="google"),
                         (False, "google-denied:pub"))
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "pub/flat.html", acl, provider="google"),
                         (False, "google-denied:pub"))

    def test_google_denied_on_group_artifacts(self):
        acl = {"owner": "own@example.com",
               "users": ["google:alice@example.org"]}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "g/team/run/index.html", acl,
                                     provider="google"),
                         (False, "google-denied:group-artifact"))
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "g/team/run/index.html", None,
                                     provider="google"),
                         (False, "google-denied:group-artifact"))

    def test_google_never_consults_groups_claim(self):
        group = "00000000-0000-4000-8000-0000000000aa"
        acl = {"owner": "own@example.com", "users": [], "groups": [group]}
        for groups in ([group], []):
            self.assertEqual(self.decide("google:alice@example.org", groups,
                                         "u/run/index.html", acl,
                                         provider="google"),
                             (False, "google-denied:groups"))

    def test_guest_and_unknown_provider_refused(self):
        acl = {"owner": "own@example.com",
               "users": ["google:alice_example.org#EXT#@example.org"]}
        self.assertEqual(self.decide("google:alice_example.org#EXT#@example.org", [],
                                     "u/run/index.html", acl, provider="google"),
                         (False, "identity-refused"))
        self.assertEqual(self.decide("alice@example.com", [], "u/run/index.html",
                                     acl, provider="other"),
                         (False, "unknown-provider"))

    def test_expiry_and_bad_acl_still_apply_to_google(self):
        acl = {"owner": "own@example.com",
               "users": ["google:alice@example.org"], "expires": "2020-01-01"}
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", acl, provider="google"),
                         (False, "expired"))
        self.assertEqual(self.decide("google:alice@example.org", [],
                                     "u/run/index.html", "not-a-dict",
                                     provider="google"),
                         (False, "bad-acl"))

    def test_plugin_authz_uses_same_decide_for_both_providers(self):
        acl = {"owner": "own@example.com",
               "users": ["google:alice@example.org", "ms@example.com"]}
        cases = [
            ("google:alice@example.org", [], "u/run/index.html", "google",
             True, "user"),
            ("google:bob@example.org", [], "u/run/index.html", "google",
             False, "denied"),
            ("google:alice@example.org", [], "pub/run/x.html", "google",
             False, "denied"),
            ("ms@example.com", [], "u/run/index.html", "microsoft",
             True, "user"),
            ("alice@example.org", [], "u/run/index.html", "microsoft",
             False, "denied"),
        ]
        for email, groups, key, provider, allowed, reason in cases:
            direct = self.gate.decide(email, groups, key, acl, NOW, provider=provider)
            self.assertEqual(direct[0], allowed, (email, provider, key))
            ans = self.gate.plugin_authz_decision(email, groups, key, acl, NOW, 200,
                                                  provider=provider)
            self.assertEqual((ans["allowed"], ans["reason"]), (allowed, reason),
                             (email, provider, key))
            self.assertEqual(ans["user"]["id"], email)
            self.assertEqual(ans["user"]["name"], email)
            detail_ans, detail = self.gate.plugin_authz_decision_detail(
                email, groups, key, acl, NOW, 200, provider=provider)
            self.assertEqual(detail_ans, ans)
            self.assertIn(detail, (direct[1], "denied"))


class DisplayNameProviderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate = load_gate()

    def name(self, email, token, provider):
        hdrs = Message()
        hdrs["Authorization"] = f"Bearer {token}"
        return self.gate.display_name_from_auth_headers(hdrs, email, provider=provider)

    def test_google_name_from_matching_token(self):
        token = make_token("Alice@Example.ORG", name="  Alice\u0000 G\n ",
                           connector="google")
        self.assertEqual(self.name("google:alice@example.org", token, "google"),
                         "Alice G")

    def test_google_fallbacks_to_identity(self):
        identity = "google:alice@example.org"
        cases = [
            make_token("bob@example.org", name="Mallory", connector="google"),
            make_token("alice@example.com", name="Mallory", connector="google"),
            make_token("alice@example.org", name="Mallory", connector="microsoft"),
            make_token("alice@example.org", name="Mallory", include_connector=False),
            make_token("alice@example.org", name="Mallory", connector="unknown"),
            "not-a-jwt", "a.%%%.c",
            make_token("alice@example.org", name=42, connector="google"),
        ]
        for token in cases:
            self.assertEqual(self.name(identity, token, "google"), identity, token[:60])

    def test_microsoft_name_with_provider_and_fallbacks(self):
        ok = make_token("Alice@Example.COM", name="Alice M", connector="microsoft")
        self.assertEqual(self.name("alice@example.com", ok, "microsoft"), "Alice M")
        for token in (
            make_token("bob@example.com", name="Mallory", connector="microsoft"),
            make_token("alice@example.com", name="Mallory", connector="google"),
            make_token("alice@example.com", name="Mallory", include_connector=False),
            "malformed",
        ):
            self.assertEqual(self.name("alice@example.com", token, "microsoft"),
                             "alice@example.com", token[:60])


class _MemMinio:
    """Minimal in-memory store with conditional-write (ETag) semantics."""

    def __init__(self, objects):
        self.objects = dict(objects)
        self.tags = {}
        self.puts = []

    @staticmethod
    def _etag(body):
        return '"%s"' % hashlib.md5(body).hexdigest()

    def get(self, key):
        if key in self.objects:
            return 200, self.objects[key]
        return 404, b""

    def get_with_etag(self, key):
        status, body = self.get(key)
        return status, body, (self._etag(body) if status == 200 else None)

    def get_tags_checked(self, key):
        if key not in self.objects:
            return None, "HTTP 404"
        return dict(self.tags.get(key, {})), None

    def put(self, key, data, ctype=None, if_match=None, tagging=None):
        if if_match is not None and (key not in self.objects
                                     or self._etag(self.objects[key]) != if_match):
            return 412
        self.objects[key] = data
        self.puts.append((key, data))
        return 200

    def head(self, key):
        return 200 if key in self.objects else 404


class GrantAccessIdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate = load_gate()

    def store(self, acl):
        return _MemMinio({"u/run/.acl.json": json.dumps(acl).encode()})

    def test_google_grant_stores_canonical_identity_in_users_only(self):
        acl = {"owner": "owner@example.com", "users": ["a@example.com"],
               "groups": ["00000000-0000-4000-8000-0000000000aa"], "expires": None}
        m = self.store(acl)
        ok, note = self.gate.grant_access(m, "/artifacts/u/run/index.html",
                                          "google:Other@Example.ORG", provider="google")
        self.assertEqual((ok, note), (True, "added"))
        saved = json.loads(m.objects["u/run/.acl.json"])
        self.assertEqual(saved["users"], ["a@example.com", "google:other@example.org"])
        self.assertEqual(saved["owner"], "owner@example.com")
        self.assertEqual(saved["groups"], acl["groups"])
        before = len(m.puts)
        ok, note = self.gate.grant_access(m, "/artifacts/u/run/index.html",
                                          "google:OTHER@EXAMPLE.ORG", provider="google")
        self.assertEqual((ok, note), (True, "already listed"))
        self.assertEqual(len(m.puts), before)

    def test_google_bare_address_with_google_provider_is_canonicalised(self):
        m = self.store({"owner": "owner@example.com", "users": []})
        ok, note = self.gate.grant_access(m, "/artifacts/u/run/index.html",
                                          "Other@Example.Org", provider="google")
        self.assertEqual((ok, note), (True, "added"))
        self.assertEqual(json.loads(m.objects["u/run/.acl.json"])["users"],
                         ["google:other@example.org"])

    def test_canonical_google_entry_inferred_from_prefix(self):
        m = self.store({"owner": "owner@example.com", "users": []})
        ok, _ = self.gate.grant_access(m, "/artifacts/u/run/index.html",
                                       "google:Other@Example.Org")
        self.assertTrue(ok)
        self.assertEqual(json.loads(m.objects["u/run/.acl.json"])["users"],
                         ["google:other@example.org"])

    def test_malformed_google_or_guest_requester_refused(self):
        for requester, provider in (
            ("google:", "google"),
            ("google:not an address", "google"),
            ("google:a..b@example.org", "google"),
            ("google:x#EXT#@example.org", "google"),
            ("GOOGLE:alice@example.org", "google"),
            ("x_example.org#EXT#@example.com", "google"),
            ("x_example.org#EXT#@example.com", "microsoft"),
        ):
            m = self.store({"owner": "owner@example.com", "users": []})
            self.assertEqual(
                self.gate.grant_access(m, "/artifacts/u/run/index.html", requester,
                                       provider=provider),
                (False, "bad requester identity"), requester)
            self.assertEqual(m.puts, [], requester)

    def test_google_requester_can_never_become_owner(self):
        m = self.store({"owner": "owner@example.com", "users": []})
        ok, _ = self.gate.grant_access(m, "/artifacts/u/run/index.html",
                                       "google:alice@example.org", provider="google")
        self.assertTrue(ok)
        saved = json.loads(m.objects["u/run/.acl.json"])
        self.assertEqual(saved["owner"], "owner@example.com")
        self.assertIn("google:alice@example.org", saved["users"])

    def test_microsoft_grant_preserves_existing_bare_behaviour(self):
        m = self.store({"owner": "own@example.com", "users": ["a@example.com"]})
        ok, note = self.gate.grant_access(m, "/artifacts/u/run/index.html",
                                          "New@Example.COM")
        self.assertEqual((ok, note), (True, "added"))
        self.assertEqual(json.loads(m.objects["u/run/.acl.json"])["users"],
                         ["a@example.com", "New@Example.COM"])

    def test_request_record_stores_canonical_requester_and_provider(self):
        class Store:
            def __init__(self):
                self.objs = {}

            def put_json(self, rel, obj):
                self.objs[rel] = json.dumps(obj)

            def get_json(self, rel):
                return json.loads(self.objs[rel]) if rel in self.objs else None

        rs = self.gate.RequestStore(Store())
        rid = rs.create("google:alice@example.org", "/artifacts/u/run/index.html",
                        "owner@example.com", NOW, provider="google")
        rec = rs.get(rid)
        self.assertEqual(rec["requester"], "google:alice@example.org")
        self.assertEqual(rec["provider"], "google")
        rid2 = rs.create("ms@example.com", "/artifacts/u/run/index.html",
                         "owner@example.com", NOW)
        self.assertEqual(rs.get(rid2)["provider"], "microsoft")


if __name__ == "__main__":
    unittest.main()
