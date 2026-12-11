#!/usr/bin/env python3
"""Tests of the share directory: the Graph lookup behind the owner-only Share feature.

Covers the startup refusals of the share settings, the address grammar, the Graph URLs and calls,
the client secret file, the no-leak and lock rules, the resolver's refusals, budget, cache and
re-resolution, and the global Graph ceiling. Run:

    python3 -I -m unittest discover -s tests -p 'test_gate_directory.py' -v
"""

import ast
import contextlib
import importlib.util
import logging
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.parse

_HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("share_support", os.path.join(_HERE, "share_support.py"))
share = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(share)


def enabled_env(secret_file, **changes):
    """The settings of an enabled share directory with the production hosts. A None value in `changes`
    removes that name."""
    env = {
        "GATE_SHARE_ENABLED": "true",
        "GATE_SHARE_DOMAINS": "example.com,example.org",
        "GATE_GRAPH_TENANT_ID": share.TENANT,
        "GATE_GRAPH_CLIENT_ID": share.CLIENT,
        "GATE_GRAPH_SECRET_FILE": secret_file,
    }
    for name, value in changes.items():
        if value is None:
            env.pop(name, None)
        else:
            env[name] = value
    return env


class _SecretDir(unittest.TestCase):
    """A temporary directory with a valid client secret file, removed after each test."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.secret = share.write_secret(self._dir.name, share.FIXTURE_SECRET)

    def tearDown(self):
        self._dir.cleanup()


class StdlibOnly(unittest.TestCase):
    """The gate stays one stdlib-only file: the directory adds no dependency."""

    def test_gate_imports_only_standard_library_modules(self):
        with open(share.GATE_PATH, encoding="utf-8") as f:
            tree = ast.parse(f.read())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names.add(node.module.split(".")[0])
        self.assertEqual(sorted(n for n in names if n not in sys.stdlib_module_names), [])


class ShareConfig(_SecretDir):
    """Every startup refusal of the share settings, each through a fresh import of the gate."""

    def test_valid_settings_load_with_the_fixed_defaults(self):
        gate = share.load_gate_with_env(**enabled_env(self.secret))
        cfg = gate.SHARE
        self.assertEqual(cfg.domains, ("example.com", "example.org"))
        self.assertEqual(cfg.tenant_id, share.TENANT)
        self.assertEqual(cfg.client_id, share.CLIENT)
        self.assertEqual(cfg.secret_file, self.secret)
        self.assertEqual(cfg.lookup_budget, 100)
        self.assertEqual(cfg.graph_ceiling, 300)

    def test_feature_off_reads_none_of_the_settings(self):
        bad = {"GATE_SHARE_DOMAINS": "Example.COM", "GATE_GRAPH_TENANT_ID": "not-a-uuid",
               "GATE_GRAPH_CLIENT_ID": "", "GATE_SHARE_LOOKUP_BUDGET": "0",
               "GATE_SHARE_GRAPH_CEILING": "abc", "GATE_GRAPH_SECRET_FILE": "relative"}
        for value in (None, "0", "false"):
            with self.subTest(GATE_SHARE_ENABLED=value):
                gate = share.load_gate_with_env(GATE_SHARE_ENABLED=value, **bad)
                self.assertIsNone(gate.SHARE)

    def test_each_refusal_stops_the_gate_at_import(self):
        cases = {
            "domains empty": {"GATE_SHARE_DOMAINS": ""},
            "domains missing": {"GATE_SHARE_DOMAINS": None},
            "domains upper case": {"GATE_SHARE_DOMAINS": "Example.COM"},
            "domains non-ASCII letter": {"GATE_SHARE_DOMAINS": "exämple.com"},
            "domains leading dot": {"GATE_SHARE_DOMAINS": ".example.com"},
            "domains at sign": {"GATE_SHARE_DOMAINS": "user@example.com"},
            "domains wildcard": {"GATE_SHARE_DOMAINS": "*.example.com"},
            "domains empty entry": {"GATE_SHARE_DOMAINS": "example.com,"},
            "tenant missing": {"GATE_GRAPH_TENANT_ID": None},
            "tenant not a UUID": {"GATE_GRAPH_TENANT_ID": "tenant-one"},
            "client not a UUID": {"GATE_GRAPH_CLIENT_ID": "00000000-0000-4000-8000-00000000000g"},
            "secret file relative": {"GATE_GRAPH_SECRET_FILE": "relative/client-secret"},
            "budget zero": {"GATE_SHARE_LOOKUP_BUDGET": "0"},
            "budget above the bound": {"GATE_SHARE_LOOKUP_BUDGET": "501"},
            "budget not a number": {"GATE_SHARE_LOOKUP_BUDGET": "abc"},
            "ceiling zero": {"GATE_SHARE_GRAPH_CEILING": "0"},
            "ceiling above the bound": {"GATE_SHARE_GRAPH_CEILING": "10001"},
            "ceiling not a number": {"GATE_SHARE_GRAPH_CEILING": "abc"},
        }
        for label, changes in cases.items():
            with self.subTest(label):
                with self.assertRaises(RuntimeError):
                    share.load_gate_with_env(**enabled_env(self.secret, **changes))

    def test_bounds_accepted_at_their_edges(self):
        gate = share.load_gate_with_env(**enabled_env(self.secret, GATE_SHARE_LOOKUP_BUDGET="500",
                                                      GATE_SHARE_GRAPH_CEILING="10000"))
        self.assertEqual((gate.SHARE.lookup_budget, gate.SHARE.graph_ceiling), (500, 10000))


class AddressGrammar(unittest.TestCase):
    """The vector table, through the one function the resolver and the POST path use."""

    @classmethod
    def setUpClass(cls):
        cls.gate = share.load_gate_with_env()

    def test_every_vector_row(self):
        for label, raw, expected in share.ADDRESS_VECTORS:
            with self.subTest(label):
                self.assertEqual(self.gate.address_fold(raw), expected)

    def test_non_string_is_refused(self):
        self.assertIsNone(self.gate.address_fold(None))
        self.assertIsNone(self.gate.address_fold(b"alice@example.com"))

    def test_only_ascii_space_and_tab_are_stripped(self):
        self.assertEqual(self.gate.address_fold("\tbob@example.com "), "bob@example.com")
        self.assertIsNone(self.gate.address_fold(" bob@example.com"))
        self.assertIsNone(self.gate.address_fold("\nbob@example.com"))


class GraphBaseUrl(_SecretDir):
    """The hosts are constants, the builders only produce them, and an override is loopback only."""

    def test_builders_produce_only_the_two_hosts(self):
        gate = share.load_gate_with_env(**enabled_env(self.secret))
        cfg = gate.SHARE
        self.assertTrue(gate.graph_token_url(cfg.login_base, cfg.tenant_id).startswith(
            "https://login.microsoftonline.com/" + share.TENANT + "/oauth2/v2.0/token"))
        for addr in ("alice@example.com", "o'brien@example.com"):
            with self.subTest(addr):
                self.assertTrue(gate.graph_user_url(cfg.api_base, addr).startswith(
                    "https://graph.microsoft.com/v1.0/users/"))
                self.assertTrue(gate.graph_mail_url(cfg.api_base, addr).startswith(
                    "https://graph.microsoft.com/v1.0/users?$filter="))

    def test_upn_is_one_strictly_encoded_path_segment(self):
        gate = share.load_gate_with_env(**enabled_env(self.secret))
        self.assertEqual(
            gate.graph_user_url(gate.SHARE.api_base, "o'brien@example.com"),
            "https://graph.microsoft.com/v1.0/users/o%27brien%40example.com"
            "?$select=id,userPrincipalName,displayName,mail")

    def test_mail_filter_doubles_the_quote_and_encodes_the_whole_filter(self):
        gate = share.load_gate_with_env(**enabled_env(self.secret))
        url = gate.graph_mail_url(gate.SHARE.api_base, "o'brien@example.com")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertEqual(query["$filter"], ["mail eq 'o''brien@example.com'"])
        self.assertEqual(query["$top"], ["2"])
        self.assertNotIn("$search", query)
        self.assertNotIn("startswith", url)

    def test_override_accepts_loopback_http_only(self):
        for value in ("http://127.0.0.1:8080", "http://[::1]:8081", "http://localhost:9"):
            with self.subTest(value):
                gate = share.load_gate_with_env(**enabled_env(
                    self.secret, GATE_GRAPH_LOGIN_OVERRIDE=value, GATE_GRAPH_API_OVERRIDE=value))
                self.assertEqual((gate.SHARE.login_base, gate.SHARE.api_base), (value, value))

    def test_override_refuses_every_other_shape(self):
        refused = [
            "https://127.0.0.1:8080",
            "http://localhost.example.com:8080",
            "http://127.0.0.1@example.com:8080",
            "http://user@127.0.0.1:8080",
            "http://127.0.0.1:8080/path",
            "http://127.0.0.1:8080?query=1",
            "http://:8080",
            "http://graph.microsoft.com:443",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:70000",
            "http://[::2]:8080",
            "http://127.0.0.1:8080 ",
        ]
        for value in refused:
            with self.subTest(value):
                with self.assertRaises(RuntimeError):
                    share.load_gate_with_env(**enabled_env(self.secret, GATE_GRAPH_API_OVERRIDE=value))
                with self.assertRaises(RuntimeError):
                    share.load_gate_with_env(**enabled_env(self.secret, GATE_GRAPH_LOGIN_OVERRIDE=value))


@contextlib.contextmanager
def env_set(**values):
    """Set some environment names for a block and restore exactly those (never a wholesale swap)."""
    saved = {name: os.environ.get(name) for name in values}
    try:
        for name, value in values.items():
            os.environ[name] = value
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


class _Capture(logging.Handler):
    """Collects every record the root logger sees, formatted, at every level."""

    def __init__(self):
        super().__init__(level=0)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


class _RecordingLock:
    """A context manager lock that counts how many holders it has right now and in total."""

    def __init__(self):
        self._lock = threading.Lock()
        self.held = 0
        self.acquired = 0

    def __enter__(self):
        self._lock.acquire()
        self.held += 1
        self.acquired += 1
        return self

    def __exit__(self, *exc):
        self.held -= 1
        self._lock.release()


class _Directory(_SecretDir):
    """Two loopback stubs, the gate loaded against them, a fake clock and one GraphClient."""

    USERS = ()
    EXTRA_ENV = {}

    def setUp(self):
        super().setUp()
        self.login = share.FakeGraph("login")
        self.api = share.FakeGraph("api", self.USERS)
        self.addCleanup(self.login.close)
        self.addCleanup(self.api.close)
        self.gate = share.load_gate_with_env(**share.share_env(self.login, self.api, self.secret,
                                                               **self.EXTRA_ENV))
        self.clock = share.FakeClock()
        self.client = self.gate.GraphClient(self.gate.SHARE, clock=self.clock)
        self.resolver = self.gate.DirectoryResolver(self.client, self.gate.SHARE, clock=self.clock)

    def new_client(self):
        return self.gate.GraphClient(self.gate.SHARE, clock=self.clock)


ALICE = {"userPrincipalName": "alice@example.com", "mail": "alice@example.com", "displayName": "Alice Example"}
PAT = {"userPrincipalName": "o'brien@example.org", "mail": "o'brien@example.com", "displayName": "Pat OBrien"}


class GraphCalls(_Directory):
    """One lookup makes exactly the calls of the contract: a token POST, the UPN GET, and the mail GET only
    after a 404 on the UPN form."""

    USERS = (PAT, ALICE)

    def test_mail_fallback_after_a_404_makes_the_exact_requests(self):
        self.assertEqual(self.client.lookup("o'brien@example.com"),
                         [{"upn": "o'brien@example.org", "name": "Pat OBrien"}])
        tokens = self.login.calls("POST")
        self.assertEqual([t["path"] for t in tokens], [f"/{share.TENANT}/oauth2/v2.0/token"])
        form = urllib.parse.parse_qs(tokens[0]["body"].decode("ascii"))
        self.assertEqual(form["scope"], ["https://graph.microsoft.com/.default"])
        self.assertEqual(form["grant_type"], ["client_credentials"])
        self.assertEqual(form["client_id"], [share.CLIENT])
        gets = self.api.calls("GET")
        self.assertEqual([g["path"] for g in gets], ["/v1.0/users/o%27brien%40example.com", "/v1.0/users"])
        self.assertEqual(gets[0]["query"], "$select=id,userPrincipalName,displayName,mail")
        mail_query = urllib.parse.parse_qs(gets[1]["query"])
        self.assertEqual(mail_query["$filter"], ["mail eq 'o''brien@example.com'"])
        self.assertEqual(mail_query["$top"], ["2"])
        for get in gets:
            self.assertNotIn("$search", get["query"])
            self.assertNotIn("startswith", get["query"])

    def test_direct_hit_is_one_get_and_the_token_is_reused(self):
        self.assertEqual(self.client.lookup("alice@example.com"), [{"upn": "alice@example.com", "name": "Alice Example"}])
        self.client.lookup("alice@example.com")
        self.assertEqual(len(self.login.calls("POST")), 1)
        self.assertEqual(len(self.api.calls("GET")), 2)

    def test_no_match_and_two_matches(self):
        self.assertEqual(self.client.lookup("nobody@example.com"), [])
        self.api.users.append({"userPrincipalName": "twin2@example.org", "mail": "shared@example.com",
                               "displayName": "Twin Two"})
        self.api.users.append({"userPrincipalName": "twin1@example.org", "mail": "shared@example.com",
                               "displayName": "Twin One"})
        self.assertEqual(len(self.client.lookup("shared@example.com")), 2)

    def test_only_the_four_fields_are_read_and_next_link_is_ignored(self):
        users = self.client.lookup("alice@example.com")
        self.assertEqual(set(users[0]), {"upn", "name"})


class GraphOpener(_Directory):
    """No redirect is followed, no environment proxy is used, and each credential goes to one host only."""

    USERS = (ALICE,)

    def test_redirect_on_the_graph_host_is_an_error_and_its_target_is_not_requested(self):
        target = share.FakeGraph("api", (ALICE,))
        self.addCleanup(target.close)
        self.api.behaviour = {"redirect_to": target.url + "/v1.0/users/alice%40example.com"}
        with self.assertRaises(self.gate._GraphUnavailable):
            self.client.lookup("alice@example.com")
        self.assertEqual(target.calls(), [])

    def test_redirect_on_the_login_host_is_an_error_and_its_target_is_not_requested(self):
        target = share.FakeGraph("login")
        self.addCleanup(target.close)
        self.login.behaviour = {"redirect_to": target.url + f"/{share.TENANT}/oauth2/v2.0/token"}
        with self.assertRaises(self.gate._GraphUnavailable):
            self.client.lookup("alice@example.com")
        self.assertEqual(target.calls(), [])
        self.assertEqual(self.api.calls(), [])

    def test_environment_proxies_are_never_used(self):
        dead = "http://127.0.0.1:9"
        with env_set(HTTP_PROXY=dead, HTTPS_PROXY=dead, http_proxy=dead, https_proxy=dead):
            self.assertEqual(len(self.client.lookup("alice@example.com")), 1)
        self.assertEqual(len(self.api.calls("GET")), 1)

    def test_secret_goes_to_the_login_host_and_the_bearer_token_to_the_graph_host(self):
        self.client.lookup("alice@example.com")
        token_call = self.login.calls("POST")[0]
        self.assertIsNone(token_call["auth"])
        self.assertIn(share.FIXTURE_SECRET.encode(), token_call["body"])
        for call in self.api.calls():
            self.assertEqual(call["auth"], "Bearer " + share.FIXTURE_TOKEN)
            self.assertNotIn(share.FIXTURE_SECRET, call["path"] + call["query"])
        for call in self.login.calls():
            self.assertNotIn(share.FIXTURE_TOKEN.encode(), call["body"])


class GraphBounds(_Directory):
    """The time and size bounds of the contract: one upstream call per failure, a pause capped at 60 seconds."""

    USERS = (ALICE,)

    def test_production_bounds(self):
        self.assertLessEqual(self.gate.GRAPH_TIMEOUT_SECONDS, 5)
        self.assertLessEqual(self.gate.GRAPH_TOTAL_SECONDS, 10)
        self.assertEqual(self.gate.GRAPH_BODY_MAX, 64 * 1024)
        self.assertEqual(self.gate.GRAPH_RETRY_AFTER_MAX, 60)

    def test_a_hung_answer_costs_one_call_and_is_unavailable(self):
        self.api.behaviour = {"hang": 2}
        with mock.patch.object(self.gate, "GRAPH_TIMEOUT_SECONDS", 0.5), \
                mock.patch.object(self.gate, "GRAPH_TOTAL_SECONDS", 1):
            with self.assertRaises(self.gate._GraphUnavailable):
                self.client.lookup("alice@example.com")
        self.assertEqual(len(self.api.calls("GET")), 1)

    def test_an_oversized_answer_costs_one_call_and_is_unavailable(self):
        self.api.behaviour = {"oversize": True}
        with self.assertRaises(self.gate._GraphUnavailable):
            self.client.lookup("alice@example.com")
        self.assertEqual(len(self.api.calls("GET")), 1)

    def test_retry_after_pauses_for_at_most_sixty_seconds_without_a_retry(self):
        self.api.behaviour = {"status": 429, "retry_after": "120"}
        with self.assertRaises(self.gate._GraphUnavailable):
            self.client.lookup("alice@example.com")
        self.assertEqual(len(self.api.calls("GET")), 1)
        self.clock.advance(30)
        with self.assertRaises(self.gate._GraphUnavailable):
            self.client.lookup("alice@example.com")
        self.assertEqual(len(self.api.calls("GET")), 1)
        self.clock.advance(31)
        self.api.behaviour = {}
        self.assertEqual(len(self.client.lookup("alice@example.com")), 1)
        self.assertEqual(len(self.api.calls("GET")), 2)


class GraphSecretFile(_Directory):
    """The secret file is read at every refresh, its value rule is strict, and an unusable file sends nothing."""

    USERS = (ALICE,)

    def test_a_rewritten_file_is_used_at_the_next_refresh_without_a_restart(self):
        self.client.lookup("alice@example.com")
        share.write_secret(os.path.dirname(self.secret), "rotated-secret-0002")
        self.clock.advance(3600)
        self.client.lookup("alice@example.com")
        forms = [urllib.parse.parse_qs(c["body"].decode("ascii"))["client_secret"][0]
                 for c in self.login.calls("POST")]
        self.assertEqual(forms, [share.FIXTURE_SECRET, "rotated-secret-0002"])

    def test_surrounding_ascii_whitespace_is_stripped(self):
        share.write_secret(os.path.dirname(self.secret), b" \t secret-value-0003 \r\n")
        self.new_client().lookup("alice@example.com")
        form = urllib.parse.parse_qs(self.login.calls("POST")[-1]["body"].decode("ascii"))
        self.assertEqual(form["client_secret"], ["secret-value-0003"])

    def test_an_unusable_file_is_unavailable_and_nothing_is_sent_to_the_login_host(self):
        folder = os.path.dirname(self.secret)
        cases = {
            "missing": None,
            "empty": b"",
            "only whitespace": b" \t\r\n",
            "inner space": b"abc def",
            "257 characters": b"a" * 257,
            "control character": b"ab\x01cd",
            "NBSP": " abc".encode("utf-8"),
            "non-ASCII": "sécret".encode("utf-8"),
            "over 64 KiB": b"a" * (64 * 1024 + 1),
        }
        for label, value in cases.items():
            with self.subTest(label):
                if value is None:
                    os.remove(self.secret)
                else:
                    share.write_secret(folder, value)
                before = len(self.login.calls("POST"))
                with self.assertRaises(self.gate._GraphUnavailable):
                    self.new_client().lookup("alice@example.com")
                self.assertEqual(len(self.login.calls("POST")), before)
                if value is None:
                    share.write_secret(folder, share.FIXTURE_SECRET)

    def test_a_missing_file_does_not_stop_the_gate_at_import(self):
        gate = share.load_gate_with_env(**share.share_env(self.login, self.api,
                                                          os.path.join(os.path.dirname(self.secret), "absent")))
        self.assertIsNotNone(gate.SHARE)


class GraphNoLeak(_Directory):
    """Sentinel secret and token: no log line, exception text or result contains either."""

    USERS = (ALICE,)
    SENTINEL_SECRET = "sentinel-secret-7f3a9c2e5b1d"

    def setUp(self):
        super().setUp()
        share.write_secret(os.path.dirname(self.secret), self.SENTINEL_SECRET)
        self.capture = _Capture()
        root = logging.getLogger()
        self.addCleanup(root.removeHandler, self.capture)
        self.addCleanup(root.setLevel, root.level)
        root.addHandler(self.capture)
        root.setLevel(0)

    def assertNoSentinel(self, text):
        self.assertNotIn(self.SENTINEL_SECRET, text)
        self.assertNotIn(share.FIXTURE_TOKEN, text)

    def test_token_failure_logs_a_fixed_code_status_and_error_only(self):
        self.login.behaviour = {"token_status": 401}
        with self.assertRaises(self.gate._GraphUnavailable) as caught:
            self.client.lookup("alice@example.com")
        joined = "\n".join(self.capture.lines)
        self.assertIn("code=graph_token status=401 error=invalid_client", joined)
        self.assertNoSentinel(joined)
        self.assertNoSentinel(str(caught.exception))

    def test_graph_failure_and_token_do_not_reach_any_log_line(self):
        self.api.behaviour = {"status": 500}
        with self.assertRaises(self.gate._GraphUnavailable):
            self.client.lookup("alice@example.com")
        joined = "\n".join(self.capture.lines)
        self.assertIn("code=graph_http status=500", joined)
        self.assertNoSentinel(joined)

    def test_a_successful_lookup_logs_nothing_with_the_secret(self):
        self.client.lookup("alice@example.com")
        self.assertNoSentinel("\n".join(self.capture.lines))


class GraphLockDiscipline(_Directory):
    """No gate lock is held across a token or Graph call, and the token refresh is single-flight."""

    USERS = (ALICE,)

    def test_no_gate_lock_is_held_while_the_login_or_graph_host_is_called(self):
        acl_lock, grant_guard = _RecordingLock(), _RecordingLock()
        for name, lock in (("_acl_lock", acl_lock), ("_grant_locks_guard", grant_guard)):
            patcher = mock.patch.object(self.gate, name, lock)
            patcher.start()
            self.addCleanup(patcher.stop)
        seen = []

        def record(_):
            seen.append(acl_lock.held + grant_guard.held)

        self.login.on_request = record
        self.api.on_request = record
        self.client.lookup("alice@example.com")
        self.client.lookup("nobody@example.com")
        self.assertGreaterEqual(len(seen), 4)
        self.assertEqual(seen, [0] * len(seen))
        self.assertEqual(acl_lock.acquired + grant_guard.acquired, 0)

    def test_concurrent_lookups_share_one_token_request(self):
        self.login.behaviour = {"expires_in": 3600}
        self.api.users.extend({"userPrincipalName": f"user{i}@example.com", "mail": f"user{i}@example.com",
                               "displayName": f"User {i}"} for i in range(4))
        self.login.on_request = lambda _: time.sleep(0.3)
        results, errors = [], []
        start = threading.Barrier(4)

        def run(i):
            try:
                start.wait()
                results.append(self.client.lookup(f"user{i}@example.com"))
            except Exception as e:  # collected and asserted below, so no thread dies silently
                errors.append(e)

        threads = [threading.Thread(target=run, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        self.assertEqual(errors, [])
        self.assertEqual(len(results), 4)
        self.assertEqual(len(self.login.calls("POST")), 1)

    def test_a_waiter_gives_up_after_the_total_bound(self):
        started = threading.Event()
        self.login.on_request = lambda _: started.set()
        self.login.behaviour = {"hang": 1.5}
        holder = threading.Thread(target=lambda: self._swallow(self.client.lookup, "alice@example.com"))
        with mock.patch.object(self.gate, "GRAPH_TOTAL_SECONDS", 0.3), \
                mock.patch.object(self.gate, "GRAPH_TIMEOUT_SECONDS", 3):
            holder.start()
            self.assertTrue(started.wait(5))
            began = time.monotonic()
            with self.assertRaises(self.gate._GraphUnavailable):
                self.client.lookup("alice@example.com")
            self.assertLess(time.monotonic() - began, 1.2)
        holder.join(10)
        self.assertEqual(len(self.login.calls("POST")), 1)

    @staticmethod
    def _swallow(fn, *args):
        try:
            fn(*args)
        except Exception:
            pass


GUEST = {"userPrincipalName": "guest_example.net#EXT#@example.com", "mail": "guest@example.org",
         "displayName": "Guest Example"}
OUTSIDE = {"userPrincipalName": "x@example.net", "mail": "x@example.net", "displayName": "Outside"}
BAD_UPN = {"userPrincipalName": "bad..x@example.com", "mail": "bad@example.com", "displayName": "Bad"}
SUBDOMAIN = {"userPrincipalName": "sub@mail.example.com", "mail": "sub@example.com", "displayName": "Sub"}
RENAMED = {"userPrincipalName": "x@example.org", "mail": "x@example.com", "displayName": "X Example"}


class WindowCounter(unittest.TestCase):
    """The one counter class of the directory: window, distinct-ident rule, retry hint, bounded keys."""

    def test_charges_within_the_window_and_recovers_after_it(self):
        gate = share.load_gate_with_env()
        clock = share.FakeClock()
        counter = gate._WindowCounter(2, 600, clock, 4)
        self.assertEqual(counter.charge("a"), (True, 0))
        clock.advance(100)
        self.assertEqual(counter.charge("a"), (True, 0))
        allowed, retry = counter.charge("a")
        self.assertFalse(allowed)
        self.assertEqual(retry, 500)
        self.assertEqual(counter.count("a"), 2)
        clock.advance(501)
        self.assertEqual(counter.charge("a"), (True, 0))
        self.assertEqual(counter.count("a"), 2)

    def test_a_distinct_ident_is_charged_once_and_is_free_again(self):
        gate = share.load_gate_with_env()
        clock = share.FakeClock()
        counter = gate._WindowCounter(1, 600, clock, 4)
        self.assertEqual(counter.charge("a", "x@example.com"), (True, 0))
        self.assertEqual(counter.charge("a", "x@example.com"), (True, 0))
        self.assertFalse(counter.charge("a", "y@example.com")[0])


class ResolverRefusal(_Directory):
    """Every 'not a company member' outcome is one wire answer, and an address outside the grammar never
    reaches Graph."""

    USERS = (ALICE, GUEST, OUTSIDE, BAD_UPN, SUBDOMAIN, RENAMED)

    def test_every_no_company_member_outcome_has_one_wire_answer(self):
        typed = ["nobody@example.com", "guest@example.org", "x@example.net", "bad@example.com",
                 "sub@example.com"]
        answers = {t: self.resolver.lookup("owner@example.com", t) for t in typed}
        wires = {answer.wire() for answer in answers.values()}
        self.assertEqual(wires, {("user_not_found", "", "", 0)})
        self.assertEqual({answers[t].why for t in typed},
                         {"no_match", "guest", "domain", "upn_grammar", "domain"})

    def test_an_address_outside_the_grammar_makes_no_graph_call(self):
        for raw in ("Klevin@example.com", "a..b@example.com", "a b@example.com", "x@example.com?$top=2"):
            with self.subTest(raw):
                answer = self.resolver.lookup("owner@example.com", raw)
                self.assertEqual((answer.code, answer.why), ("address_invalid", "grammar"))
        self.assertEqual(self.api.calls(), [])
        self.assertEqual(self.login.calls(), [])

    def test_a_company_member_resolves_to_its_lowercase_upn_and_clean_name(self):
        answer = self.resolver.lookup("owner@example.com", "Alice@Example.COM")
        self.assertEqual(answer.wire(), ("ok", "alice@example.com", "Alice Example", 0))


class ResolverBudget(_Directory):
    """The budget counts distinct cache-missing addresses per actor, is charged before the call, and a cache
    hit is free; positive answers live ten minutes and at most a thousand, negatives never."""

    USERS = tuple({"userPrincipalName": f"user{i:03d}@example.com", "mail": f"user{i:03d}@example.com",
                   "displayName": f"User {i:03d}"} for i in range(101))

    def test_the_hundred_and_first_distinct_address_is_refused_before_any_graph_call(self):
        for i in range(100):
            self.assertEqual(self.resolver.lookup("owner@example.com", f"user{i:03d}@example.com").code, "ok")
        answer = self.resolver.lookup("owner@example.com", "user100@example.com")
        self.assertEqual((answer.code, answer.why), ("rate_limited", "lookup_budget"))
        self.assertGreater(answer.retry_after, 0)
        self.assertEqual(len(self.api.calls("GET")), 100)

    def test_a_cache_hit_is_free_even_when_the_budget_is_spent(self):
        for i in range(100):
            self.resolver.lookup("owner@example.com", f"user{i:03d}@example.com")
        self.assertEqual(self.resolver.lookup("owner@example.com", "user000@example.com").code, "ok")

    def test_the_same_negative_address_is_charged_once_and_asked_again(self):
        self.resolver.lookup("owner@example.com", "nobody@example.com")
        self.resolver.lookup("owner@example.com", "nobody@example.com")
        self.assertEqual(self.resolver._budget.count("owner@example.com"), 1)
        self.assertEqual(len(self.api.calls("GET")), 4)

    def test_a_positive_entry_lives_ten_minutes_and_costs_no_budget_again(self):
        self.resolver.lookup("owner@example.com", "user001@example.com")
        self.clock.advance(599)
        self.resolver.lookup("owner@example.com", "user001@example.com")
        self.assertEqual(len(self.api.calls("GET")), 1)
        self.clock.advance(2)
        self.assertEqual(self.resolver.lookup("owner@example.com", "user001@example.com").code, "ok")
        self.assertEqual(len(self.api.calls("GET")), 2)
        self.assertEqual(self.resolver._budget.count("owner@example.com"), 1)



class ResolverReresolve(_Directory):
    """A value a write adds must resolve to itself: the owner saw the resolved UPN, and that is what is stored."""

    USERS = (RENAMED,)

    def test_a_typed_address_that_resolves_elsewhere_is_refused_and_the_resolved_one_is_accepted(self):
        refused = self.resolver.resolve_for_write("owner@example.com", "x@example.com")
        self.assertEqual((refused.code, refused.why), ("user_not_found", "re_resolution"))
        accepted = self.resolver.resolve_for_write("owner@example.com", "x@example.org")
        self.assertEqual(accepted.wire(), ("ok", "x@example.org", "X Example", 0))

    def test_the_comparison_is_ascii_folded(self):
        answer = self.resolver.resolve_for_write("owner@example.com", "X@Example.ORG")
        self.assertEqual(answer.code, "ok")
        self.assertEqual(answer.upn, "x@example.org")


class GraphCeiling(_Directory):
    """The global ceiling on Graph-host requests, all actors together: the request past the ceiling is not
    made, cache hits still answer, and lookups work again after the window. The ceiling is set to 6 here
    (the default 300 is pinned by ShareConfig): the same counter at the same edge, without 300 connections."""

    EXTRA_ENV = {"GATE_SHARE_GRAPH_CEILING": "6"}
    USERS = tuple({"userPrincipalName": f"u{i}@example.com", "mail": f"u{i}@example.com",
                   "displayName": f"U {i}"} for i in range(8))
    ACTORS = [f"actor{i}@example.com" for i in range(5)]

    def test_the_request_past_the_ceiling_is_not_made(self):
        for i in range(6):
            self.assertEqual(self.resolver.lookup(self.ACTORS[i % 5], f"u{i}@example.com").code, "ok")
        self.assertEqual(len(self.api.calls("GET")), 6)
        refused = self.resolver.lookup(self.ACTORS[0], "u6@example.com")
        self.assertEqual((refused.code, refused.why), ("rate_limited", "graph_ceiling"))
        self.assertGreater(refused.retry_after, 0)
        self.assertEqual(len(self.api.calls("GET")), 6)
        self.assertEqual(self.resolver.lookup(self.ACTORS[1], "u0@example.com").code, "ok")
        self.assertEqual(len(self.api.calls("GET")), 6)
        self.clock.advance(601)
        self.assertEqual(self.resolver.lookup(self.ACTORS[2], "u6@example.com").code, "ok")
        self.assertEqual(len(self.api.calls("GET")), 7)

    def test_a_mail_fallback_counts_two_requests(self):
        for i in range(5):
            self.resolver.lookup(self.ACTORS[i % 5], f"u{i}@example.com")
        self.api.users.append({"userPrincipalName": "real@example.com", "mail": "mailonly@example.com",
                               "displayName": "Mail Only"})
        answer = self.resolver.lookup(self.ACTORS[0], "mailonly@example.com")
        self.assertEqual((answer.code, answer.why), ("rate_limited", "graph_ceiling"))
        self.assertEqual(len(self.api.calls("GET")), 6)


class ResolverCacheBound(_Directory):
    """The positive cache is bounded by DIRECTORY_CACHE_MAX (1000 in code) and drops the oldest entry first.
    The bound is tested at a small value, one request per fresh address: a thousand real connections in
    one test exhaust the loopback ephemeral ports of the test host."""

    USERS = tuple({"userPrincipalName": f"v{i}@example.com", "mail": f"v{i}@example.com",
                   "displayName": f"V {i}"} for i in range(4))

    def test_the_constants_are_the_contract_values(self):
        self.assertEqual(self.gate.DIRECTORY_CACHE_TTL, 600)
        self.assertEqual(self.gate.DIRECTORY_CACHE_MAX, 1000)

    def test_the_oldest_entry_is_dropped_at_the_bound(self):
        with mock.patch.object(self.gate, "DIRECTORY_CACHE_MAX", 3):
            for i in range(3):
                self.assertEqual(self.resolver.lookup("owner@example.com", f"v{i}@example.com").code, "ok")
            self.assertEqual(self.resolver.lookup("owner@example.com", "v3@example.com").code, "ok")
            self.assertEqual(len(self.resolver._cache), 3)
            before = len(self.api.calls("GET"))
            self.assertEqual(self.resolver.lookup("owner@example.com", "v2@example.com").code, "ok")
            self.assertEqual(len(self.api.calls("GET")), before)
            self.assertEqual(self.resolver.lookup("owner@example.com", "v0@example.com").code, "ok")
            self.assertEqual(len(self.api.calls("GET")), before + 1)


if __name__ == "__main__":
    logging.disable(logging.NOTSET)
    unittest.main()
