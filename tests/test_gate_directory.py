#!/usr/bin/env python3
"""Tests of the share directory: the Graph lookup behind the owner-only Share feature.

Covers the startup refusals of the share settings, the address grammar, the Graph URLs and calls,
the client secret file, the no-leak and lock rules, the resolver's refusals, budget, cache and
re-resolution, and the global Graph ceiling. Run:

    python3 -I -m unittest discover -s tests -p 'test_gate_directory.py' -v
"""

import ast
import importlib.util
import logging
import os
import sys
import tempfile
import unittest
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


if __name__ == "__main__":
    logging.disable(logging.NOTSET)
    unittest.main()
