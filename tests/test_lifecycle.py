"""Unit tests of gate/lifecycle.py, the append-only expiry rules (C22).

Run:  python3 -I -m unittest discover -s tests -p 'test_*.py'
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "gate"))
import lifecycle  # noqa: E402

with open(os.path.join(ROOT, "tests", "fixtures", "lifecycle_rules.xml"), "rb") as f:
    RULES = f.read()
END = b"</LifecycleConfiguration>"


class Store:
    def __init__(self, xml=RULES, drop=None):
        self.xml, self.drop, self.puts = xml, drop, []

    def _call(self, method, key, body=None, ctype=None, query="", headers=None):
        if method == "PUT":
            self.puts.append((body, headers))
            self.xml = body.replace(self.drop, b"") if self.drop else body
        return 200, self.xml, {}


class LifecycleTest(unittest.TestCase):
    def test_adds_one_rule_and_leaves_the_rest_as_it_was(self):
        store = Store()
        lifecycle.ensure_ttl_rule(store, 45)
        head, tail = RULES.split(END)
        body, headers = store.puts[0]
        self.assertTrue(body.startswith(head + b"<Rule><ID>ttl-45d</ID>"))
        self.assertTrue(body.endswith(b"</Rule>" + END + tail))
        self.assertIn("content-md5", headers)
        for rule in (b"noncurrent-u-7d", b"expired-markers-u"):
            self.assertIn(rule, body)

    def test_existing_rule_writes_nothing(self):
        store = Store()
        lifecycle.ensure_ttl_rule(store, 7)
        self.assertEqual(store.puts, [])

    def test_bad_days(self):
        for days in (0, 3651, "30", 1.5, True, None):
            store = Store()
            with self.assertRaises(ValueError, msg=repr(days)):
                lifecycle.ensure_ttl_rule(store, days)
            self.assertEqual(store.puts, [])

    def test_fails_when_a_rule_is_gone_after_the_write(self):
        lost = RULES[RULES.index(b"<Rule><ID>noncurrent-u-7d"):RULES.index(b"<Rule><ID>expired")]
        with self.assertRaisesRegex(ValueError, "noncurrent-u-7d"):
            lifecycle.ensure_ttl_rule(Store(drop=lost), 45)


if __name__ == "__main__":
    unittest.main()
