#!/usr/bin/env python3
"""Unit tests for the scope-enforcement module.

Run with::

    python3 -m unittest test_scope
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import scope


class LoadScopeTests(unittest.TestCase):
    """Tests for :func:`scope.load_scope`."""

    def _write(self, data) -> str:
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if isinstance(data, str):
                fh.write(data)
            else:
                json.dump(data, fh)
        self.addCleanup(os.unlink, path)
        return path

    def test_valid_scope_loads(self) -> None:
        path = self._write(
            {
                "owner": "me",
                "authorized_at": "2026-12-05",
                "hosts": ["127.0.0.1"],
                "ports": [80, "8000-9000"],
                "url_prefixes": ["http://127.0.0.1:"],
            }
        )
        s = scope.load_scope(path)
        self.assertEqual(s["owner"], "me")
        self.assertIn("127.0.0.1", s["hosts"])

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(scope.ScopeError):
            scope.load_scope("/nonexistent/scope-file.json")

    def test_bad_json_raises(self) -> None:
        path = self._write("{not valid json")
        with self.assertRaises(scope.ScopeError):
            scope.load_scope(path)

    def test_non_object_raises(self) -> None:
        path = self._write([1, 2, 3])
        with self.assertRaises(scope.ScopeError):
            scope.load_scope(path)

    def test_defaults_fill_missing_lists(self) -> None:
        path = self._write({"owner": "me"})
        s = scope.load_scope(path)
        self.assertEqual(s["hosts"], [])
        self.assertEqual(s["ports"], [])
        self.assertEqual(s["url_prefixes"], [])

    def test_bad_port_range_raises(self) -> None:
        path = self._write({"ports": ["abc-def"]})
        with self.assertRaises(scope.ScopeError):
            scope.load_scope(path)

    def test_non_list_field_raises(self) -> None:
        path = self._write({"hosts": "127.0.0.1"})
        with self.assertRaises(scope.ScopeError):
            scope.load_scope(path)


class CheckHostTests(unittest.TestCase):
    """Tests for :func:`scope.check_host`."""

    def setUp(self) -> None:
        self.scope = {
            "hosts": ["example.com", "127.0.0.1", "10.0.0.0/24", "::1"]
        }

    def test_exact_hostname(self) -> None:
        self.assertTrue(scope.check_host(self.scope, "example.com"))

    def test_exact_ip(self) -> None:
        self.assertTrue(scope.check_host(self.scope, "127.0.0.1"))

    def test_cidr_member(self) -> None:
        self.assertTrue(scope.check_host(self.scope, "10.0.0.42"))

    def test_cidr_non_member(self) -> None:
        self.assertFalse(scope.check_host(self.scope, "10.0.1.42"))

    def test_unknown_host(self) -> None:
        self.assertFalse(scope.check_host(self.scope, "evil.test"))

    def test_no_fuzzy_subdomain(self) -> None:
        # Subdomains are NOT implicitly in scope.
        self.assertFalse(scope.check_host(self.scope, "api.example.com"))

    def test_ipv6_loopback(self) -> None:
        self.assertTrue(scope.check_host(self.scope, "::1"))


class CheckPortTests(unittest.TestCase):
    """Tests for :func:`scope.check_port`."""

    def setUp(self) -> None:
        self.scope = {"ports": [80, 443, "8000-9000"]}

    def test_exact_int(self) -> None:
        self.assertTrue(scope.check_port(self.scope, 80))

    def test_range_low_bound(self) -> None:
        self.assertTrue(scope.check_port(self.scope, 8000))

    def test_range_high_bound(self) -> None:
        self.assertTrue(scope.check_port(self.scope, 9000))

    def test_range_middle(self) -> None:
        self.assertTrue(scope.check_port(self.scope, 8766))

    def test_out_of_range(self) -> None:
        self.assertFalse(scope.check_port(self.scope, 22))

    def test_just_above_range(self) -> None:
        self.assertFalse(scope.check_port(self.scope, 9001))


class CheckUrlTests(unittest.TestCase):
    """Tests for :func:`scope.check_url`."""

    def setUp(self) -> None:
        self.scope = {
            "url_prefixes": ["https://example.com/api/", "http://127.0.0.1:"]
        }

    def test_prefix_match(self) -> None:
        self.assertTrue(
            scope.check_url(self.scope, "https://example.com/api/users?id=1")
        )

    def test_loopback_prefix(self) -> None:
        self.assertTrue(scope.check_url(self.scope, "http://127.0.0.1:8766/?x=1"))

    def test_non_match_scheme(self) -> None:
        self.assertFalse(
            scope.check_url(self.scope, "http://example.com/api/users")
        )

    def test_non_match_path(self) -> None:
        self.assertFalse(
            scope.check_url(self.scope, "https://example.com/admin")
        )

    def test_empty_prefixes(self) -> None:
        self.assertFalse(scope.check_url({"url_prefixes": []}, "http://x/"))


if __name__ == "__main__":
    unittest.main()
