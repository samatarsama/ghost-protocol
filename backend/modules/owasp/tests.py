#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the OWASP Top 10 hunter.

Run from backend/:
    python3 -m unittest modules.owasp.tests -v

Checks are exercised against a FakeSession that returns canned httpx-shaped
responses (real ``httpx.Headers`` so case-insensitive lookups, get_list and
values all behave), so no network is touched. The scope gate is verified to
raise before any request is issued.
"""

import asyncio
import os
import tempfile
import unittest

import httpx

import scope as scope_mod
from modules.owasp import checks
from modules.owasp.orchestrator import _to_submission, run_owasp_scan

TARGET = "http://t.example/"


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------
class FakeResponse:
    def __init__(self, status_code=200, headers=None, text="", content=None):
        self.status_code = status_code
        # headers may be a dict or a list of (k, v) tuples (for repeated keys).
        self.headers = httpx.Headers(headers or {})
        self._text = text
        self.content = content if content is not None else text.encode("utf-8")

    @property
    def text(self):
        return self._text


class FakeSession:
    """Routes requests through a user-supplied function(method, url, headers)."""

    def __init__(self, router):
        self._router = router
        self.calls = []
        self.timeout = httpx.Timeout(5.0)

    async def get(self, url, **kw):
        return await self.request("GET", url, **kw)

    async def request(self, method, url, headers=None, follow_redirects=None, **kw):
        self.calls.append((method, url, dict(headers or {})))
        return self._router(method, url, headers or {})


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Per-check tests
# ---------------------------------------------------------------------------
class A01Test(unittest.TestCase):
    def test_cors_traversal_exposed_methods(self):
        def router(method, url, hdrs):
            if method == "OPTIONS":
                return FakeResponse(200, {"Allow": "GET, POST, PUT, DELETE"})
            if "etc/passwd" in url:
                return FakeResponse(200, text="root:x:0:0:root:/root:/bin/bash\n")
            if url.endswith(".git/HEAD"):
                return FakeResponse(200, text="ref: refs/heads/main\n")
            if hdrs.get("Origin") == "https://evil.example":
                return FakeResponse(200, {
                    "Access-Control-Allow-Origin": "https://evil.example",
                    "Access-Control-Allow-Credentials": "true",
                })
            return FakeResponse(404, text="nope")

        findings = _run(checks.check_a01(TARGET, FakeSession(router)))
        titles = " || ".join(f["title"] for f in findings)
        self.assertTrue(all(f["category"] == "A01" for f in findings))
        self.assertIn("CORS misconfiguration", titles)
        self.assertIn("Path traversal", titles)
        self.assertIn(".git", titles)
        self.assertIn("Dangerous HTTP methods", titles)
        trav = next(f for f in findings if "Path traversal" in f["title"])
        self.assertEqual(trav["severity"], "critical")
        self.assertEqual(trav["cwe"], "CWE-22")


class A02Test(unittest.TestCase):
    def test_downgrade_and_cookie_flags(self):
        def router(method, url, hdrs):
            return FakeResponse(200, [
                ("Set-Cookie", "sessionid=abc123; Path=/"),
            ], text="<html>login</html>")

        findings = _run(checks.check_a02(TARGET, FakeSession(router)))
        titles = " || ".join(f["title"] for f in findings)
        self.assertIn("Plaintext HTTP served without redirect", titles)
        self.assertIn("missing", titles.lower())
        cookie = next(f for f in findings if f["title"].startswith("Auth cookie"))
        self.assertIn("Secure", cookie["title"])
        self.assertIn("HttpOnly", cookie["title"])
        self.assertIn("SameSite", cookie["title"])
        self.assertEqual(cookie["cwe"], "CWE-614")


class A03Test(unittest.TestCase):
    def test_header_injection_reflection(self):
        def router(method, url, hdrs):
            xfh = hdrs.get("X-Forwarded-Host", "")
            return FakeResponse(200, text=f"<p>host is {xfh}</p>")

        findings = _run(checks.check_a03(TARGET, FakeSession(router)))
        self.assertTrue(any("X-Forwarded-Host" in f["title"] for f in findings))
        self.assertTrue(all(f["category"] == "A03" for f in findings))


class A05Test(unittest.TestCase):
    def test_missing_headers_banner_listing_errors(self):
        def router(method, url, hdrs):
            if url.endswith("/uploads/"):
                return FakeResponse(200, text="<title>Index of /uploads</title>")
            if "id='" in url or "id=%27" in url:
                return FakeResponse(500, text="You have an error in your SQL syntax near")
            if url == TARGET:
                return FakeResponse(200, {"Server": "Apache/2.4.1 (Ubuntu)"},
                                    text="<html></html>")
            return FakeResponse(404, text="nope")

        findings = _run(checks.check_a05(TARGET, FakeSession(router)))
        titles = " || ".join(f["title"] for f in findings)
        self.assertIn("Content-Security-Policy", titles)
        self.assertIn("X-Frame-Options", titles)
        self.assertIn("Version disclosure", titles)
        self.assertIn("Directory listing enabled", titles)
        self.assertIn("Verbose error", titles)
        self.assertTrue(all(f["category"] == "A05" for f in findings))


class A06Test(unittest.TestCase):
    def test_fingerprints_and_favicon(self):
        def router(method, url, hdrs):
            if url.endswith("/favicon.ico"):
                return FakeResponse(200, content=b"\x00\x01\x02\x03fakeicon")
            if url == TARGET:
                return FakeResponse(200, {
                    "Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3",
                }, text='<meta name="generator" content="WordPress 5.8">'
                        '<img src="/wp-content/x.png">')
            return FakeResponse(404, text="nope")

        findings = _run(checks.check_a06(TARGET, FakeSession(router)))
        titles = " || ".join(f["title"] for f in findings)
        self.assertIn("Server", titles)
        self.assertIn("X-Powered-By", titles)
        self.assertIn("meta generator", titles)
        self.assertIn("WordPress", titles)
        self.assertIn("Favicon fingerprint", titles)


class A07Test(unittest.TestCase):
    def test_login_form_policy_and_fixation(self):
        def router(method, url, hdrs):
            return FakeResponse(200, [("Set-Cookie", "session=xyz; Path=/")],
                                text='<form method=post>'
                                     '<input type="password" name="pw"></form>')

        findings = _run(checks.check_a07(TARGET, FakeSession(router)))
        titles = " || ".join(f["title"] for f in findings)
        self.assertIn("password policy", titles)
        self.assertIn("Session identifier issued before authentication", titles)
        self.assertTrue(all(f["category"] == "A07" for f in findings))


class A08Test(unittest.TestCase):
    def test_external_assets_without_sri(self):
        body = ('<script src="https://cdn.other.com/a.js"></script>'
                '<link rel="stylesheet" href="https://cdn.other.com/a.css">'
                '<script src="/local.js"></script>')

        def router(method, url, hdrs):
            return FakeResponse(200, text=body)

        findings = _run(checks.check_a08(TARGET, FakeSession(router)))
        titles = [f["title"] for f in findings]
        self.assertTrue(any("External <script>" in t for t in titles))
        self.assertTrue(any("External stylesheet" in t for t in titles))
        # The same-origin /local.js must NOT be flagged.
        self.assertEqual(len(findings), 2)


class A09Test(unittest.TestCase):
    def test_single_advisory(self):
        findings = _run(checks.check_a09(TARGET, FakeSession(lambda *a: None)))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], "A09")
        self.assertEqual(findings[0]["severity"], "info")


class A10Test(unittest.TestCase):
    def test_ssrf_metadata(self):
        url = "http://t.example/fetch?url=http://example.com"

        def router(method, u, hdrs):
            if "169.254.169.254" in u:
                return FakeResponse(200, text="ami-id: ami-0abc123\ninstance-id: i-0x")
            if "127.0.0.1:22" in u:
                return FakeResponse(200, text="SSH-2.0-OpenSSH_8.2")
            return FakeResponse(200, text="ok")

        findings = _run(checks.check_a10(url, FakeSession(router)))
        titles = [f["title"] for f in findings]
        self.assertTrue(any("SSRF via 'url'" in t for t in titles))
        meta = next(f for f in findings if "169.254" not in f["title"])
        self.assertEqual(meta["cwe"], "CWE-918")
        self.assertTrue(any(f["severity"] == "critical" for f in findings))


# ---------------------------------------------------------------------------
# Helpers / orchestrator
# ---------------------------------------------------------------------------
class MurmurTest(unittest.TestCase):
    def test_empty_and_determinism(self):
        self.assertEqual(checks.murmur3_x86_32(b""), 0)
        self.assertEqual(checks.murmur3_x86_32(b"abcd"), checks.murmur3_x86_32(b"abcd"))
        # Signed 32-bit range.
        v = checks.murmur3_x86_32(b"recon-suite")
        self.assertTrue(-(2 ** 31) <= v < 2 ** 31)


class SubmissionMappingTest(unittest.TestCase):
    def test_source_mapping_and_prefix(self):
        sqli = checks.build_finding(TARGET, "SQL injection in 'id' (error)", "critical",
                                    "A03", "ev", "CWE-89", "params")
        xss = checks.build_finding(TARGET, "Reflected XSS in 'q' (html/raw)", "high",
                                   "A03", "ev", "CWE-79", "encode")
        other = checks.build_finding(TARGET, "Missing security header: CSP", "medium",
                                     "A05", "ev", "CWE-1021", "add header")
        # After integration the Source literal in reports accepts "owasp" directly,
        # so _to_submission no longer remaps SQLi/XSS/other to sqli/xss/fuzzer.
        self.assertEqual(_to_submission(sqli)["source"], "owasp")
        self.assertEqual(_to_submission(xss)["source"], "owasp")
        self.assertEqual(_to_submission(other)["source"], "owasp")
        self.assertTrue(_to_submission(other)["title"].startswith("[A05] "))
        self.assertIn("CWE-1021", _to_submission(other)["evidence"])


class ScopeGateTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_PENDING_FINDINGS"] = os.path.join(self._tmp.name, "pending.jsonl")
        self._saved = scope_mod.get_current_scope()

    def tearDown(self):
        scope_mod.set_current_scope(self._saved)
        self._tmp.cleanup()

    def test_refuses_when_no_scope(self):
        scope_mod.set_current_scope(None)
        with self.assertRaises(scope_mod.ScopeViolation):
            _run(run_owasp_scan("http://127.0.0.1:9/", categories=["A05"]))

    def test_refuses_out_of_scope_url(self):
        scope_mod.set_current_scope(scope_mod.Scope(
            owner="t", hosts=["127.0.0.1"], ports=[80],
            url_prefixes=["http://127.0.0.1:8900/"]))
        with self.assertRaises(scope_mod.ScopeViolation):
            _run(run_owasp_scan("http://evil.example/", categories=["A05"]))


if __name__ == "__main__":
    unittest.main()
