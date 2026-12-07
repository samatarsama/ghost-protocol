#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the modkit detection framework.

Run from the backend directory::

    cd backend && python3 -m unittest modules.modkit.tests -v

The HTTP-touching modules are driven through an httpx MockTransport so nothing
leaves the machine.
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
import unittest

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

import httpx

from modules.modkit import registry
from modules.modkit.base import (
    FORBIDDEN_KINDS,
    Module,
    ModuleContext,
    ModuleMeta,
    ModuleResult,
    Option,
    validate_meta,
)
from modules.modkit.runner import OptionError, validate_options


def _ctx(handler, options):
    """Build a ModuleContext whose http client is a MockTransport."""
    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport, follow_redirects=False)
    return ModuleContext(
        options=options,
        http=client,
        logger=logging.getLogger("test.modkit"),
        scope=None,
        reports_push=None,
    ), client


def _run(module, ctx, client):
    async def go():
        try:
            return await module.run(ctx)
        finally:
            await client.aclose()

    return asyncio.run(go())


# ---------------------------------------------------------------------------
# Registry allowlist
# ---------------------------------------------------------------------------
class TestRegistryAllowlist(unittest.TestCase):
    def test_refuses_forbidden_kind(self):
        class EvilModule(Module):
            META = ModuleMeta(
                id="exploit/evil",
                name="evil",
                description="should never register",
                kind="exploit",
            )

            async def run(self, ctx):
                return ModuleResult("ok", "nope")

        with self.assertRaises(ValueError) as cm:
            register_result = registry.register(EvilModule)  # noqa: F841
        self.assertIn("forbidden", str(cm.exception).lower())

    def test_validate_meta_rejects_all_forbidden(self):
        for kind in FORBIDDEN_KINDS:
            meta = ModuleMeta(id=f"{kind}/x", name="x", description="d", kind=kind)
            with self.assertRaises(ValueError):
                validate_meta(meta)

    def test_discover_logs_and_skips_forbidden(self):
        """A dropped-in forbidden module file is logged and skipped."""
        import tempfile
        import textwrap

        registry.clear()
        with tempfile.TemporaryDirectory() as d:
            good = os.path.join(d, "good_mod.py")
            with open(good, "w") as fh:
                fh.write(textwrap.dedent('''
                    from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option
                    class GoodMod(Module):
                        META = ModuleMeta(id="auxiliary/good", name="g", description="d",
                                          kind="auxiliary", options=[Option("URL", kind="url")])
                        async def run(self, ctx):
                            return ModuleResult("ok", "fine")
                '''))
            bad = os.path.join(d, "bad_mod.py")
            with open(bad, "w") as fh:
                fh.write(textwrap.dedent('''
                    from modules.modkit.base import Module, ModuleMeta, ModuleResult
                    class BadMod(Module):
                        META = ModuleMeta(id="exploit/bad", name="b", description="d", kind="exploit")
                        async def run(self, ctx):
                            return ModuleResult("ok", "pwn")
                '''))
            with self.assertLogs("recon_suite.modkit", level="WARNING") as logs:
                metas = registry.discover_from_folder(d)
        ids = {m.id for m in metas}
        self.assertIn("auxiliary/good", ids)
        self.assertNotIn("exploit/bad", ids)
        self.assertTrue(any("REFUSED" in line for line in logs.output))
        registry.clear()
        registry.ensure_discovered.__globals__["_discovered"] = False
        registry.ensure_discovered()


# ---------------------------------------------------------------------------
# Catalog integrity
# ---------------------------------------------------------------------------
class TestCatalog(unittest.TestCase):
    def setUp(self):
        registry.ensure_discovered()

    def test_at_least_twelve_modules(self):
        self.assertGreaterEqual(registry.count(), 12)

    def test_every_module_meta_valid_and_instantiable(self):
        for meta in registry.list_modules():
            validate_meta(meta)  # no raise
            cls = registry.get_module(meta.id)
            inst = cls()
            self.assertIsInstance(inst, Module)
            self.assertEqual(inst.META.authors, ["recon-suite"])


# ---------------------------------------------------------------------------
# Option validation
# ---------------------------------------------------------------------------
class TestOptionValidation(unittest.TestCase):
    def _meta(self, options):
        return ModuleMeta(id="auxiliary/x", name="x", description="d",
                          kind="auxiliary", options=options)

    def test_missing_required_errors(self):
        meta = self._meta([Option("URL", required=True, kind="url")])
        with self.assertRaises(OptionError):
            validate_options(meta, {})

    def test_choices_mismatch_errors(self):
        meta = self._meta([Option("MODE", required=True, choices=["a", "b"])])
        with self.assertRaises(OptionError):
            validate_options(meta, {"MODE": "c"})

    def test_int_coercion(self):
        meta = self._meta([Option("N", required=True, kind="int")])
        self.assertEqual(validate_options(meta, {"N": "42"})["N"], 42)

    def test_bad_url_errors(self):
        meta = self._meta([Option("URL", required=True, kind="url")])
        with self.assertRaises(OptionError):
            validate_options(meta, {"URL": "ftp://nope"})


# ---------------------------------------------------------------------------
# http_fingerprint
# ---------------------------------------------------------------------------
class TestHttpFingerprint(unittest.TestCase):
    def test_parses_product(self):
        from modules.modkit.catalog.http_fingerprint import HttpFingerprint

        def handler(request):
            return httpx.Response(
                200,
                headers={"Server": "nginx/1.25.1", "X-Powered-By": "PHP/8.2"},
                text="<html><head><title>Acme</title>"
                "<meta name='generator' content='WordPress 6.4'></head></html>",
            )

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(HttpFingerprint(), ctx, client)
        self.assertEqual(res.status, "ok")
        self.assertEqual(res.evidence["server"], "nginx/1.25.1")
        self.assertEqual(res.evidence["generator"], "WordPress 6.4")
        self.assertEqual(res.evidence["title"], "Acme")
        self.assertTrue(res.findings)


# ---------------------------------------------------------------------------
# cors_misconfig
# ---------------------------------------------------------------------------
class TestCorsMisconfig(unittest.TestCase):
    def test_detects_reflected_origin_with_credentials(self):
        from modules.modkit.catalog.cors_misconfig import CorsMisconfig, EVIL_ORIGIN

        def handler(request):
            origin = request.headers.get("origin", "")
            return httpx.Response(
                200,
                headers={
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                },
            )

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(CorsMisconfig(), ctx, client)
        self.assertEqual(res.status, "vulnerable")
        self.assertEqual(res.evidence["access_control_allow_origin"], EVIL_ORIGIN)
        self.assertTrue(res.findings)

    def test_clean_cors_not_vulnerable(self):
        from modules.modkit.catalog.cors_misconfig import CorsMisconfig

        def handler(request):
            return httpx.Response(200, headers={"Access-Control-Allow-Origin": "https://trusted.example"})

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(CorsMisconfig(), ctx, client)
        self.assertEqual(res.status, "not_vulnerable")


# ---------------------------------------------------------------------------
# open_redirect -- exact-canary only
# ---------------------------------------------------------------------------
class TestOpenRedirect(unittest.TestCase):
    def test_flags_only_exact_canary(self):
        from modules.modkit.catalog.open_redirect import OpenRedirect, CANARY

        def handler(request):
            if request.url.params.get("url") == CANARY:
                return httpx.Response(302, headers={"Location": CANARY})
            return httpx.Response(200)

        ctx, client = _ctx(handler, {"URL": "http://t.local/go"})
        res = _run(OpenRedirect(), ctx, client)
        self.assertEqual(res.status, "vulnerable")
        self.assertTrue(any(h["param"] == "url" for h in res.evidence["hits"]))

    def test_no_false_positive_on_partial_reflection(self):
        from modules.modkit.catalog.open_redirect import OpenRedirect, CANARY

        def handler(request):
            # Reflects the canary inside a *different* host -> must not flag.
            return httpx.Response(
                302, headers={"Location": "https://t.local/?seen=" + CANARY}
            )

        ctx, client = _ctx(handler, {"URL": "http://t.local/go"})
        res = _run(OpenRedirect(), ctx, client)
        self.assertEqual(res.status, "not_vulnerable")
        self.assertEqual(res.evidence["hits"], [])


# ---------------------------------------------------------------------------
# security_headers -- exact missing set
# ---------------------------------------------------------------------------
class TestSecurityHeaders(unittest.TestCase):
    def test_lists_all_missing(self):
        from modules.modkit.catalog.security_headers import SecurityHeaders, HEADERS

        def handler(request):
            return httpx.Response(200)  # no security headers at all

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(SecurityHeaders(), ctx, client)
        self.assertEqual(res.status, "vulnerable")
        expected = {HEADERS[h][1] for h in HEADERS}
        self.assertEqual(set(res.evidence["missing"]), expected)
        self.assertEqual(len(res.findings), len(HEADERS))

    def test_all_present(self):
        from modules.modkit.catalog.security_headers import SecurityHeaders

        def handler(request):
            return httpx.Response(200, headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=63072000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "geolocation=()",
            })

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(SecurityHeaders(), ctx, client)
        self.assertEqual(res.status, "not_vulnerable")
        self.assertEqual(res.evidence["missing"], [])


# ---------------------------------------------------------------------------
# cve_2017_5638 presence-check decision rule
# ---------------------------------------------------------------------------
class TestStrutsPresence(unittest.TestCase):
    def test_struts_with_400_is_not_vulnerable(self):
        from modules.modkit.catalog.cve_2017_5638_struts import Cve20175638Struts

        def handler(request):
            return httpx.Response(400, text="org.apache.struts2 rejected input")

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(Cve20175638Struts(), ctx, client)
        self.assertEqual(res.status, "not_vulnerable")

    def test_struts_with_500_is_vulnerable(self):
        from modules.modkit.catalog.cve_2017_5638_struts import Cve20175638Struts

        def handler(request):
            return httpx.Response(500, text="ognl.OgnlException at com.opensymphony.xwork2")

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(Cve20175638Struts(), ctx, client)
        self.assertEqual(res.status, "vulnerable")
        self.assertTrue(res.findings)


# ---------------------------------------------------------------------------
# Scope refusal in the runner
# ---------------------------------------------------------------------------
class TestScopeRefusal(unittest.TestCase):
    def test_runner_refuses_out_of_scope(self):
        import scope as scope_mod
        from modules.modkit import runner

        # A scope that allows only example.com; target is elsewhere.
        sc = scope_mod.Scope(
            owner="t", hosts=["example.com"], ports=[80, 443],
            url_prefixes=["http://example.com/"],
        )
        scope_mod.set_current_scope(sc)
        try:
            envelope = asyncio.run(runner.run_module(
                "config_audit/security_headers",
                {"URL": "http://not-in-scope.local/"},
                push_to_reports=False,
            ))
        finally:
            scope_mod.set_current_scope(None)
        self.assertEqual(envelope["result"]["status"], "error")
        self.assertIn("out_of_scope", envelope["result"]["summary"])


# ---------------------------------------------------------------------------
# http_methods
# ---------------------------------------------------------------------------
class TestHttpMethods(unittest.TestCase):
    def test_flags_put(self):
        from modules.modkit.catalog.http_methods import HttpMethods

        def handler(request):
            return httpx.Response(200, headers={"Allow": "GET, HEAD, OPTIONS, PUT"})

        ctx, client = _ctx(handler, {"URL": "http://t.local/"})
        res = _run(HttpMethods(), ctx, client)
        self.assertIn("PUT", res.evidence["risky"])
        self.assertTrue(res.findings)


if __name__ == "__main__":
    unittest.main()
