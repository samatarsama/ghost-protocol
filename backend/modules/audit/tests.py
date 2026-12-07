#!/usr/bin/env python3
"""Unit tests for the audit / records subsystem.

Run from backend/:
    python3 -m unittest modules.audit.tests -v

Every test points RECON_AUDIT_DIR at a fresh temp directory, so the real
reports/audit/ folder is never touched.
"""
import asyncio
import contextlib
import io
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import httpx

from modules import audit
from modules.audit import http_hook, stores
from modules.audit.models import TRUNC_MARK, CommandRecord, LLMRecord, TrafficRecord


def run(coro):
    return asyncio.run(coro)


def iso(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) + delta).isoformat()


class AuditTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old_env = {k: os.environ.get(k) for k in ("RECON_AUDIT_DIR", "LLM_DRY_RUN", "LLM_BACKEND")}
        os.environ["RECON_AUDIT_DIR"] = self._tmp.name
        stores.reset_for_tests()

    def tearDown(self):
        for k, v in self._old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        stores.reset_for_tests()
        self._tmp.cleanup()

    def raw_lines(self, name):
        with open(os.path.join(self._tmp.name, name), "r", encoding="utf-8") as fh:
            return [json.loads(x) for x in fh if x.strip()]


# ---------------------------------------------------------------------------
# Stores
# ---------------------------------------------------------------------------
class TestTrafficStore(AuditTestBase):
    def _seed(self):
        st = stores.traffic_store()
        st.write(TrafficRecord(source="crawler", method="GET", url="http://a.test/index", status_code=200,
                               at=iso(timedelta(hours=-3))))
        st.write(TrafficRecord(source="crawler", method="GET", url="http://a.test/missing", status_code=404,
                               at=iso(timedelta(minutes=-30))))
        st.write(TrafficRecord(source="owasp", method="POST", url="http://b.test/login", status_code=500,
                               req_body="user=admin", at=iso(timedelta(minutes=-10))))
        st.write(TrafficRecord(source="shodan_client", method="GET", url="https://api.test/host", status_code=None,
                               error="ConnectError: boom", at=iso(timedelta(minutes=-1))))
        return st

    def test_write_tail_roundtrip(self):
        st = self._seed()
        tail = st.tail(2)
        self.assertEqual([r["source"] for r in tail], ["owasp", "shodan_client"])  # chronological
        self.assertTrue(tail[0]["id"].startswith("traf_"))
        self.assertEqual(len(tail[0]["id"]), len("traf_") + 10)
        self.assertEqual(st.count(), 4)
        self.assertEqual(len(st.tail(100)), 4)

    def test_search_filters(self):
        st = self._seed()
        self.assertEqual(len(st.search({"source": "crawler"})), 2)
        self.assertEqual(len(st.search({"source": "crawler,owasp"})), 3)
        self.assertEqual([r["status_code"] for r in st.search({"status": "4xx"})], [404])
        self.assertEqual([r["status_code"] for r in st.search({"status": "4xx,5xx"})], [500, 404])
        self.assertEqual([r["status_code"] for r in st.search({"status_min": 200, "status_max": 299})], [200])
        self.assertEqual([r["status_code"] for r in st.search({"status": "error"})], [None])
        self.assertEqual(len(st.search({"since": "1h"})), 3)
        self.assertEqual(len(st.search({"since": iso(timedelta(hours=-1)), "until": iso(timedelta(minutes=-5))})), 2)
        self.assertEqual([r["url"] for r in st.search({"q": "LOGIN"})], ["http://b.test/login"])
        self.assertEqual(len(st.search({"q": "user=admin"})), 1)  # body text match
        self.assertEqual(len(st.search({}, limit=2)), 2)
        self.assertEqual(st.search({}, limit=1, offset=1)[0]["source"], "owasp")
        with self.assertRaises(ValueError):
            st.search({"status": "banana"})

    def test_stats(self):
        s = self._seed().stats()
        self.assertEqual(s["total"], 4)
        self.assertEqual(s["by_source"]["crawler"], 2)
        self.assertEqual(s["by_status_class"], {"2xx": 1, "4xx": 1, "5xx": 1, "error": 1})
        self.assertEqual(s["last_hour"]["requests"], 3)

    def test_purge(self):
        st = self._seed()
        st.write(TrafficRecord(url="http://old.test/", at=iso(timedelta(days=-10))))
        out = st.purge(7)
        self.assertEqual(out["removed"], 1)
        self.assertEqual(st.count(), 4)
        self.assertFalse(st.search({"q": "old.test"}))

    def test_corrupt_line_is_skipped(self):
        st = self._seed()
        with open(st.path, "a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        self.assertEqual(len(st.tail(100)), 4)


class TestRotation(AuditTestBase):
    def test_rotates_when_cap_exceeded(self):
        st = stores.TrafficStore(self._tmp.name, max_bytes=1500)
        for i in range(30):
            st.write(TrafficRecord(url=f"http://a.test/{i}", status_code=200))
        rotated = st.rotated_files()
        self.assertGreaterEqual(len(rotated), 2)
        for path in rotated:
            self.assertRegex(os.path.basename(path), r"^traffic-\d{8}-\d{6}(-\d+)?\.jsonl$")
            self.assertLessEqual(os.path.getsize(path), 1500)
        # nothing lost; order preserved across rotations
        self.assertEqual(st.count(), 30)
        urls = [r["url"] for r in st.tail(30)]
        self.assertEqual(urls, [f"http://a.test/{i}" for i in range(30)])
        self.assertEqual(st.search({"q": "/0"}, limit=1)[0]["url"], "http://a.test/0")
        self.assertEqual(st.tail(1)[0]["url"], "http://a.test/29")

    def test_default_caps(self):
        self.assertEqual(stores.TrafficStore(self._tmp.name).max_bytes, 50 * 1024 * 1024)
        self.assertEqual(stores.CommandStore(self._tmp.name).max_bytes, 20 * 1024 * 1024)
        self.assertEqual(stores.LLMRecordStore(self._tmp.name).max_bytes, 20 * 1024 * 1024)

    def test_purge_removes_empty_rotations(self):
        st = stores.CommandStore(self._tmp.name, max_bytes=600)
        for i in range(10):
            st.write(CommandRecord(action="scanners.sqli", target=f"t{i}", at=iso(timedelta(days=-30))))
        st.write(CommandRecord(action="scope.load", target="fresh"))
        self.assertTrue(st.rotated_files())
        out = st.purge(1)
        self.assertEqual(out["removed"], 10)
        self.assertEqual(st.rotated_files(), [])
        self.assertEqual([r["target"] for r in st.tail(5)], ["fresh"])


class TestRedaction(AuditTestBase):
    def test_sensitive_headers(self):
        st = stores.traffic_store()
        st.write({"url": "http://a.test/", "req_headers": {
            "Authorization": "Bearer abcdef123456", "Cookie": "sid=1234567890", "Accept": "*/*"},
            "resp_headers": {"Set-Cookie": "sid=zzz; HttpOnly", "Content-Type": "text/html"}})
        rec = self.raw_lines("traffic.jsonl")[0]
        self.assertEqual(rec["req_headers"]["Authorization"], "<redacted:19 bytes>")
        self.assertEqual(rec["req_headers"]["Cookie"], "<redacted:14 bytes>")
        self.assertEqual(rec["resp_headers"]["Set-Cookie"], "<redacted:17 bytes>")
        self.assertEqual(rec["req_headers"]["Accept"], "*/*")
        blob = json.dumps(rec)
        for secret in ("abcdef123456", "1234567890", "zzz"):
            self.assertNotIn(secret, blob)

    def test_query_string_keys(self):
        st = stores.traffic_store()
        st.write({"url": "https://api.shodan.io/host/1.2.3.4?key=SHODANSECRET&minify=true"})
        st.write({"url": "https://x.test/?a=1&api_key=AAA111&token=BBB222&monkey=ok#frag"})
        st.write({"url": "https://user:hunter2@x.test/path"})
        a, b, c = [r["url"] for r in self.raw_lines("traffic.jsonl")]
        self.assertEqual(a, "https://api.shodan.io/host/1.2.3.4?key=<redacted>&minify=true")
        self.assertEqual(b, "https://x.test/?a=1&api_key=<redacted>&token=<redacted>&monkey=ok#frag")
        self.assertEqual(c, "https://<redacted>@x.test/path")

    def test_body_truncation_and_body_secrets(self):
        st = stores.traffic_store()
        st.write({"url": "http://a.test/", "req_body": "x" * 5000})
        st.write({"url": "http://a.test/", "req_body": '{"username":"bob","password":"hunter2"}'})
        long_rec, json_rec = self.raw_lines("traffic.jsonl")
        self.assertEqual(len(long_rec["req_body"]), 2000 + len(TRUNC_MARK))
        self.assertTrue(long_rec["req_body"].endswith("… (truncated)"))
        self.assertNotIn("hunter2", json_rec["req_body"])
        self.assertIn('"username":"bob"', json_rec["req_body"])

    def test_command_params_redacted(self):
        audit.log_command("recon.shodan", "1.2.3.4", {
            "api_key": "SECRET1", "nested": {"password": "SECRET2", "depth": 3},
            "url": "http://t.test/?token=SECRET3", "note": "Authorization: Bearer SECRET4abcdefgh"})
        rec = self.raw_lines("commands.jsonl")[0]
        blob = json.dumps(rec)
        for s in ("SECRET1", "SECRET2", "SECRET3", "SECRET4"):
            self.assertNotIn(s, blob)
        self.assertEqual(rec["params"]["api_key"], "<redacted>")
        self.assertEqual(rec["params"]["nested"]["depth"], 3)

    def test_redaction_is_idempotent_and_spares_prose(self):
        once = stores.redact({"Authorization": "Bearer abcdefgh1234", "u": "http://x/?key=abc"})
        self.assertEqual(stores.redact(once), once)
        text = "Use basic authentication and check tokens_prompt=12 for the monkey=1 case"
        self.assertEqual(stores.redact_text(text), text)

    def test_llm_token_counts_not_redacted(self):
        stores.llm_store().write(LLMRecord.build(system="s", user="u", response="r",
                                                 tokens_prompt=11, tokens_completion=22))
        rec = self.raw_lines("llm_records.jsonl")[0]
        self.assertEqual((rec["tokens_prompt"], rec["tokens_completion"]), (11, 22))


class TestCommandAndLLMStores(AuditTestBase):
    def test_command_search(self):
        audit.log_command("scanners.sqli", "http://t.test/?id=1", {"level": 2}, "started job job_abc", "ok")
        audit.log_command("scanners.xss", "http://t.test/", {}, "failed: boom", "error", actor="agent", source="mcp")
        audit.log_command("scope.bypass.enable", "scope", {"reason": "VDP-1"}, "enabled 60m", "ok")
        audit.log_command("reports.mark", "host1", {}, "created mrk_1", "denied")
        st = stores.command_store()
        self.assertEqual(len(st.search({"action": "scanners.*"})), 2)
        self.assertEqual(len(st.search({"action": "scope."})), 1)
        self.assertEqual(len(st.search({"action": "scanners.*,reports.*"})), 3)
        self.assertEqual([r["action"] for r in st.search({"actor": "agent"})], ["scanners.xss"])
        self.assertEqual([r["action"] for r in st.search({"status": "denied"})], ["reports.mark"])
        self.assertEqual([r["action"] for r in st.search({"q": "vdp-1"})], ["scope.bypass.enable"])
        rec = st.tail(1)[0]
        self.assertTrue(rec["id"].startswith("cmd_"))
        self.assertEqual(set(CommandRecord.model_fields) - set(rec), set())
        s = st.stats()
        self.assertEqual(s["by_action"]["scanners.sqli"], 1)
        self.assertEqual(s["by_status"], {"ok": 2, "error": 1, "denied": 1})

    def test_bad_values_are_coerced_not_raised(self):
        rec = audit.log_command("x.y", status="weird", actor="martian")
        self.assertEqual((rec["status"], rec["actor"]), ("error", "system"))

    def test_llm_store(self):
        st = stores.llm_store()
        st.write(LLMRecord.build(system="S" * 900, user="U" * 900, response="R" * 5000, backend="openai",
                                 model="gpt-4o-mini", source="chat", tokens_prompt=100, tokens_completion=50,
                                 duration_ms=400))
        st.write(LLMRecord.build(system="[context]\nscope\n\n[context]\nrecon", user="hi", response="yo",
                                 backend="dry_run", model="dry-run", source="ai_triage_sqli", duration_ms=200))
        a, b = st.tail(2)
        self.assertEqual(len(a["system"]), 500 + len(TRUNC_MARK))
        self.assertEqual(len(a["user"]), 500 + len(TRUNC_MARK))
        self.assertEqual(len(a["response"]), 2000 + len(TRUNC_MARK))
        self.assertEqual((a["system_len"], a["response_len"]), (900, 5000))
        self.assertEqual(b["context_chips"], 2)
        self.assertEqual(len(st.search({"backend": "openai"})), 1)
        self.assertEqual(len(st.search({"source": "ai_triage_sqli"})), 1)
        s = st.stats()
        self.assertEqual(s["by_backend"], {"openai": 1, "dry_run": 1})
        self.assertEqual(s["tokens"], {"prompt": 100, "completion": 50, "total": 150, "calls_with_tokens": 1})
        self.assertEqual(s["avg_duration_ms"], 300.0)

    def test_raw_dict_llm_write_is_truncated_too(self):
        stores.llm_store().write({"system": "x" * 3000, "user": "y", "response": "z"})
        self.assertEqual(len(self.raw_lines("llm_records.jsonl")[0]["system"]), 500 + len(TRUNC_MARK))

    def test_export_jsonl_and_csv(self):
        audit.log_command("a.b", "=cmd|calc", {"k": 1}, "ok", "ok")
        st = stores.command_store()
        lines = list(stores.export_lines(st, "jsonl"))
        self.assertEqual(json.loads(lines[0])["action"], "a.b")
        csv_text = "".join(stores.export_lines(st, "csv"))
        header, row = csv_text.strip().splitlines()
        self.assertTrue(header.startswith("id,at,actor,source,action,target"))
        self.assertIn("'=cmd|calc", row)  # formula-injection guard


# ---------------------------------------------------------------------------
# HTTP hook
# ---------------------------------------------------------------------------
class TestHttpHook(AuditTestBase):
    def _handler(self, seen):
        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            if request.url.path == "/boom":
                raise httpx.ConnectError("connection refused", request=request)
            if request.url.path == "/redir":
                return httpx.Response(302, headers={"Location": "/final"})
            return httpx.Response(200, content=b"hello world", headers={
                "Content-Type": "text/html", "Set-Cookie": "sid=SERVERSECRET"})
        return handler

    def test_captures_request_and_redacts(self):
        seen = []

        async def go():
            async with http_hook.instrumented_client(
                    "crawler", transport=httpx.MockTransport(self._handler(seen))) as client:
                r = await client.post(
                    "http://t.test/login?api_key=QSECRET&x=1", content=b"a=1&b=2",
                    headers={"Authorization": "Bearer HDRSECRET12345", "User-Agent": "recon/1.0"})
                return r.status_code, r.text
        self.assertEqual(run(go()), (200, "hello world"))  # caller behaviour unchanged
        recs = self.raw_lines("traffic.jsonl")
        self.assertEqual(len(recs), 1)
        rec = recs[0]
        self.assertEqual(set(TrafficRecord.model_fields) - set(rec), set())
        self.assertEqual((rec["source"], rec["method"], rec["status_code"]), ("crawler", "POST", 200))
        self.assertEqual(rec["url"], "http://t.test/login?api_key=<redacted>&x=1")
        self.assertEqual((rec["req_bytes"], rec["resp_bytes"]), (7, 11))
        self.assertEqual(rec["content_type"], "text/html")
        self.assertEqual(rec["user_agent"], "recon/1.0")
        self.assertEqual(rec["scope_verdict"], "in_scope")
        self.assertIsNone(rec["error"])
        self.assertIsInstance(rec["duration_ms"], int)
        self.assertEqual(rec["req_headers"]["authorization"], "<redacted:21 bytes>")
        self.assertTrue(rec["resp_headers"]["set-cookie"].startswith("<redacted:"))
        self.assertEqual(rec["req_body"], "a=1&b=2")
        blob = json.dumps(rec)
        for secret in ("QSECRET", "HDRSECRET", "SERVERSECRET"):
            self.assertNotIn(secret, blob)
        # the real request still carried the real credentials
        self.assertEqual(seen[0].headers["authorization"], "Bearer HDRSECRET12345")

    def test_verdict_header_is_read_then_stripped(self):
        seen = []

        async def go():
            client = httpx.AsyncClient(transport=httpx.MockTransport(self._handler(seen)))
            http_hook.install(client, "sqli_scanner")
            http_hook.install(client, "sqli_scanner")  # idempotent
            async with client:
                await client.get("http://t.test/a", headers={"x-recon-scope-verdict": "out_of_scope"})
                await client.get("http://t.test/b", headers={"x-recon-audit-source": "xss_scanner"})
        run(go())
        a, b = self.raw_lines("traffic.jsonl")
        self.assertEqual(a["scope_verdict"], "out_of_scope")
        self.assertEqual((b["source"], b["scope_verdict"]), ("xss_scanner", "in_scope"))
        for req in seen:
            self.assertNotIn("x-recon-scope-verdict", req.headers)
            self.assertNotIn("x-recon-audit-source", req.headers)
        self.assertNotIn("x-recon-scope-verdict", a["req_headers"])

    def test_default_verdicts(self):
        self.assertEqual(http_hook.resolve_verdict(None, "crawler", False), "in_scope")
        self.assertEqual(http_hook.resolve_verdict(None, "crawler", True), "bypass_on")
        self.assertEqual(http_hook.resolve_verdict("no_scope_check", "crawler", True), "no_scope_check")
        self.assertEqual(http_hook.resolve_verdict("garbage", "shodan_client", False), "no_scope_check")
        self.assertEqual(http_hook.resolve_verdict(None, "x", False, "out_of_scope"), "out_of_scope")

    def test_bypass_and_scope_match(self):
        import scope as scope_mod
        old = scope_mod.get_current_scope()
        old_log = scope_mod._audit_log_path          # keep the real reports/ untouched
        scope_mod._audit_log_path = os.path.join(self._tmp.name, "scope_overrides.jsonl")
        scope_mod.set_current_scope(scope_mod.Scope(hosts=["t.test"], url_prefixes=["http://t.test/"]))
        seen = []

        async def go():
            async with http_hook.instrumented_client(
                    "owasp", transport=httpx.MockTransport(self._handler(seen))) as client:
                await client.get("http://t.test/in")
                await client.get("http://elsewhere.test/out")
        try:
            run(go())
            scope_mod.set_bypass(True, reason="unit test", confirm="SKRU AV", duration_minutes=1)
            run(go())
        finally:
            scope_mod.set_bypass(False)
            scope_mod.set_current_scope(old)
            scope_mod._audit_log_path = old_log
        recs = self.raw_lines("traffic.jsonl")
        self.assertEqual([r["scope_match"] for r in recs], [True, False, True, False])
        self.assertEqual([r["scope_verdict"] for r in recs], ["in_scope", "in_scope", "bypass_on", "bypass_on"])

    def test_transport_error_is_recorded_and_reraised(self):
        async def go():
            async with http_hook.instrumented_client(
                    "fuzzer", transport=httpx.MockTransport(self._handler([]))) as client:
                await client.get("http://t.test/boom?token=T0PSECRET")
        with self.assertRaises(httpx.ConnectError):
            run(go())
        rec = self.raw_lines("traffic.jsonl")[0]
        self.assertIsNone(rec["status_code"])
        self.assertIn("ConnectError", rec["error"])
        self.assertNotIn("T0PSECRET", json.dumps(rec))

    def test_redirect_hops_and_streaming(self):
        async def go():
            async with http_hook.instrumented_client(
                    "crawler", follow_redirects=True,
                    transport=httpx.MockTransport(self._handler([]))) as client:
                await client.get("http://t.test/redir")
                async with client.stream("GET", "http://t.test/s") as resp:
                    return b"".join([c async for c in resp.aiter_bytes()])
        self.assertEqual(run(go()), b"hello world")
        recs = self.raw_lines("traffic.jsonl")
        self.assertEqual([r["status_code"] for r in recs], [302, 200, 200])
        self.assertEqual(recs[2]["resp_bytes"], 11)

    def test_internal_api_calls_are_relabelled(self):
        os.environ["PORT"] = "8900"

        async def go():
            async with http_hook.instrumented_client(
                    "owasp", transport=httpx.MockTransport(self._handler([]))) as client:
                await client.post("http://127.0.0.1:8900/api/reports/finding", json={"title": "x"})
                await client.get("http://127.0.0.1:8900/index.html")
        try:
            run(go())
        finally:
            os.environ.pop("PORT", None)
        a, b = self.raw_lines("traffic.jsonl")
        self.assertEqual((a["source"], a["scope_verdict"]), ("reports_push", "no_scope_check"))
        self.assertEqual((b["source"], b["scope_verdict"]), ("owasp", "in_scope"))

    def test_user_hooks_are_preserved(self):
        calls = []

        async def mine(request):
            calls.append(request.url.path)

        async def go():
            client = httpx.AsyncClient(event_hooks={"request": [mine]},
                                       transport=httpx.MockTransport(self._handler([])))
            http_hook.install(client, "other")
            async with client:
                await client.get("http://t.test/x")
        run(go())
        self.assertEqual(calls, ["/x"])
        self.assertEqual(len(self.raw_lines("traffic.jsonl")), 1)

    def test_store_failure_never_breaks_the_request(self):
        os.environ["RECON_AUDIT_DIR"] = os.path.join(self._tmp.name, "file-not-dir")
        with open(os.environ["RECON_AUDIT_DIR"], "w") as fh:
            fh.write("x")
        stores.reset_for_tests()

        async def go():
            async with http_hook.instrumented_client(
                    "crawler", transport=httpx.MockTransport(self._handler([]))) as client:
                return (await client.get("http://t.test/ok")).status_code
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(run(go()), 200)
        self.assertIn("[audit] failed to write traffic record", err.getvalue())

    def test_sync_client_supported(self):
        client = httpx.Client(transport=httpx.MockTransport(self._handler([])))
        http_hook.install(client, "versions")
        with client:
            self.assertEqual(client.get("http://t.test/sync").status_code, 200)
        self.assertEqual(self.raw_lines("traffic.jsonl")[0]["source"], "versions")

    def test_global_autohook(self):
        self.assertTrue(http_hook.install_global())
        try:
            async def go():
                async with httpx.AsyncClient(transport=httpx.MockTransport(self._handler([]))) as client:
                    await client.get("http://t.test/auto")
            run(go())
        finally:
            http_hook.uninstall_global()
        self.assertFalse(http_hook.global_installed())
        rec = self.raw_lines("traffic.jsonl")[0]
        self.assertEqual((rec["url"], rec["source"]), ("http://t.test/auto", "other"))

        async def plain():
            async with httpx.AsyncClient(transport=httpx.MockTransport(self._handler([]))) as client:
                await client.get("http://t.test/unhooked")
        run(plain())
        self.assertEqual(len(self.raw_lines("traffic.jsonl")), 1)  # no longer recorded


# ---------------------------------------------------------------------------
# Command decorator
# ---------------------------------------------------------------------------
class TestAuditCommand(AuditTestBase):
    def test_async_handler_ok(self):
        from pydantic import BaseModel

        class Body(BaseModel):
            url: str
            level: int = 1
            api_key: str = ""

        @audit.audit_command("scanners.sqli")
        async def handler(body: Body):
            """doc"""
            return {"job_id": "job_abc"}

        self.assertEqual(handler.__name__, "handler")
        out = run(handler(body=Body(url="http://t.test/?id=1", api_key="SECRETKEY")))
        self.assertEqual(out, {"job_id": "job_abc"})  # response untouched
        rec = self.raw_lines("commands.jsonl")[0]
        self.assertEqual(rec["action"], "scanners.sqli")
        self.assertEqual(rec["target"], "http://t.test/?id=1")
        self.assertEqual(rec["params"]["level"], 1)
        self.assertEqual(rec["params"]["api_key"], "<redacted>")
        self.assertEqual((rec["status"], rec["result_summary"]), ("ok", "started job job_abc"))
        self.assertEqual((rec["actor"], rec["source"]), ("user", "api"))

    def test_sync_handler_exception_recorded_and_reraised(self):
        from fastapi import HTTPException

        @audit.audit_command("reports.mark", source="frontend")
        def handler(target: str, note: str = ""):
            raise HTTPException(status_code=403, detail="Host 'x' is not in the authorized scope.")

        with self.assertRaises(HTTPException):
            handler("evil.test", note="n")  # positional args are bound too
        rec = self.raw_lines("commands.jsonl")[0]
        self.assertEqual((rec["status"], rec["source"], rec["target"]), ("denied", "frontend", "evil.test"))
        self.assertIn("failed: HTTP 403", rec["result_summary"])

        @audit.audit_command("x.crash")
        def crash():
            raise RuntimeError("kaboom")

        with self.assertRaises(RuntimeError):
            crash()
        rec = self.raw_lines("commands.jsonl")[1]
        self.assertEqual((rec["status"], rec["result_summary"]), ("error", "failed: RuntimeError: kaboom"))

    def test_templated_and_callable_action(self):
        @audit.audit_command("scanners.{name}")
        def run_scanner(name: str, target: str):
            return {"id": "fnd_1"}

        @audit.audit_command(lambda p: "scope.bypass.enable" if p["enabled"] else "scope.bypass.disable",
                             target=lambda p: p.get("reason", ""))
        def bypass(body: dict):
            return {"ok": True}

        run_scanner(name="xss", target="http://t.test/")
        bypass(body={"enabled": True, "reason": "VDP-7"})
        bypass(body={"enabled": False})
        a, b, c = self.raw_lines("commands.jsonl")
        self.assertEqual((a["action"], a["result_summary"]), ("scanners.xss", "created fnd_1"))
        self.assertEqual((b["action"], b["target"]), ("scope.bypass.enable", "VDP-7"))
        self.assertEqual(c["action"], "scope.bypass.disable")

    def test_error_responses_and_context(self):
        from fastapi.responses import JSONResponse

        @audit.audit_command("scanners.portscan")
        def denied(target: str):
            return JSONResponse(status_code=403, content={"error": "scope_violation"})

        with audit.audit_context(actor="agent", source="mcp", workspace_id="ws_1"):
            resp = denied(target="10.0.0.1")
        self.assertEqual(resp.status_code, 403)
        rec = self.raw_lines("commands.jsonl")[0]
        self.assertEqual((rec["status"], rec["actor"], rec["source"], rec["workspace_id"]),
                         ("denied", "agent", "mcp", "ws_1"))

    def test_fastapi_signature_preserved(self):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from pydantic import BaseModel

        class Body(BaseModel):
            domain: str

        app = FastAPI()

        @app.post("/api/recon/subdomains")
        @audit.audit_command("recon.subdomains", source="frontend")
        async def sub(body: Body):
            return {"job_id": "job_9"}

        with TestClient(app) as tc:
            self.assertEqual(tc.post("/api/recon/subdomains", json={"domain": "ex.test"}).json(), {"job_id": "job_9"})
            self.assertEqual(tc.post("/api/recon/subdomains", json={}).status_code, 422)
        recs = self.raw_lines("commands.jsonl")
        self.assertEqual(len(recs), 1)  # the 422 never reached the handler
        self.assertEqual((recs[0]["target"], recs[0]["action"]), ("ex.test", "recon.subdomains"))


# ---------------------------------------------------------------------------
# LLM hook
# ---------------------------------------------------------------------------
class TestLLMHook(AuditTestBase):
    def setUp(self):
        super().setUp()
        import llm
        self.llm = llm
        os.environ["LLM_DRY_RUN"] = "1"
        self.assertTrue(audit.install_llm_hook())

    def _quiet(self, coro):
        with contextlib.redirect_stderr(io.StringIO()):
            return run(coro)

    def test_hook_installed_on_import(self):
        self.assertTrue(audit.LLM_HOOK_INSTALLED)
        self.assertIs(self.llm._llm_record_hook, audit.record_llm)

    def test_non_stream_call_recorded(self):
        out = self._quiet(self.llm.ask_llm("sys prompt", "hello?", source="ai_triage_sqli"))
        self.assertEqual(out, "[dry-run response]")
        rec = self.raw_lines("llm_records.jsonl")[0]
        self.assertEqual(set(LLMRecord.model_fields) - set(rec), set())
        self.assertTrue(rec["id"].startswith("llm_"))
        self.assertEqual((rec["backend"], rec["model"], rec["source"]), ("dry_run", "dry-run", "ai_triage_sqli"))
        self.assertEqual((rec["system"], rec["user"], rec["response"]), ("sys prompt", "hello?", "[dry-run response]"))
        self.assertEqual((rec["stream"], rec["error"], rec["tokens_prompt"]), (False, None, None))

    def test_stream_call_recorded_after_consumption(self):
        async def go():
            it = await self.llm.ask_llm("s", "u", stream=True)
            before = os.path.exists(os.path.join(self._tmp.name, "llm_records.jsonl"))
            return before, [c async for c in it]
        before, chunks = self._quiet(go())
        self.assertFalse(before)
        self.assertEqual(chunks, ["[dry-run response]"])
        rec = self.raw_lines("llm_records.jsonl")[0]
        self.assertEqual((rec["stream"], rec["response"], rec["source"]), (True, "[dry-run response]", "other"))

    def test_failure_recorded_and_reraised(self):
        os.environ["LLM_DRY_RUN"] = "0"
        os.environ["LLM_BACKEND"] = "none"
        with self.assertRaises(self.llm.LLMUnavailable):
            run(self.llm.ask_llm("s", "u"))
        rec = self.raw_lines("llm_records.jsonl")[0]
        self.assertEqual(rec["backend"], "none")
        self.assertIn("LLMUnavailable", rec["error"])

    def test_openai_tokens_captured(self):
        os.environ["LLM_DRY_RUN"] = "0"
        os.environ["LLM_BACKEND"] = "openai"

        async def fake_complete(system, user, max_tokens):
            self.llm._llm_usage_sink.get().update({"prompt_tokens": 12, "completion_tokens": 34})
            return "real answer"
        orig = self.llm._openai_complete
        self.llm._openai_complete = fake_complete
        try:
            self.assertEqual(run(self.llm.ask_llm("s", "u")), "real answer")
        finally:
            self.llm._openai_complete = orig
        rec = self.raw_lines("llm_records.jsonl")[0]
        self.assertEqual((rec["backend"], rec["tokens_prompt"], rec["tokens_completion"]), ("openai", 12, 34))

    def test_broken_hook_never_breaks_ask_llm(self):
        def bad(**kw):
            raise RuntimeError("hook exploded")
        self.llm._llm_record_hook = bad
        try:
            self.assertEqual(self._quiet(self.llm.ask_llm("s", "u")), "[dry-run response]")
        finally:
            audit.install_llm_hook()

    def test_no_hook_means_original_behaviour(self):
        audit.uninstall_llm_hook()
        try:
            self.assertIsNone(self.llm._llm_record_hook)
            self.assertEqual(self._quiet(self.llm.ask_llm("s", "u")), "[dry-run response]")
            self.assertFalse(os.path.exists(os.path.join(self._tmp.name, "llm_records.jsonl")))
        finally:
            audit.install_llm_hook()

    def test_chat_route_is_labelled_chat(self):
        rec = audit.record_llm(system="s", user="u", response="r", caller="routes.chat")
        self.assertEqual(rec["source"], "chat")


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
class TestRoutes(AuditTestBase):
    def setUp(self):
        super().setUp()
        os.environ["RECON_AUDIT_AUTOHOOK"] = "0"
        from fastapi import FastAPI
        from fastapi.testclient import TestClient
        from routes.audit import router
        app = FastAPI()
        app.include_router(router)
        self.tc = TestClient(app)
        stores.traffic_store().write(TrafficRecord(source="crawler", url="http://a.test/1", status_code=200))
        stores.traffic_store().write(TrafficRecord(source="owasp", url="http://a.test/2", status_code=503,
                                                   at=iso(timedelta(days=-9))))
        audit.log_command("scanners.sqli", "http://a.test/", {}, "started job j1")
        stores.llm_store().write(LLMRecord.build(system="s", user="u", response="r", backend="dry_run",
                                                 source="chat"))

    def tearDown(self):
        os.environ.pop("RECON_AUDIT_AUTOHOOK", None)
        super().tearDown()

    def test_list_endpoints(self):
        r = self.tc.get("/api/audit/traffic").json()
        self.assertEqual((r["count"], r["total"]), (2, 2))
        self.assertEqual(r["records"][0]["url"], "http://a.test/2")  # newest written first
        self.assertEqual(self.tc.get("/api/audit/traffic?status=5xx&source=owasp").json()["count"], 1)
        self.assertEqual(self.tc.get("/api/audit/traffic?since=1h").json()["count"], 1)
        self.assertEqual(self.tc.get("/api/audit/traffic?q=test/1&limit=5").json()["count"], 1)
        self.assertEqual(self.tc.get("/api/audit/commands?action=scanners.*&actor=user").json()["count"], 1)
        self.assertEqual(self.tc.get("/api/audit/llm?source=chat&backend=dry_run").json()["count"], 1)
        self.assertEqual(self.tc.get("/api/audit/traffic?since=notadate").status_code, 400)
        self.assertEqual(self.tc.get("/api/audit/traffic?status=zzz").status_code, 400)

    def test_stats_endpoints(self):
        t = self.tc.get("/api/audit/traffic/stats").json()
        self.assertEqual(t["by_source"], {"crawler": 1, "owasp": 1})
        self.assertEqual(t["by_status_class"], {"2xx": 1, "5xx": 1})
        self.assertEqual(t["last_hour"]["requests"], 1)
        c = self.tc.get("/api/audit/commands/stats").json()
        self.assertEqual(c["by_action"], {"scanners.sqli": 1})
        l = self.tc.get("/api/audit/llm/stats").json()
        self.assertEqual(l["by_backend"], {"dry_run": 1})
        self.assertIn("avg_duration_ms", l)
        self.assertEqual(self.tc.get("/api/audit").json()["streams"]["traffic"]["records"], 2)

    def test_export(self):
        r = self.tc.get("/api/audit/export?stream=traffic&format=jsonl")
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["content-disposition"])
        self.assertEqual(len(r.text.strip().splitlines()), 2)
        r = self.tc.get("/api/audit/export?stream=llm&format=csv")
        self.assertTrue(r.text.startswith("id,at,backend,model,source"))
        self.assertEqual(self.tc.get("/api/audit/export?stream=traffic&format=jsonl&since=1h").text.count("\n"), 1)
        self.assertEqual(self.tc.get("/api/audit/export?stream=nope").status_code, 404)
        self.assertEqual(self.tc.get("/api/audit/export?stream=traffic&format=xml").status_code, 422)
        # exports are themselves commands
        self.assertTrue(stores.command_store().search({"action": "audit.export", "status": "ok"}))

    def test_purge_requires_confirm(self):
        r = self.tc.delete("/api/audit/traffic?older_than_days=7")
        self.assertEqual(r.status_code, 400)
        self.assertEqual(stores.traffic_store().count(), 2)
        self.assertEqual(self.tc.delete("/api/audit/traffic?confirm=DELETE").status_code, 422)  # N missing
        r = self.tc.delete("/api/audit/traffic?older_than_days=7&confirm=DELETE")
        self.assertEqual((r.status_code, r.json()["removed"], r.json()["kept"]), (200, 1, 1))
        self.assertEqual(self.tc.delete("/api/audit/bogus?older_than_days=1&confirm=DELETE").status_code, 404)
        purges = stores.command_store().search({"action": "audit.purge"})
        self.assertEqual(sorted(p["status"] for p in purges), ["error", "error", "ok"])
        self.assertIn("removed 1 record(s)", [p for p in purges if p["status"] == "ok"][0]["result_summary"])


if __name__ == "__main__":
    unittest.main()
