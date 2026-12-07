#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unit tests for the Repeater subsystem.

Run from backend/:
    python3 -m unittest modules.repeater.tests -v

Each test runs against a fresh temp dir (RECON_REPORTS_DIR) so nothing touches
the real reports/ folder. Scope state is saved and restored around tests.
"""
from __future__ import annotations

import asyncio
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import scope as scope_mod
from modules.repeater import curl_io, diff_pair, sender, store


# --------------------------------------------------------------------------
# A tiny local HTTP server for the live send test.
# --------------------------------------------------------------------------
class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # silence
        pass

    def _respond(self):
        body = b'{"ok": true, "path": "' + self.path.encode() + b'"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-Echo-Method", self.command)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._respond()

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        self._respond()


class _Server:
    def __init__(self):
        self.httpd = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def _loopback_scope(port: int) -> scope_mod.Scope:
    return scope_mod.Scope(
        owner="test",
        hosts=["127.0.0.1", "localhost"],
        ports=[80, 443, port],
        url_prefixes=[f"http://127.0.0.1:{port}", "http://127.0.0.1:", "http://localhost:"],
    )


class RepeaterTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()
        self._saved_scope = scope_mod.get_current_scope()
        # make sure the bypass is off for deterministic scope tests
        try:
            scope_mod.set_bypass(False)
        except Exception:
            pass

    def tearDown(self):
        scope_mod.set_current_scope(self._saved_scope)
        try:
            scope_mod.set_bypass(False)
        except Exception:
            pass
        os.environ.pop("RECON_REPORTS_DIR", None)
        self._tmp.cleanup()
        store.reset_for_tests()


# --------------------------------------------------------------------------
# Store
# --------------------------------------------------------------------------
class StoreTests(RepeaterTestBase):
    def test_add_get_update_delete_request(self):
        rid = store.add_request({"name": "login", "method": "post", "url": "http://127.0.0.1:1/a",
                                 "headers": {"Accept": "*/*"}, "tags": "auth,api"})
        self.assertTrue(rid.startswith("req_"))
        rec = store.get_request(rid)
        self.assertEqual(rec["method"], "POST")
        self.assertEqual(rec["headers"], [["Accept", "*/*"]])
        self.assertEqual(rec["tags"], ["auth", "api"])

        store.update_request(rid, notes="checked", name="login v2")
        rec = store.get_request(rid)
        self.assertEqual(rec["notes"], "checked")
        self.assertEqual(rec["name"], "login v2")

        self.assertTrue(store.delete_request(rid))
        self.assertIsNone(store.get_request(rid))
        self.assertFalse(store.delete_request(rid))

    def test_upsert_by_id(self):
        rid = store.add_request({"name": "x", "url": "http://127.0.0.1:1/"})
        rid2 = store.add_request({"id": rid, "name": "x2", "url": "http://127.0.0.1:1/"})
        self.assertEqual(rid, rid2)
        self.assertEqual(store.get_request(rid)["name"], "x2")
        self.assertEqual(len(store.list_requests()), 1)

    def test_list_filters(self):
        store.add_request({"name": "prod users", "url": "http://a/users", "tags": ["api"]})
        store.add_request({"name": "dev login", "url": "http://a/login", "tags": ["auth"]})
        self.assertEqual(len(store.list_requests(q="login")), 1)
        self.assertEqual(len(store.list_requests(tag="api")), 1)
        self.assertEqual(len(store.list_requests()), 2)

    def test_collections_orphan_requests(self):
        cid = store.add_collection({"name": "prod"})
        rid = store.add_request({"name": "r", "url": "http://a/", "collection_id": cid})
        self.assertEqual(len(store.list_collections()), 1)
        self.assertTrue(store.delete_collection(cid))
        self.assertEqual(len(store.list_collections()), 0)
        # request survives (orphaned)
        self.assertIsNotNone(store.get_request(rid))

    def test_sends_history_and_last_send_pointer(self):
        rid = store.add_request({"name": "r", "url": "http://a/"})
        sid = store.add_send({"request_id": rid, "request_snapshot": {}, "response": None,
                              "error": "boom", "scope_verdict": "in_scope"})
        self.assertTrue(sid.startswith("send_"))
        self.assertEqual(store.get_send(sid)["error"], "boom")
        self.assertEqual(store.get_request(rid)["last_send_id"], sid)
        self.assertEqual(len(store.list_sends(request_id=rid)), 1)


# --------------------------------------------------------------------------
# Sender
# --------------------------------------------------------------------------
class SenderTests(RepeaterTestBase):
    def test_out_of_scope_returns_result_never_raises(self):
        scope_mod.set_current_scope(scope_mod.Scope(
            owner="t", hosts=["example.com"], ports=[443], url_prefixes=["https://example.com/"]))
        result = asyncio.run(sender.send_request(
            {"method": "GET", "url": "http://127.0.0.1:1/secret"}))
        self.assertEqual(result["scope_verdict"], "out_of_scope")
        self.assertIsNone(result["response"])
        self.assertTrue(result["error"].startswith("out_of_scope:"))
        # persisted
        self.assertIsNotNone(store.get_send(result["id"]))

    def test_no_scope_loaded_is_out_of_scope(self):
        scope_mod.set_current_scope(None)
        result = asyncio.run(sender.send_request({"method": "GET", "url": "http://127.0.0.1:1/"}))
        self.assertEqual(result["scope_verdict"], "out_of_scope")

    def test_live_send_records_full_response(self):
        with _Server() as srv:
            scope_mod.set_current_scope(_loopback_scope(srv.port))
            url = f"http://127.0.0.1:{srv.port}/hello"
            result = asyncio.run(sender.send_request({"method": "GET", "url": url}))
        self.assertIsNone(result["error"])
        self.assertEqual(result["scope_verdict"], "in_scope")
        resp = result["response"]
        self.assertEqual(resp["status_code"], 200)
        self.assertIn("/hello", resp["body_text"])
        self.assertTrue(any(k.lower() == "x-echo-method" for k, _ in resp["headers"]))
        self.assertGreaterEqual(resp["elapsed_ms"], 0)
        self.assertEqual(resp["body_size"], len(resp["body_text"].encode("utf-8")))
        # recorded in send history
        self.assertIsNotNone(store.get_send(result["id"]))

    def test_live_post_with_json_body(self):
        with _Server() as srv:
            scope_mod.set_current_scope(_loopback_scope(srv.port))
            url = f"http://127.0.0.1:{srv.port}/submit"
            result = asyncio.run(sender.send_request({
                "method": "POST", "url": url, "body": '{"a": 1}',
                "headers": [["Content-Type", "application/json"]]}))
        self.assertIsNone(result["error"])
        self.assertEqual(result["response"]["status_code"], 200)

    def test_bypass_marks_verdict(self):
        scope_mod.set_current_scope(None)
        with _Server() as srv:
            scope_mod.set_bypass(True, reason="unit test", confirm="SKRU AV", duration_minutes=1)
            try:
                url = f"http://127.0.0.1:{srv.port}/x"
                result = asyncio.run(sender.send_request({"method": "GET", "url": url}))
            finally:
                scope_mod.set_bypass(False)
        self.assertEqual(result["scope_verdict"], "bypass_on")
        self.assertIsNone(result["error"])


# --------------------------------------------------------------------------
# curl I/O
# --------------------------------------------------------------------------
SAMPLES = [
    # 1. simple GET
    ("curl https://www.nrk.no/api/users",
     {"method": "GET", "url": "https://www.nrk.no/api/users"}),
    # 2. explicit method
    ("curl -X DELETE https://api.example.com/item/5",
     {"method": "DELETE"}),
    # 3. POST JSON with -H and --data
    ("""curl -X POST 'https://api.example.com/login' -H 'Content-Type: application/json' --data '{"u":"a"}'""",
     {"method": "POST", "body": '{"u":"a"}'}),
    # 4. multiple -H
    ("curl https://x.test -H 'Accept: */*' -H 'X-Custom: abc'",
     {"method": "GET"}),
    # 5. implicit POST via -d
    ("curl -d 'name=bob&age=3' https://x.test/form",
     {"method": "POST", "body": "name=bob&age=3"}),
    # 6. --data-urlencode
    ("curl --data-urlencode 'q=a b&c' https://x.test/s",
     {"method": "POST"}),
    # 7. cookie
    ("curl -b 'sid=xyz' https://x.test/me",
     {"method": "GET"}),
    # 8. user-agent short form
    ("curl -A 'MyAgent/1.0' https://x.test/",
     {"method": "GET"}),
    # 9. basic auth
    ("curl -u admin:secret https://x.test/private",
     {"method": "GET"}),
    # 10. flag=value form + insecure boolean flag + line continuation
    ("curl --request PUT --header 'X-Env: prod' \\\n  -k 'https://x.test/cfg' --data-raw 'payload'",
     {"method": "PUT", "body": "payload"}),
]


class CurlImportTests(RepeaterTestBase):
    def test_ten_samples(self):
        for curl, expected in SAMPLES:
            req = curl_io.curl_to_request(curl)
            for k, v in expected.items():
                self.assertEqual(req[k], v, f"{k} mismatch for: {curl}")

    def test_header_and_body_details(self):
        req = curl_io.curl_to_request(
            """curl -X POST 'https://api.example.com/login' -H 'Content-Type: application/json' --data '{"u":"a"}'""")
        self.assertIn(["Content-Type", "application/json"], req["headers"])

    def test_multiple_headers_preserved(self):
        req = curl_io.curl_to_request("curl https://x.test -H 'Accept: */*' -H 'X-Custom: abc'")
        names = {h[0] for h in req["headers"]}
        self.assertEqual(names, {"Accept", "X-Custom"})

    def test_cookie_becomes_header(self):
        req = curl_io.curl_to_request("curl -b 'sid=xyz' https://x.test/me")
        self.assertIn(["Cookie", "sid=xyz"], req["headers"])

    def test_basic_auth_header(self):
        req = curl_io.curl_to_request("curl -u admin:secret https://x.test/private")
        self.assertTrue(any(h[0] == "Authorization" and h[1].startswith("Basic ") for h in req["headers"]))

    def test_unsupported_flag_warns(self):
        req = curl_io.curl_to_request("curl --oops-flag val https://x.test/")
        self.assertTrue(any("oops-flag" in w for w in req["warnings"]))


class CurlRoundtripTests(RepeaterTestBase):
    def test_roundtrip(self):
        original = {
            "method": "POST", "url": "https://api.example.com/login",
            "headers": [["Content-Type", "application/json"], ["X-Custom", "abc"]],
            "body": '{"u":"a"}',
        }
        curl = curl_io.request_to_curl(original)
        self.assertIn("-X POST", curl)
        self.assertIn("--data-raw", curl)
        parsed = curl_io.curl_to_request(curl)
        self.assertEqual(parsed["method"], "POST")
        self.assertEqual(parsed["url"], original["url"])
        self.assertEqual(parsed["body"], original["body"])
        self.assertIn(["Content-Type", "application/json"], parsed["headers"])
        self.assertIn(["X-Custom", "abc"], parsed["headers"])

    def test_get_omits_method_and_body(self):
        curl = curl_io.request_to_curl({"method": "GET", "url": "https://x.test/"})
        self.assertNotIn("-X", curl)
        self.assertNotIn("--data", curl)

    def test_quotes_are_escaped(self):
        curl = curl_io.request_to_curl({"method": "POST", "url": "https://x.test/",
                                        "body": "it's a test"})
        parsed = curl_io.curl_to_request(curl)
        self.assertEqual(parsed["body"], "it's a test")


# --------------------------------------------------------------------------
# Diff
# --------------------------------------------------------------------------
class DiffTests(RepeaterTestBase):
    def test_header_added_removed_changed(self):
        a = {"method": "GET", "url": "http://a/", "headers": [["Accept", "*/*"], ["X-Old", "1"]]}
        b = {"method": "GET", "url": "http://a/", "headers": [["Accept", "application/json"], ["X-New", "2"]]}
        d = diff_pair(a, b)
        self.assertEqual(d["kind"], "request")
        self.assertIn(["X-New", "2"], d["headers"]["added"])
        self.assertIn(["X-Old", "1"], d["headers"]["removed"])
        self.assertIn(["Accept", "*/*", "application/json"], d["headers"]["changed"])

    def test_response_body_line_diff(self):
        a = {"status_code": 200, "headers": [], "body_text": "line1\nline2\nline3"}
        b = {"status_code": 200, "headers": [], "body_text": "line1\nCHANGED\nline3"}
        d = diff_pair(a, b)
        self.assertEqual(d["kind"], "response")
        self.assertFalse(d["body"]["identical"])
        self.assertIn("line2", d["body"]["removed"])
        self.assertIn("CHANGED", d["body"]["added"])

    def test_identical_bodies(self):
        a = {"status_code": 200, "headers": [], "body_text": "same"}
        d = diff_pair(a, dict(a))
        self.assertTrue(d["body"]["identical"])


if __name__ == "__main__":
    unittest.main()
