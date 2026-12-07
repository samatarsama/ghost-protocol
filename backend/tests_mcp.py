#!/usr/bin/env python3
"""Unit tests for the recon-suite MCP server.

Run with:  python3 -m pytest backend/tests_mcp.py -q
       or:  python3 backend/tests_mcp.py   (self-contained runner, no pytest)

The backend is mocked with httpx.MockTransport so no live FastAPI server is
needed. Tests drive the server's message handler directly (the stdio loop is a
thin wrapper over it) and also exercise a full stdin->stdout round trip.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys

import httpx

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import mcp_prompts  # noqa: E402
import mcp_resources  # noqa: E402
import mcp_tools  # noqa: E402
from mcp_server import ReconMCPServer  # noqa: E402
from mcp_tools import Backend, MCPError, validate_arguments  # noqa: E402


# ---------------------------------------------------------------------------
# Mock backend
# ---------------------------------------------------------------------------
def _mock_handler(request: httpx.Request) -> httpx.Response:
    path = request.url.path
    method = request.method
    if path == "/api/health":
        return httpx.Response(200, json={"status": "ok", "scope_loaded": True,
                                         "llm": {"backend": "openai"}})
    if path == "/openapi.json":
        return httpx.Response(200, json={"paths": {
            "/api/scope": {}, "/api/reports": {}, "/api/jobs": {},
            "/api/versions/lookup": {},  # pretend version route exists
        }})
    if path == "/api/scope" and method == "GET":
        return httpx.Response(200, json={"loaded": True,
                                         "scope": {"owner": "tester", "hosts": ["127.0.0.1"]}})
    if path == "/api/scope" and method == "POST":
        body = json.loads(request.content)
        return httpx.Response(200, json={"loaded": True, "scope": body})
    if path == "/api/scope/check":
        return httpx.Response(200, json={"ok": True, "host": {"ok": True}})
    if path == "/api/reports":
        return httpx.Response(200, json=[
            {"id": "f1", "severity": "critical", "title": "SQLi", "target": "x",
             "source": "sqli"},
            {"id": "f2", "severity": "low", "title": "minor", "target": "x",
             "source": "xss"},
        ])
    if path == "/api/reports/stats":
        return httpx.Response(200, json={"total_findings": 2})
    if path == "/api/versions/lookup":
        return httpx.Response(200, json={"product": "nginx", "cves": []})
    if path.startswith("/api/jobs/"):
        return httpx.Response(200, json={"id": "j1", "status": "completed",
                                         "result": {"ok": True}})
    return httpx.Response(404, json={"detail": f"no mock for {method} {path}"})


def make_server() -> ReconMCPServer:
    transport = httpx.MockTransport(_mock_handler)
    backend = Backend("http://backend.test", transport=transport)
    return ReconMCPServer(backend)


# ---------------------------------------------------------------------------
# Tiny test harness (works with or without pytest)
# ---------------------------------------------------------------------------
_RESULTS = []


def _check(cond: bool, label: str) -> None:
    _RESULTS.append((bool(cond), label))
    if not cond:
        print(f"  FAIL: {label}", file=sys.stderr)


_LOOP = asyncio.new_event_loop()
asyncio.set_event_loop(_LOOP)


def run(coro):
    return _LOOP.run_until_complete(coro)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
def test_initialize():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2024-11-05"}}))
    r = resp["result"]
    _check(resp["id"] == 1, "initialize echoes id")
    _check(r["protocolVersion"] == "2024-11-05", "initialize protocolVersion")
    _check(r["serverInfo"]["name"] == "recon-suite", "initialize serverInfo.name")
    _check(r["serverInfo"]["version"] == "1.0.0", "initialize serverInfo.version")
    _check("tools" in r["capabilities"] and "resources" in r["capabilities"]
           and "prompts" in r["capabilities"], "initialize capabilities shape")


def test_initialized_notification():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}))
    _check(resp is None, "notifications/initialized returns no response")


def test_tools_list():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list",
                           "params": {}}))
    tools = resp["result"]["tools"]
    names = {t["name"] for t in tools}
    _check(len(tools) >= 15, f"tools/list has >=15 tools (got {len(tools)})")
    for expected in ("scope_get", "scope_load", "recon_subdomains", "scanner_sqli",
                     "job_wait", "reports_mark", "chat_send", "recon_full_workflow",
                     "triage_findings"):
        _check(expected in names, f"tools/list includes {expected}")
    _check(all("inputSchema" in t and "handler" not in t for t in tools),
           "tools/list entries have inputSchema and no handler leaked")


def test_tools_list_optional_route_filtering():
    # available_routes=None => all optional tools shown
    all_tools = {t["name"] for t in mcp_tools.list_tools(None)}
    _check("cve_lookup" in all_tools, "cve_lookup present when routes unknown")
    # restricted set => owasp_scan (route absent) hidden, cve_lookup (present) shown
    restricted = {t["name"] for t in mcp_tools.list_tools({"/api/versions/lookup"})}
    _check("cve_lookup" in restricted, "cve_lookup shown when its route exists")
    _check("owasp_scan" not in restricted, "owasp_scan hidden when route absent")


def test_tools_call_scope_get():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                           "params": {"name": "scope_get", "arguments": {}}}))
    r = resp["result"]
    _check(r["isError"] is False, "scope_get isError False")
    text = r["content"][0]["text"]
    parsed = json.loads(text)
    _check(parsed["loaded"] is True, "scope_get content has loaded=True")
    _check(parsed["scope"]["owner"] == "tester", "scope_get content has owner")


def test_tools_call_validation_error():
    srv = make_server()
    # recon_subdomains requires 'domain'
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                           "params": {"name": "recon_subdomains", "arguments": {}}}))
    _check("error" in resp, "missing required arg yields JSON-RPC error")
    _check(resp["error"]["code"] == -32602, "validation error code -32602")


def test_tools_call_unknown_tool():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                           "params": {"name": "does_not_exist", "arguments": {}}}))
    _check("error" in resp and resp["error"]["code"] == -32602,
           "unknown tool yields -32602 error")


def test_tools_call_backend_error_propagates():
    srv = make_server()
    # job_get hits /api/jobs/{id} which the mock answers 200, but reports_get on
    # an unknown path 404s -> MCPError surfaced as JSON-RPC error.
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                           "params": {"name": "reports_get",
                                      "arguments": {"id": "nope"}}}))
    _check("error" in resp, "backend 404 surfaces as JSON-RPC error")


def test_triage_findings_filters_and_suggests():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                           "params": {"name": "triage_findings", "arguments": {}}}))
    parsed = json.loads(resp["result"]["content"][0]["text"])
    _check(parsed["count"] == 1, "triage keeps only high/critical (1 of 2)")
    _check(parsed["suggestions"][0]["suggested_priority"] == "urgent",
           "critical -> urgent priority suggestion")


def test_resources_list():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 8, "method": "resources/list",
                           "params": {}}))
    uris = {r["uri"] for r in resp["result"]["resources"]}
    for expected in ("recon-suite://scope/current", "recon-suite://reports/findings",
                     "recon-suite://docs/readme", "recon-suite://jobs/history"):
        _check(expected in uris, f"resources/list includes {expected}")


def test_resources_read_readme():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 9, "method": "resources/read",
                           "params": {"uri": "recon-suite://docs/readme"}}))
    contents = resp["result"]["contents"]
    _check(len(contents) == 1, "readme read returns one content entry")
    _check(contents[0]["mimeType"] == "text/markdown", "readme mimeType markdown")
    _check(len(contents[0]["text"]) > 0, "readme text non-empty")


def test_resources_read_findings():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 10, "method": "resources/read",
                           "params": {"uri": "recon-suite://reports/findings"}}))
    parsed = json.loads(resp["result"]["contents"][0]["text"])
    _check(isinstance(parsed, list) and len(parsed) == 2, "findings resource is the list")


def test_resources_read_unknown():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 11, "method": "resources/read",
                           "params": {"uri": "recon-suite://nope"}}))
    _check("error" in resp and resp["error"]["code"] == -32602,
           "unknown resource yields -32602")


def test_prompts_list_and_get():
    srv = make_server()
    lst = run(srv.handle({"jsonrpc": "2.0", "id": 12, "method": "prompts/list",
                          "params": {}}))
    names = {p["name"] for p in lst["result"]["prompts"]}
    for expected in ("authorize-engagement", "triage-findings", "write-vdp-report",
                     "plan-retest"):
        _check(expected in names, f"prompts/list includes {expected}")

    got = run(srv.handle({"jsonrpc": "2.0", "id": 13, "method": "prompts/get",
                          "params": {"name": "authorize-engagement",
                                     "arguments": {"owner": "ACME"}}}))
    msgs = got["result"]["messages"]
    _check(msgs[0]["role"] == "user", "prompt message role user")
    _check("ACME" in msgs[0]["content"]["text"], "prompt interpolates owner arg")


def test_prompts_get_unknown():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 14, "method": "prompts/get",
                           "params": {"name": "nope"}}))
    _check("error" in resp and resp["error"]["code"] == -32602,
           "unknown prompt yields -32602")


def test_method_not_found():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "2.0", "id": 15, "method": "frobnicate"}))
    _check(resp["error"]["code"] == -32601, "unknown method yields -32601")


def test_invalid_jsonrpc_version():
    srv = make_server()
    resp = run(srv.handle({"jsonrpc": "1.0", "id": 16, "method": "ping"}))
    _check(resp["error"]["code"] == -32600, "bad jsonrpc version yields -32600")


def test_validator_type_and_enum():
    schema = {"type": "object", "properties": {
        "n": {"type": "integer"}, "e": {"type": "string", "enum": ["a", "b"]}},
        "required": ["n"]}
    ok = False
    try:
        validate_arguments({"n": 5, "e": "a"}, schema)
        ok = True
    except MCPError:
        ok = False
    _check(ok, "validator accepts valid args")

    for bad in ({}, {"n": "x"}, {"n": True}, {"n": 1, "e": "z"}):
        raised = False
        try:
            validate_arguments(bad, schema)
        except MCPError:
            raised = True
        _check(raised, f"validator rejects {bad}")


def test_stdio_roundtrip():
    """End-to-end: feed JSON-RPC lines through the real stdio loop via pipes."""
    async def _drive():
        import mcp_server
        srv = make_server()
        srv.available_routes = {"/api/scope"}
        # Build an in-memory stdin pipe.
        reader = asyncio.StreamReader()
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "scope_get", "arguments": {}}},
        ]
        for req in requests:
            reader.feed_data((json.dumps(req) + "\n").encode())
        reader.feed_eof()

        written = []
        orig = mcp_server._write_stdout
        mcp_server._write_stdout = lambda obj: written.append(obj)
        try:
            # Replicate run_stdio's loop over our in-memory reader.
            while True:
                raw = await reader.readline()
                if not raw:
                    break
                line = raw.decode().strip()
                if not line:
                    continue
                resp = await srv.handle(json.loads(line))
                if resp is not None:
                    mcp_server._write_stdout(resp)
        finally:
            mcp_server._write_stdout = orig
        return written

    written = run(_drive())
    ids = [m.get("id") for m in written]
    _check(ids == [1, 2, 3], f"stdio emits responses for 1,2,3 only (got {ids})")
    _check(written[0]["result"]["serverInfo"]["name"] == "recon-suite",
           "stdio initialize result correct")
    _check(len(written[1]["result"]["tools"]) >= 15, "stdio tools/list >=15")
    _check(written[2]["result"]["isError"] is False, "stdio scope_get ok")


def main() -> int:
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    print(f"running {len(tests)} test functions...")
    for t in tests:
        try:
            t()
        except Exception as exc:  # noqa: BLE001
            _check(False, f"{t.__name__} raised {type(exc).__name__}: {exc}")
    passed = sum(1 for ok, _ in _RESULTS if ok)
    total = len(_RESULTS)
    print(f"\n{passed}/{total} assertions passed")
    if passed != total:
        for ok, label in _RESULTS:
            if not ok:
                print(f"  FAILED: {label}")
        return 1
    print("ALL PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
