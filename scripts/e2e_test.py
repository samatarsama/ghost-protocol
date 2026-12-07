#!/usr/bin/env python3
"""End-to-end smoke test / acceptance test for the Recon Suite.

Self-contained: stdlib + httpx only. It stands up three helper servers
(a vulnerable target, a mock OpenAI endpoint) and the real suite under
uvicorn, then drives the full API surface the frontend uses and prints a
pass/fail/skip scorecard.

Run:  python3 scripts/e2e_test.py

Exit code is non-zero if any *critical* step fails. Critical steps: health,
scope load, at least one scanner producing a finding, the mark+export flow,
and the basic chat call.

NOTE: findings produced by this test are written into
reports/findings.jsonl (and marks.jsonl). Clear them
with:  rm reports/findings.jsonl \
          reports/marks.jsonl \
          reports/pending_findings.jsonl
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import tempfile
import time

import httpx

import os as _os_root
ROOT = _os_root.path.dirname(_os_root.path.dirname(_os_root.path.abspath(__file__)))
BACKEND = os.path.join(ROOT, "backend")

# ---------------------------------------------------------------------------
# Helper server source (written to temp files, run with `python3 -I`)
# ---------------------------------------------------------------------------
VULN_SERVER = r'''
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, body, ctype="text/html"):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        try:
            self.wfile.write(b)
        except Exception:
            pass
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query).get("q", [""])[0]
        if "'" in q or '"' in q:
            # SQLi target: leak a MySQL-style error when a quote is injected.
            self._send(200, "<html><body>Database error: You have an error in "
                            "your SQL syntax; check the manual near '%s'</body></html>" % q)
            return
        # XSS target: reflect the parameter raw into the body.
        self._send(200, "<html><body><h1>Search</h1><p>Results for: %s</p>"
                        "<hr>home page body</body></html>" % q)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        prompt = ""
        try:
            data = json.loads(raw.decode() or "{}")
            if isinstance(data, dict):
                prompt = str(data.get("prompt") or data.get("message") or "")
        except Exception:
            prompt = raw.decode("utf-8", "replace")
        # Prompt-injection target: naively echo the prompt straight back.
        self._send(200, json.dumps({"reply": prompt, "echo": prompt}), "application/json")

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
'''

MOCK_OPENAI = r'''
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONTENT = "REVIEW - e2e mock"

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length","0"); self.end_headers()
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        stream = False
        try:
            stream = bool(json.loads(raw.decode() or "{}").get("stream"))
        except Exception:
            pass
        if stream:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            chunk = {"choices": [{"delta": {"content": CONTENT}}]}
            try:
                self.wfile.write(("data: %s\n\n" % json.dumps(chunk)).encode())
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except Exception:
                pass
        else:
            body = json.dumps({"choices": [{"message": {"content": CONTENT}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
'''


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def write_script(src: str, name: str) -> str:
    d = tempfile.mkdtemp(prefix="e2e_")
    path = os.path.join(d, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(src)
    return path


def wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


# ---------------------------------------------------------------------------
# Scorecard
# ---------------------------------------------------------------------------
CRITICAL = {"health", "scope_load", "scanner_finding", "mark_export", "chat_basic"}
results: list[tuple[str, str, str]] = []  # (step, status, reason)


def record(step: str, status: str, reason: str = "") -> None:
    results.append((step, status, reason))
    mark = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}.get(status, status)
    print(f"[{mark}] {step}" + (f" :: {reason}" if reason else ""))


def main() -> int:
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    os.environ["no_proxy"] = "127.0.0.1,localhost"

    suite_port = free_port()
    vuln_port = free_port()
    mock_port = free_port()
    while len({suite_port, vuln_port, mock_port}) < 3:
        suite_port, vuln_port, mock_port = free_port(), free_port(), free_port()

    vuln_path = write_script(VULN_SERVER, "vuln_server.py")
    mock_path = write_script(MOCK_OPENAI, "mock_openai.py")

    procs: list[subprocess.Popen] = []
    client = httpx.Client(base_url=f"http://127.0.0.1:{suite_port}", timeout=60.0,
                          trust_env=False)

    try:
        # --- helper servers (python3 -I: isolated, ignores cwd/env imports) ---
        procs.append(subprocess.Popen([sys.executable, "-I", vuln_path, str(vuln_port)]))
        procs.append(subprocess.Popen([sys.executable, "-I", mock_path, str(mock_port)]))
        vuln_up = wait_port(vuln_port)
        mock_up = wait_port(mock_port)
        record("helpers_up", "pass" if (vuln_up and mock_up) else "fail",
               f"vuln={vuln_up} mock={mock_up}")

        # --- suite server ---
        env = dict(os.environ)
        env.update({
            "NO_PROXY": "127.0.0.1,localhost",
            "no_proxy": "127.0.0.1,localhost",
            "PORT": str(suite_port),               # reports push target
            "OPENAI_API_KEY": "sk-e2e",
            "OPENAI_BASE_URL": f"http://127.0.0.1:{mock_port}/v1",
            "OPENAI_MODEL": "gpt-4o-mini",
        })
        env.pop("LLM_DRY_RUN", None)  # let chat + AI-assist hit the mock OpenAI
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app:app",
             "--host", "127.0.0.1", "--port", str(suite_port)],
            cwd=BACKEND, env=env,
        ))

        # wait for health
        up = False
        end = time.time() + 30
        while time.time() < end:
            try:
                if client.get("/api/health").status_code == 200:
                    up = True
                    break
            except httpx.HTTPError:
                time.sleep(0.2)
        if not up:
            record("health", "fail", "server never answered /api/health")
            return 1

        # a) health
        try:
            h = client.get("/api/health").json()
            ok = isinstance(h.get("scope"), (dict, type(None))) and "llm" in h \
                 and "backend" in h["llm"] and "status" in h["llm"]
            record("health", "pass" if ok else "fail", f"keys={sorted(h)}")
        except Exception as e:
            record("health", "fail", repr(e))

        # b) scope example
        try:
            ex = client.get("/api/scope/example").json()
            ok = all(k in ex for k in ("hosts", "ports", "url_prefixes"))
            record("scope_example", "pass" if ok else "fail", f"keys={sorted(ex)}")
        except Exception as e:
            record("scope_example", "fail", repr(e))

        # c) load scope
        vuln_url = f"http://127.0.0.1:{vuln_port}/"
        scope = {
            "owner": "e2e@local", "authorized_at": "2026-12-05",
            # example.com is authorized so the recon (dork/subdomain) steps can
            # run; actual passive sources are unreachable behind the proxy and
            # will error inside the job (that's expected and tolerated).
            "hosts": ["127.0.0.1", "localhost", "example.com"],
            "ports": [vuln_port, mock_port, suite_port, "8000-9100", 80, 443],
            "url_prefixes": [vuln_url, f"http://127.0.0.1:{mock_port}/"],
            "notes": "e2e smoke test scope (loopback + example.com)",
        }
        try:
            r = client.post("/api/scope", json=scope).json()
            loaded = bool(r.get("loaded") or r.get("ok") or r.get("scope"))
            record("scope_load", "pass" if loaded else "fail", str(r)[:120])
        except Exception as e:
            record("scope_load", "fail", repr(e))

        # d) scope check (in + out of scope)
        try:
            good = client.post("/api/scope/check", json={"url": vuln_url}).json()
            bad = client.post("/api/scope/check", json={"host": "evil.example.com"}).json()
            good_ok = good.get("ok") is True or good.get("url", {}).get("ok") is True
            bad_ok = bad.get("ok") is False or bad.get("host", {}).get("ok") is False
            record("scope_check", "pass" if (good_ok and bad_ok) else "fail",
                   f"in={good_ok} out={bad_ok}")
        except Exception as e:
            record("scope_check", "fail", repr(e))

        # e) dorks
        try:
            d = client.post("/api/recon/dorks", json={"domain": "example.com"}).json()
            lst = d if isinstance(d, list) else d.get("dorks") or d.get("items")
            record("recon_dorks", "pass" if lst else "fail",
                   f"count={len(lst) if isinstance(lst, list) else '?'}")
        except Exception as e:
            record("recon_dorks", "fail", repr(e))

        # f) subdomains (sources behind proxy will error; a report is still fine)
        try:
            r = client.post("/api/recon/subdomains",
                            json={"domain": "example.com", "sources": ["crtsh"]}).json()
            jid = r.get("job_id") or r.get("id")
            if not jid:
                record("recon_subdomains", "fail", f"no job_id: {r}")
            else:
                st, res = poll_job(client, jid, timeout=40)
                record("recon_subdomains",
                       "pass" if st in ("completed", "failed") and res is not None else "fail",
                       f"status={st}")
        except Exception as e:
            record("recon_subdomains", "fail", repr(e))

        # g) sqli
        sqli_found = run_scanner_and_check(
            client, "sqli", {"url": vuln_url, "param": "q"}, "sqli", "scanner_sqli")
        # h) xss
        xss_found = run_scanner_and_check(
            client, "xss", {"url": vuln_url, "param": "q"}, "xss", "scanner_xss")
        # i) portscan
        lo, hi = max(1, vuln_port - 1), vuln_port + 1
        port_found = run_scanner_and_check(
            client, "portscan",
            {"target": "127.0.0.1", "ports": f"{lo}-{hi}"}, "port", "scanner_portscan")
        # j) promptinject (findings optional -> completion is enough)
        run_scanner_and_check(
            client, "promptinject",
            {"endpoint": f"http://127.0.0.1:{vuln_port}/chat", "field": "prompt"},
            "prompt_injection", "scanner_promptinject", require_finding=False)
        # k) fuzzer
        run_scanner_and_check(
            client, "fuzzer",
            {"url": vuln_url, "param": "q", "iterations": 30}, "fuzzer",
            "scanner_fuzzer", require_finding=False)

        # critical: at least one scanner produced a finding
        record("scanner_finding",
               "pass" if (sqli_found or xss_found or port_found) else "fail",
               f"sqli={sqli_found} xss={xss_found} port={port_found}")

        # l) reports list
        findings = []
        try:
            fr = client.get("/api/reports").json()
            findings = fr if isinstance(fr, list) else fr.get("findings", [])
            srcs = sorted({f.get("source") for f in findings})
            record("reports_list", "pass" if len(findings) >= 1 else "fail",
                   f"count={len(findings)} sources={srcs}")
        except Exception as e:
            record("reports_list", "fail", repr(e))

        # m) mark (frontend shape)
        mark_id = None
        try:
            if findings:
                f0 = findings[0]
                body = {"target": f0.get("target"), "kind": f0.get("source"),
                        "source": f0.get("source"), "severity": f0.get("severity"),
                        "title": f0.get("title"), "note": "deep-test this one"}
            else:
                body = {"target": vuln_url, "kind": "sqli", "source": "sqli",
                        "severity": "high", "title": "manual mark", "note": "n/a"}
            mr = client.post("/api/reports/mark", json=body).json()
            mark_id = mr.get("id")
            record("mark_create", "pass" if mark_id else "fail", str(mr)[:120])
        except Exception as e:
            record("mark_create", "fail", repr(e))

        # n) patch mark
        try:
            if mark_id:
                pr = client.patch(f"/api/reports/mark/{mark_id}",
                                  json={"note": "follow-up note", "status": "in_progress"})
                record("mark_patch", "pass" if pr.status_code == 200 else "fail",
                       f"http {pr.status_code}")
            else:
                record("mark_patch", "skip", "no mark id")
        except Exception as e:
            record("mark_patch", "fail", repr(e))

        # o) export html
        html_ok = False
        try:
            hr = client.get("/api/reports/export", params={"format": "html"})
            txt = hr.text
            html_ok = hr.status_code == 200 and len(txt) > 1024 and "DEEP TEST" in txt
            record("export_html", "pass" if html_ok else "fail",
                   f"bytes={len(txt)} badge={'DEEP TEST' in txt}")
        except Exception as e:
            record("export_html", "fail", repr(e))

        # p) export markdown
        md_ok = False
        try:
            mr = client.get("/api/reports/export", params={"format": "markdown"})
            md_ok = mr.status_code == 200 and len(mr.text) > 50
            record("export_markdown", "pass" if md_ok else "fail", f"bytes={len(mr.text)}")
        except Exception as e:
            record("export_markdown", "fail", repr(e))

        record("mark_export", "pass" if (mark_id and html_ok and md_ok) else "fail",
               f"mark={bool(mark_id)} html={html_ok} md={md_ok}")

        # q) chat basic (non-stream) -> mock OpenAI
        try:
            cr = client.post("/api/chat", json={"message": "hello", "stream": False}).json()
            content = cr.get("content") or cr.get("reply") or ""
            record("chat_basic", "pass" if content else "fail", f"content={content!r}")
        except Exception as e:
            record("chat_basic", "fail", repr(e))

        # r) chat streaming -> SSE
        try:
            got_data = False
            got_done = False
            with client.stream("POST", "/api/chat",
                               json={"message": "hi", "context": [{"role": "system",
                                     "content": "scope: loopback"}], "stream": True}) as resp:
                for line in resp.iter_lines():
                    if not line:
                        continue
                    if line.startswith("data:"):
                        got_data = True
                        if line.strip() == "data: [DONE]":
                            got_done = True
            record("chat_stream", "pass" if (got_data and got_done) else "fail",
                   f"data={got_data} done={got_done}")
        except Exception as e:
            record("chat_stream", "fail", repr(e))

    finally:
        client.close()
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass

    # scorecard
    print("\n" + "=" * 60)
    print("E2E SCORECARD")
    print("=" * 60)
    width = max(len(s) for s, _, _ in results) if results else 10
    failed_critical = []
    for step, status, reason in results:
        tag = {"pass": "PASS", "fail": "FAIL", "skip": "SKIP"}.get(status, status)
        crit = " (critical)" if step in CRITICAL else ""
        print(f"  {step.ljust(width)}  {tag}{crit}" + (f" , {reason}" if reason else ""))
        if status == "fail" and step in CRITICAL:
            failed_critical.append(step)
    passes = sum(1 for _, s, _ in results if s == "pass")
    print("-" * 60)
    print(f"  {passes}/{len(results)} passed; critical failures: "
          f"{failed_critical or 'none'}")
    return 1 if failed_critical else 0


def poll_job(client, job_id, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        try:
            d = client.get(f"/api/jobs/{job_id}").json()
        except httpx.HTTPError:
            time.sleep(0.3)
            continue
        st = d.get("status")
        if st in ("completed", "failed", "done", "error", "cancelled"):
            return st, d.get("result")
        time.sleep(0.4)
    return "timeout", None


def run_scanner_and_check(client, name, body, expect_source, step,
                          require_finding=True):
    """POST a scanner, poll the job, check a finding of expect_source appears
    in /api/reports. Returns True if such a finding was found."""
    try:
        r = client.post(f"/api/scanners/{name}", json=body)
        if r.status_code != 200:
            record(step, "fail", f"http {r.status_code}: {r.text[:120]}")
            return False
        data = r.json()
        jid = data.get("job_id") or data.get("id")
        if not jid:
            record(step, "fail", f"no job_id: {data}")
            return False
        st, res = poll_job(client, jid, timeout=90)
        if st not in ("completed", "done"):
            record(step, "fail", f"job status={st} result={str(res)[:160]}")
            return False
        # check reports
        fr = client.get("/api/reports", params={"source": expect_source}).json()
        findings = fr if isinstance(fr, list) else fr.get("findings", [])
        has = any(f.get("source") == expect_source for f in findings)
        job_findings = (res or {}).get("finding_count", 0) if isinstance(res, dict) else 0
        if has:
            record(step, "pass", f"finding(s) present; job pushed={res.get('pushed') if isinstance(res,dict) else '?'}")
            return True
        if not require_finding:
            record(step, "pass", f"completed (no finding required); job_findings={job_findings}")
            return False
        record(step, "fail", f"no {expect_source} finding; job={str(res)[:160]}")
        return False
    except Exception as e:
        record(step, "fail", repr(e))
        return False


if __name__ == "__main__":
    sys.exit(main())
