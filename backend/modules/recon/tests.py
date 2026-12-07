"""Offline unit tests for the recon modules. No network, no API key needed.

    cd backend && python3 -m unittest modules.recon.tests -v
"""
import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

import httpx

from ..intel import shodan_client
from . import _compat, orchestrator, subdork, wrapper

HOST_JSON = {
    "ip_str": "203.0.113.10", "org": "Example Org", "isp": "Example ISP", "asn": "AS64500",
    "os": "Linux", "tags": ["cloud"], "hostnames": ["www.example.com"], "domains": ["example.com"],
    "ports": [22, 443], "last_update": "2026-11-30T10:00:00.000000", "vulns": ["CVE-2021-41773"],
    "data": [
        {"port": 443, "transport": "tcp", "product": "Apache httpd", "version": "2.4.49",
         "data": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49\r\n", "timestamp": "2026-11-30T09:00:00",
         "_shodan": {"module": "https"},
         "vulns": {"CVE-2021-41773": {"cvss": 7.5, "summary": "Path traversal", "verified": False}}},
        {"port": 22, "transport": "tcp", "product": "OpenSSH", "version": "8.2",
         "data": "SSH-2.0-OpenSSH_8.2", "timestamp": "2026-11-30T09:05:00"},
    ],
}
SEARCH_JSON = {"total": 2, "matches": [
    {"ip_str": "203.0.113.10", "port": 443, "org": "Example Org", "hostnames": ["www.example.com"],
     "data": "HTTP/1.1 200 OK", "location": {"country_name": "Norway"}},
    {"ip_str": "198.51.100.7", "port": 80, "data": "HTTP/1.1 301"},
]}
IPS = {"www.example.com": ["203.0.113.10"], "api.example.com": ["203.0.113.10", "198.51.100.7"],
       "old.example.com": []}


def run(coro):
    return asyncio.run(coro)


def fake_scope(allowed):
    """Stand-in for backend require_in_scope: raises unless the host is allowed."""
    def require(scope, host=None, **_):
        if host not in allowed:
            raise PermissionError(f"{host} is not in scope")
    return mock.patch.multiple(_compat, require_in_scope=require, get_current_scope=lambda: "test")


class ShodanBase(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.responses = []   # consumed in order; the last one repeats
        def handler(request):
            self.requests.append(request)
            status, body = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
            return httpx.Response(status, json=body)
        for p in (mock.patch.object(shodan_client, "_transport", httpx.MockTransport(handler)),
                  mock.patch.dict(os.environ, {"SHODAN_API_KEY": "SECRETKEY"}),
                  mock.patch.object(shodan_client, "BACKOFF_429", 0),
                  fake_scope({"example.com", "203.0.113.10"})):
            p.start()
            self.addCleanup(p.stop)


class ShodanClientTests(ShodanBase):
    def test_host_parses(self):
        self.responses = [(200, HOST_JSON)]
        h = run(shodan_client.host("203.0.113.10"))
        req = self.requests[0]
        self.assertEqual(req.url.path, "/shodan/host/203.0.113.10")
        self.assertEqual(req.url.host, "api.shodan.io")
        self.assertEqual(req.url.params["key"], "SECRETKEY")
        self.assertEqual(h["ip"], "203.0.113.10")
        self.assertEqual(h["ports"], [22, 443])
        self.assertEqual(h["hostnames"], ["www.example.com"])
        self.assertEqual(h["vulns"], ["CVE-2021-41773"])
        self.assertEqual(h["vuln_details"]["CVE-2021-41773"]["cvss"], 7.5)
        self.assertEqual(h["vuln_details"]["CVE-2021-41773"]["ports"], [443])
        self.assertEqual((h["org"], h["os"], h["tags"]), ("Example Org", "Linux", ["cloud"]))
        self.assertEqual(h["last_update"], "2026-11-30T10:00:00.000000")
        self.assertEqual([s["port"] for s in h["services"]], [443, 22])
        self.assertEqual(h["services"][1]["banner"], "SSH-2.0-OpenSSH_8.2")

    def test_search_parses_and_flags_scope(self):
        self.responses = [(200, SEARCH_JSON)]
        r = run(shodan_client.search("hostname:example.com", page=2))
        req = self.requests[0]
        self.assertEqual(req.url.path, "/shodan/host/search")
        self.assertEqual(req.url.params["query"], "hostname:example.com")
        self.assertEqual(req.url.params["page"], "2")
        self.assertEqual((r["total"], r["page"]), (2, 2))
        self.assertEqual([(m["ip"], m["port"], m["in_scope"]) for m in r["matches"]],
                         [("203.0.113.10", 443, True), ("198.51.100.7", 80, False)])
        self.assertEqual(r["matches"][0]["country"], "Norway")

    def test_dns_ports_info_paths(self):
        self.responses = [(200, {"a.example.com": "203.0.113.10"})]
        run(shodan_client.dns_resolve(["a.example.com", "b.example.com"]))
        self.assertEqual(self.requests[-1].url.path, "/dns/resolve")
        self.assertEqual(self.requests[-1].url.params["hostnames"], "a.example.com,b.example.com")
        self.responses = [(200, {"203.0.113.10": ["a.example.com"]})]
        run(shodan_client.dns_reverse(["203.0.113.10"]))
        self.assertEqual(self.requests[-1].url.path, "/dns/reverse")
        self.assertEqual(self.requests[-1].url.params["ips"], "203.0.113.10")
        self.responses = [(200, [22, 80, 443])]
        self.assertEqual(run(shodan_client.ports()), [22, 80, 443])
        self.assertEqual(self.requests[-1].url.path, "/shodan/ports")
        self.responses = [(200, {"plan": "dev", "query_credits": 100})]
        self.assertEqual(run(shodan_client.api_info())["plan"], "dev")
        self.assertEqual(self.requests[-1].url.path, "/api-info")

    def test_missing_key(self):
        with mock.patch.dict(os.environ, {"SHODAN_API_KEY": ""}):
            for call in (lambda: shodan_client.host("203.0.113.10"), lambda: shodan_client.search("x"),
                         lambda: shodan_client.dns_resolve(["a"]), lambda: shodan_client.dns_reverse([]),
                         shodan_client.ports, shodan_client.api_info):
                with self.assertRaises(shodan_client.ShodanUnavailable) as cm:
                    run(call())
                self.assertEqual(str(cm.exception), "set SHODAN_API_KEY")
        self.assertEqual(self.requests, [])

    def test_error_is_readable_and_hides_key(self):
        self.responses = [(401, {"error": "Invalid API key SECRETKEY"})]
        with self.assertRaises(shodan_client.ShodanError) as cm:
            run(shodan_client.api_info())
        self.assertEqual(cm.exception.status, 401)
        self.assertEqual(str(cm.exception), "Shodan HTTP 401: Invalid API key ***")

    def test_429_retries_then_succeeds(self):
        self.responses = [(429, {"error": "rate"}), (429, {"error": "rate"}), (200, [80])]
        self.assertEqual(run(shodan_client.ports()), [80])
        self.assertEqual(len(self.requests), 3)

    def test_429_gives_up_after_two_retries(self):
        self.responses = [(429, {"error": "Rate limit reached"})]
        with self.assertRaises(shodan_client.ShodanError) as cm:
            run(shodan_client.ports())
        self.assertEqual(cm.exception.status, 429)
        self.assertEqual(len(self.requests), 3)

    def test_scope_enforced_on_host_and_reverse(self):
        self.responses = [(200, HOST_JSON)]
        with self.assertRaises(_compat.OutOfScope):
            run(shodan_client.host("198.51.100.7"))
        with self.assertRaises(_compat.OutOfScope):
            run(shodan_client.dns_reverse(["203.0.113.10", "198.51.100.7"]))
        with self.assertRaises(ValueError):
            run(shodan_client.host("203.0.113.10/../../api-info"))
        self.assertEqual(self.requests, [])


class SubdorkBase(unittest.TestCase):
    def setUp(self):
        canned = {
            "crtsh": lambda d, t: {"www.example.com", "*.api.example.com", "example.com", "evil.org"},
            "otx": lambda d, t: {"API.example.com.", "old.example.com"},
            "wayback": lambda d, t: (_ for _ in ()).throw(RuntimeError("HTTP 503")),
        }
        for p in (mock.patch.dict(subdork.SOURCES, canned, clear=True),
                  mock.patch.object(subdork, "resolve", lambda h: IPS.get(h, [])),
                  mock.patch.object(subdork, "log", lambda *a: None),
                  fake_scope({"example.com", "203.0.113.10"})):
            p.start()
            self.addCleanup(p.stop)


class WrapperTests(SubdorkBase):
    def test_enumerate_structure(self):
        r = run(wrapper.enumerate_subdomains("https://www.Example.com/path"))
        self.assertEqual(r["domain"], "example.com")
        rows = {s["host"]: s for s in r["subdomains"]}
        self.assertEqual(sorted(rows), ["api.example.com", "old.example.com", "www.example.com"])
        self.assertEqual(rows["api.example.com"]["sources"], ["crtsh", "otx"])
        self.assertEqual(rows["api.example.com"]["ips"], ["203.0.113.10", "198.51.100.7"])
        self.assertEqual(rows["api.example.com"]["ip_details"],
                         [{"ip": "203.0.113.10", "in_scope": True},
                          {"ip": "198.51.100.7", "in_scope": False}])
        self.assertEqual(rows["old.example.com"]["ips"], [])
        self.assertEqual(rows["www.example.com"]["sources"], ["crtsh"])
        self.assertEqual(r["out_of_scope_ips"], ["198.51.100.7"])
        for s in r["subdomains"]:
            self.assertLessEqual({"host", "ips", "sources"}, set(s))

    def test_sources_filter_and_no_resolve(self):
        r = run(wrapper.enumerate_subdomains("example.com", sources=["otx"], resolve=False))
        self.assertEqual([s["host"] for s in r["subdomains"]], ["api.example.com", "old.example.com"])
        self.assertTrue(all(s["ips"] == [] for s in r["subdomains"]))
        with self.assertRaises(ValueError):
            run(wrapper.enumerate_subdomains("example.com", sources=["nope"]))

    def test_brute_adds_hits_and_drops_wildcard(self):
        table = dict(IPS, **{"vpn.example.com": ["203.0.113.10"], "mail.example.com": ["192.0.2.99"]})
        with mock.patch.object(subdork, "resolve", lambda h: table.get(h, [])), \
             mock.patch.object(subdork, "wildcard_ips", lambda d: {"192.0.2.99"}):
            r = run(wrapper.enumerate_subdomains("example.com", brute=True))
        rows = {s["host"]: s for s in r["subdomains"]}
        self.assertEqual(rows["vpn.example.com"]["sources"], ["brute"])
        self.assertEqual(rows["www.example.com"]["sources"], ["brute", "crtsh"])
        self.assertNotIn("mail.example.com", rows)
        self.assertEqual(r["wildcard_ips"], ["192.0.2.99"])

    def test_out_of_scope_domain_raises(self):
        called = []
        with mock.patch.dict(subdork.SOURCES, {"crtsh": lambda d, t: called.append(d) or set()}, clear=True):
            with self.assertRaises(_compat.OutOfScope):
                run(wrapper.enumerate_subdomains("not-ours.org"))
        self.assertEqual(called, [])   # nothing queried before the scope check

    def test_invalid_domain(self):
        with self.assertRaises(ValueError):
            run(wrapper.enumerate_subdomains("not a domain"))

    def test_dorks(self):
        d = run(wrapper.build_dorks_for("example.com", "google", ["mapper"], ["inurl:backup"]))
        self.assertEqual([(x["engine"], x["category"]) for x in d], [("Google", "mapper"), ("Google", "egen")])
        self.assertEqual(d[0]["query"], 'site:example.com intitle:"index of"')
        self.assertTrue(d[0]["url"].startswith("https://www.google.com/search?q=site%3Aexample.com"))
        self.assertEqual(len(run(wrapper.build_dorks_for("example.com"))), 18)
        with self.assertRaises(ValueError):
            run(wrapper.build_dorks_for("example.com", "yahoo"))
        with self.assertRaises(ValueError):
            run(wrapper.build_dorks_for("example.com", "bing", ["nope"]))
        with self.assertRaises(_compat.OutOfScope):
            run(wrapper.build_dorks_for("not-ours.org"))


class OrchestratorTests(SubdorkBase, ShodanBase):
    def setUp(self):
        ShodanBase.setUp(self)
        SubdorkBase.setUp(self)
        p = mock.patch.object(orchestrator, "SHODAN_DELAY", 0)
        p.start()
        self.addCleanup(p.stop)
        self.responses = [(200, HOST_JSON)]

    def test_inproc_findings(self):
        findings = run(orchestrator.run_recon_inproc("example.com"))
        for f in findings:
            self.assertEqual(set(f), {"source", "target", "title", "severity", "evidence"})
            self.assertIn(f["severity"], ("info", "low", "medium", "high"))
            self.assertIn(f["source"], ("shodan", "subdork"))
        high = [f for f in findings if f["severity"] == "high"]
        self.assertEqual([(f["source"], f["target"], f["evidence"]["cve"]) for f in high],
                         [("shodan", "203.0.113.10", "CVE-2021-41773")])
        low = sorted(f["title"] for f in findings if f["severity"] == "low")
        self.assertEqual(low, ["Open port 22/tcp (OpenSSH 8.2)", "Open port 443/tcp (Apache httpd 2.4.49)"])
        subs = [f["target"] for f in findings if f["title"] == "Subdomain discovered"]
        self.assertEqual(sorted(subs), ["api.example.com", "old.example.com", "www.example.com"])
        # one lookup for the shared in-scope IP, none for the out-of-scope one
        self.assertEqual([r.url.path for r in self.requests], ["/shodan/host/203.0.113.10"])

    def test_report_stages(self):
        rep = run(orchestrator.run_recon_report_inproc("example.com"))
        self.assertEqual([s["name"] for s in rep["stages"]], ["subdomains", "shodan"])
        self.assertTrue(all(isinstance(s["duration"], float) for s in rep["stages"]))
        sh = rep["stages"][1]["results"]
        self.assertEqual(sh["status"], "ok")
        self.assertEqual(sh["skipped_out_of_scope"], ["198.51.100.7"])
        self.assertNotIn("delivery", rep)

    def test_shodan_skipped_without_key_or_flag(self):
        rep = run(orchestrator.run_recon_report_inproc("example.com", use_shodan=False))
        self.assertEqual(rep["stages"][1]["results"]["status"], "skipped")
        with mock.patch.dict(os.environ, {"SHODAN_API_KEY": ""}):
            rep = run(orchestrator.run_recon_report_inproc("example.com"))
        self.assertEqual(rep["stages"][1]["results"]["reason"], "set SHODAN_API_KEY")
        self.assertEqual(self.requests, [])
        self.assertTrue(all(f["source"] == "subdork" for f in rep["findings"]))

    def test_shodan_404_is_no_data_and_401_fails_stage(self):
        self.responses = [(404, {"error": "No information available for that IP."})]
        sh = run(orchestrator.run_recon_report_inproc("example.com"))["stages"][1]["results"]
        self.assertEqual((sh["status"], sh["no_data"], sh["errors"]), ("ok", ["203.0.113.10"], {}))
        self.responses = [(401, {"error": "Invalid API key"})]
        sh = run(orchestrator.run_recon_report_inproc("example.com"))["stages"][1]["results"]
        self.assertEqual(sh["status"], "failed")
        self.assertIn("203.0.113.10", sh["errors"])

    def test_out_of_scope_domain_raises(self):
        with self.assertRaises(_compat.OutOfScope):
            run(orchestrator.run_recon_inproc("not-ours.org"))

    def _push(self, status):
        posted = []
        def handler(request):
            posted.append((str(request.url), json.loads(request.content)))
            return httpx.Response(status, json={})
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "reports", "pending_findings.jsonl")
        with mock.patch.object(orchestrator, "_reports_transport", httpx.MockTransport(handler)), \
             mock.patch.dict(os.environ, {"RECON_PENDING_FINDINGS": path, "PORT": "8900"}):
            rep = run(orchestrator.run_recon("example.com"))
        return rep, posted, path

    def test_push_to_reports(self):
        rep, posted, path = self._push(200)
        self.assertEqual(len(posted), len(rep["findings"]))
        self.assertEqual(posted[0][0], "http://127.0.0.1:8900/api/reports/finding")
        wire, orig = posted[0][1], rep["findings"][0]
        self.assertEqual({k: wire[k] for k in ("source", "target", "title", "severity")},
                         {k: orig[k] for k in ("source", "target", "title", "severity")})
        self.assertEqual(json.loads(wire["evidence"]), orig["evidence"])   # string on the wire
        self.assertTrue(wire["detected_at"])
        self.assertEqual((rep["delivery"]["pushed"], rep["delivery"]["cached"]), (len(posted), 0))
        self.assertFalse(os.path.exists(path))

    def test_404_caches_findings(self):
        rep, posted, path = self._push(404)
        self.assertEqual(len(posted), 1)   # stops asking after the first 404
        with open(path, encoding="utf-8") as fh:
            lines = [json.loads(line) for line in fh]
        self.assertEqual(len(lines), len(rep["findings"]))
        self.assertEqual(lines[0]["title"], rep["findings"][0]["title"])
        self.assertEqual(lines[0]["domain"], "example.com")
        self.assertIsInstance(lines[0]["evidence"], str)
        self.assertEqual((rep["delivery"]["pushed"], rep["delivery"]["cached"]), (0, len(lines)))


class CompatTests(unittest.TestCase):
    def test_fallback_job_runner(self):
        async def go():
            async def work():
                return 42
            with mock.patch.object(_compat, "_backend_module", lambda *a: None):
                job_id = await _compat.submit_job(work(), name="t", kind="test")
            await _compat._fallback_jobs[job_id]["task"]
            return _compat.fallback_job(job_id)
        job = run(go())
        self.assertEqual((job["status"], job["result"]), ("done", 42))


try:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
except ImportError:
    FastAPI = None


@unittest.skipIf(FastAPI is None, "fastapi not installed")
class RouteTests(SubdorkBase, ShodanBase):
    def setUp(self):
        ShodanBase.setUp(self)
        SubdorkBase.setUp(self)
        from routes import recon
        app = FastAPI()
        app.include_router(recon.router)
        self.client = TestClient(app)
        self.responses = [(200, HOST_JSON)]

    def test_out_of_scope_is_403(self):
        for path, body in (("/api/recon/subdomains", {"domain": "not-ours.org"}),
                           ("/api/recon/full", {"domain": "not-ours.org"}),
                           ("/api/recon/dorks", {"domain": "not-ours.org"}),
                           ("/api/recon/shodan/host", {"ip": "198.51.100.7"})):
            r = self.client.post(path, json=body)
            self.assertEqual(r.status_code, 403, path)
            self.assertEqual(r.json()["error"], "out_of_scope")
            self.assertIn("detail", r.json())

    def test_happy_paths(self):
        r = self.client.post("/api/recon/shodan/host", json={"ip": "203.0.113.10"})
        self.assertEqual((r.status_code, r.json()["ports"]), (200, [22, 443]))
        r = self.client.post("/api/recon/dorks", json={"domain": "example.com", "engine": "bing"})
        self.assertEqual((r.status_code, len(r.json())), (200, 9))
        with mock.patch.object(_compat, "_backend_module", lambda *a: None):
            r = self.client.post("/api/recon/subdomains", json={"domain": "example.com"})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["job_id"])


if __name__ == "__main__":
    unittest.main()
