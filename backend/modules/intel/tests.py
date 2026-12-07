"""Tests for the version scanner, CVE lookup and CVSS grading.

Run from backend/:  python3 -m unittest modules.intel.tests -v
No network: every HTTP call goes through an httpx.MockTransport.
"""
import asyncio
import json
import os
import tempfile
import time
import unittest
from unittest import mock

import httpx

from ..recon import _compat
from . import cve_db, cvss, version_scanner

TARGET = "http://target.test"

HOME_HTML = """<!DOCTYPE html><html><head>
<meta content="WordPress 6.4.2" name="generator">
<link rel="stylesheet" href="https://cdn.example/bootstrap/4.5.0/css/bootstrap.min.css">
<script src="/wp-includes/js/jquery/jquery-3.6.0.min.js"></script>
<script src="https://unpkg.com/react@18.2.0/umd/react.production.min.js"></script>
<script src="https://unpkg.com/react-dom@18.2.0/umd/react-dom.production.min.js"></script>
<script src="/static/jquery-ui-1.12.1.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/vue@2.6.14/dist/vue.min.js"></script>
<script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/moment.js/2.29.1/moment.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/lodash@4.17.20/lodash.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/2.9.4/Chart.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/d3/7.8.5/d3.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/three@0.150.0/build/three.min.js"></script>
</head><body><!-- Drupal 10.0.1 --><p>hello</p></body></html>"""

FAVICON_BYTES = b"\x00\x00\x01\x00recon-suite-test-favicon" * 9
FAVICON_HASH = version_scanner.favicon_hash(FAVICON_BYTES)

HOME_HEADERS = {
    "Server": "Apache/2.4.1 (Unix) OpenSSL/1.0.1e PHP/5.4.3",
    "X-Powered-By": "PHP/5.4.3",
    "X-AspNet-Version": "4.0.30319",
    "X-Generator": "Drupal 10 (https://www.drupal.org)",
    "Via": "1.1 varnish (Varnish/6.0)",
    "Content-Type": "text/html; charset=utf-8",
}

PAGES = {
    "/": (200, HOME_HEADERS, HOME_HTML),
    "/phpinfo.php": (200, {}, "<h1 class=\"p\">PHP Version 5.4.3</h1>"),
    "/robots.txt": (200, {}, "User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n"),
    "/package.json": (200, {}, json.dumps({
        "name": "shop-frontend", "version": "1.4.0",
        "dependencies": {"express": "4.17.1", "lodash": "^4.17.0"}, "engines": {"node": ">=18"}})),
    "/api/version": (200, {}, json.dumps({"name": "grafana", "version": "8.2.0"})),
    "/version.json": (200, {}, "<html>soft 404</html>"),
    "/.well-known/security.txt": (200, {}, "Contact: mailto:sec@target.test\nExpires: 2027-01-01T00:00:00z\n"),
    "/favicon.ico": (200, {"Content-Type": "image/x-icon"}, FAVICON_BYTES),
}


def run(coro):
    return asyncio.run(coro)


def site(pages, seen=None):
    def handler(request):
        if seen is not None:
            seen.append(str(request.url))
        status, headers, body = pages.get(request.url.path, (404, {"Server": "nginx/1.18.0"}, "not found"))
        content = body if isinstance(body, bytes) else body.encode()
        return httpx.Response(status, headers=headers, content=content)
    return httpx.MockTransport(handler)


class ScopedCase(unittest.TestCase):
    """Loads a scope covering TARGET into whichever scope module the backend uses."""

    prefixes = [TARGET]

    def setUp(self):
        mod = _compat._scope_module()
        previous = mod.get_current_scope()
        self.addCleanup(mod.set_current_scope, previous)
        mod.set_current_scope(mod.Scope(owner="tests", hosts=["target.test"],
                                        url_prefixes=list(self.prefixes)))

    def use_site(self, pages, seen=None):
        patcher = mock.patch.object(version_scanner, "_transport", site(pages, seen))
        patcher.start()
        self.addCleanup(patcher.stop)

    def with_favicon(self, digest, entry):
        table = json.loads(json.dumps(version_scanner.load_fingerprints()))
        table["favicon"][str(digest)] = entry
        patcher = mock.patch.object(version_scanner, "load_fingerprints", lambda: table)
        patcher.start()
        self.addCleanup(patcher.stop)


def by_product(result):
    return {d["product"]: d for d in result["detections"]}


# ---------------------------------------------------------------------------
class MurmurTests(unittest.TestCase):
    def test_reference_vectors(self):
        self.assertEqual(version_scanner.murmur3_32(b""), 0)
        self.assertEqual(version_scanner.murmur3_32(b"", 1), 0x514E28B7)
        self.assertEqual(version_scanner.murmur3_32(b"hello"), 613153351)
        self.assertEqual(version_scanner.murmur3_32(b"Hello, world!") & 0xFFFFFFFF, 0xC0363E43)
        self.assertEqual(
            version_scanner.murmur3_32(b"The quick brown fox jumps over the lazy dog", 0x9747B28C) & 0xFFFFFFFF,
            0x2FA826CD)

    def test_result_is_signed_32_bit(self):
        for data in (b"a", b"ab", b"abc", b"abcd", b"abcde", bytes(range(256))):
            value = version_scanner.murmur3_32(data)
            self.assertTrue(-2**31 <= value < 2**31)


class FingerprintTableTests(unittest.TestCase):
    def test_table_is_well_formed(self):
        table = version_scanner.load_fingerprints()
        for section in ("headers", "generator", "body", "paths", "robots", "libraries"):
            for entry in table[section]:
                self.assertTrue(entry["product"] and entry["vendor"], entry)
                self.assertTrue(entry["cpe"].startswith("cpe:2.3:a:"), entry)
        for digest in table["favicon"]:
            int(digest)
        self.assertGreaterEqual(len(version_scanner.known_products()), 40)

    def test_required_products_are_covered(self):
        wanted = """apache nginx iis caddy lighttpd tomcat jetty express php python django flask node
                    perl ruby rails asp.net wordpress joomla drupal magento prestashop typo3 jenkins
                    gitlab grafana kibana elasticsearch jquery react vue angular bootstrap moment
                    lodash d3 chart.js three.js""".split()
        known = set(version_scanner.known_products())
        self.assertEqual([p for p in wanted if p not in known], [])


class DetectorTests(unittest.TestCase):
    def test_server_header_yields_every_component(self):
        found = {d["product"]: d for d in version_scanner.detect_headers(
            {"Server": "Apache/2.4.1 (Unix) OpenSSL/1.0.1e PHP/5.4.3"})}
        self.assertEqual(found["apache"]["version"], "2.4.1")
        self.assertEqual(found["apache"]["cpe"], "cpe:2.3:a:apache:http_server:2.4.1")
        self.assertEqual(found["apache"]["confidence"], "high")
        self.assertEqual(found["openssl"]["version"], "1.0.1e")
        self.assertEqual(found["php"]["version"], "5.4.3")

    def test_header_variants(self):
        cases = [
            ({"Server": "nginx/1.18.0 (Ubuntu)"}, "nginx", "1.18.0"),
            ({"Server": "Microsoft-IIS/10.0"}, "iis", "10.0"),
            ({"Server": "Apache-Coyote/1.1"}, "tomcat", None),
            ({"Server": "Jetty(9.4.31.v20200723)"}, "jetty", "9.4.31"),
            ({"Server": "SimpleHTTP/0.6 Python/3.11.4"}, "python", "3.11.4"),
            ({"Server": "Werkzeug/2.3.7 Python/3.11.4"}, "werkzeug", "2.3.7"),
            ({"Server": "lighttpd/1.4.59"}, "lighttpd", "1.4.59"),
            ({"Server": "Caddy"}, "caddy", None),
            ({"X-Powered-By": "Express"}, "express", None),
            ({"X-Powered-By": "ASP.NET"}, "asp.net", None),
            ({"x-aspnetmvc-version": "5.2"}, "asp.net-mvc", "5.2"),
            ({"X-Drupal-Cache": "HIT"}, "drupal", None),
            ({"X-Jenkins": "2.401.3"}, "jenkins", "2.401.3"),
            ({"Via": "1.1 varnish (Varnish/6.0)"}, "varnish", "6.0"),
        ]
        for headers, product, version in cases:
            found = {d["product"]: d for d in version_scanner.detect_headers(headers)}
            self.assertIn(product, found, headers)
            self.assertEqual(found[product]["version"], version, headers)

    def test_apache_is_not_reported_for_tomcat_banner(self):
        products = [d["product"] for d in version_scanner.detect_headers({"Server": "Apache Tomcat/9.0.30"})]
        self.assertEqual(products, ["tomcat"])

    def test_body_generator_and_comments(self):
        html = ('<meta name="generator" content="Joomla! - Open Source Content Management">'
                "<!-- powered by WordPress 6.4.2 --><!-- Drupal 10.0.1 -->")
        found = {d["product"]: d for d in version_scanner.detect_body(html)}
        self.assertIsNone(found["joomla"]["version"])
        self.assertEqual(found["wordpress"]["version"], "6.4.2")
        self.assertEqual(found["drupal"]["version"], "10.0.1")
        self.assertEqual(found["drupal"]["source"], "body")

    def test_libraries_from_asset_paths(self):
        found = {}
        for det in version_scanner.detect_libraries(HOME_HTML):
            found.setdefault(det["product"], det["version"])
        self.assertEqual(found, {
            "bootstrap": "4.5.0", "jquery": "3.6.0", "react": "18.2.0", "jquery-ui": "1.12.1",
            "vue": "2.6.14", "angularjs": "1.8.2", "moment": "2.29.1", "lodash": "4.17.20",
            "chart.js": "2.9.4", "d3": "7.8.5", "three.js": "0.150.0"})

    def test_libraries_ignore_lookalikes(self):
        html = ('<script src="/js/bootstrap-datepicker/1.9.0/x.js"></script>'
                '<script src="/js/vue-router@3.5.1.js"></script>'
                '<script src="/js/jquery-migrate-3.3.2.min.js"></script>'
                "<p>jquery-1.2.3 mentioned in text only</p>")
        self.assertEqual(version_scanner.detect_libraries(html), [])

    def test_manifest_keeps_pins_and_drops_ranges(self):
        found = {d["product"]: d for d in version_scanner.detect_manifest("/package.json", PAGES["/package.json"][2])}
        self.assertEqual(found["shop-frontend"]["version"], "1.4.0")
        self.assertIsNone(found["shop-frontend"]["cpe"])
        self.assertEqual(found["express"]["version"], "4.17.1")
        self.assertIsNone(found["lodash"]["version"])
        self.assertEqual(found["lodash"]["confidence"], "low")
        self.assertIsNone(found["node"]["version"])

    def test_dedup(self):
        mk = lambda version, conf, src: {"vendor": "drupal", "product": "drupal", "version": version,  # noqa: E731
                                         "confidence": conf, "source": src}
        out = version_scanner.dedup([mk(None, "medium", "header"), mk("10", "high", "header"),
                                     mk("10.0.1", "medium", "body"), mk("10.0.1", "high", "path")])
        self.assertEqual([(d["version"], d["source"]) for d in out], [("10.0.1", "path")])


class ScanTests(ScopedCase):
    def test_full_scan_against_canned_site(self):
        self.use_site(PAGES)
        self.with_favicon(FAVICON_HASH, {"product": "jenkins", "vendor": "jenkins",
                                         "cpe": "cpe:2.3:a:jenkins:jenkins:{version}"})
        result = run(version_scanner.scan_versions(TARGET + "/"))
        found = by_product(result)
        self.assertEqual(result["status"], 200)
        self.assertEqual(found["apache"]["version"], "2.4.1")
        self.assertEqual(found["apache"]["source"], "header")
        self.assertEqual(found["apache"]["vendor"], "apache")
        self.assertEqual(found["php"]["version"], "5.4.3")
        self.assertEqual(found["asp.net"]["version"], "4.0.30319")
        self.assertEqual(found["wordpress"]["version"], "6.4.2")
        self.assertEqual(found["wordpress"]["source"], "body")
        self.assertEqual(found["drupal"]["version"], "10.0.1")        # "10" from X-Generator folded in
        self.assertEqual(found["jquery"]["source"], "library")
        self.assertEqual(found["grafana"]["version"], "8.2.0")        # /api/version
        self.assertEqual(found["grafana"]["source"], "path")
        self.assertEqual(found["express"]["version"], "4.17.1")       # /package.json pin
        self.assertEqual(found["nginx"]["version"], "1.18.0")         # Server header on the 404s
        self.assertEqual(found["jenkins"]["source"], "favicon")
        self.assertIn(str(FAVICON_HASH), found["jenkins"]["evidence"])
        self.assertEqual(result["extras"]["favicon_hash"], FAVICON_HASH)
        self.assertEqual(result["extras"]["security_txt"]["contact"], ["mailto:sec@target.test"])
        keys = [(d["vendor"], d["product"], d["version"]) for d in result["detections"]]
        self.assertEqual(len(keys), len(set(keys)))
        for det in result["detections"]:
            self.assertIn(det["source"], ("header", "body", "favicon", "library", "path"))
            self.assertIn(det["confidence"], ("high", "medium", "low"))

    def test_unknown_favicon_is_not_a_detection(self):
        self.use_site(PAGES)
        result = run(version_scanner.scan_versions(TARGET + "/"))
        self.assertNotIn("favicon", [d["source"] for d in result["detections"]])
        self.assertEqual(result["extras"]["favicon_hash"], FAVICON_HASH)

    def test_out_of_scope_url_is_refused_before_any_request(self):
        seen = []
        self.use_site(PAGES, seen)
        with self.assertRaises(_compat.OutOfScope):
            run(version_scanner.scan_versions("http://elsewhere.test/"))
        self.assertEqual(seen, [])

    def test_non_http_url_rejected(self):
        with self.assertRaises(ValueError):
            run(version_scanner.scan_versions("ftp://target.test/"))

    def test_out_of_scope_redirect_not_followed(self):
        seen = []
        self.use_site({"/": (302, {"Location": "http://elsewhere.test/login", "Server": "nginx/1.20.0"}, "")}, seen)
        result = run(version_scanner.scan_versions(TARGET + "/"))
        self.assertFalse([u for u in seen if "elsewhere" in u])
        self.assertEqual(by_product(result)["nginx"]["version"], "1.20.0")
        self.assertTrue(any("not followed" in e["error"] for e in result["errors"]))

    def test_in_scope_redirect_followed(self):
        self.use_site({"/": (301, {"Location": "/home"}, ""),
                       "/home": (200, {"Server": "Apache/2.4.58"}, "<html></html>")})
        result = run(version_scanner.scan_versions(TARGET + "/"))
        self.assertEqual(result["final_url"], TARGET + "/home")
        self.assertEqual(by_product(result)["apache"]["version"], "2.4.58")

    def test_unreachable_target_reports_errors(self):
        def boom(request):
            raise httpx.ConnectError("refused")
        with mock.patch.object(version_scanner, "_transport", httpx.MockTransport(boom)):
            result = run(version_scanner.scan_versions(TARGET + "/"))
        self.assertEqual(result["detections"], [])
        self.assertIsNone(result["status"])
        self.assertTrue(result["errors"])


class NarrowScopeTests(ScopedCase):
    prefixes = [TARGET + "/app/"]

    def test_probes_outside_the_prefix_are_skipped(self):
        seen = []
        self.use_site({"/app/": (200, {"Server": "nginx/1.25.3"}, "<html></html>")}, seen)
        result = run(version_scanner.scan_versions(TARGET + "/app/"))
        self.assertEqual(seen, [TARGET + "/app/"])
        self.assertIn(TARGET + "/robots.txt", result["skipped"])
        self.assertEqual(by_product(result)["nginx"]["version"], "1.25.3")


# ---------------------------------------------------------------------------
class CvssTests(unittest.TestCase):
    def test_severity_buckets(self):
        cases = [(None, "none"), (0, "none"), (0.0, "none"), (0.1, "low"), (3.9, "low"),
                 (4.0, "medium"), (6.9, "medium"), (7.0, "high"), (8.9, "high"),
                 (9.0, "critical"), (10.0, "critical"), ("7.5", "high"), ("n/a", "none"), (11, "critical")]
        for score, expected in cases:
            self.assertEqual(cvss.severity_from_score(score), expected, score)

    def test_grade_letters(self):
        cases = [(None, "A"), (0.0, "A"), (3.9, "A"), (4.0, "B"), (4.9, "B"), (5.0, "C"), (6.9, "C"),
                 (7.0, "D"), (7.9, "D"), (8.0, "E"), (8.9, "E"), (9.0, "F"), (10.0, "F")]
        for score, expected in cases:
            self.assertEqual(cvss.grade_letter(score), expected, score)

    def test_report_severity(self):
        self.assertEqual(cvss.report_severity(None), "info")
        self.assertEqual(cvss.report_severity(9.8), "critical")

    def test_aggregate(self):
        agg = cvss.aggregate_grade([9.8, 7.5, 6.1, 6.1, 2.0, None])
        self.assertEqual(agg["grade"], "F")
        self.assertEqual(agg["worst"], 9.8)
        self.assertEqual(agg["average"], 6.3)
        self.assertEqual(agg["count"], 5)
        self.assertEqual(agg["unscored"], 1)
        self.assertEqual(agg["by_severity"], {"none": 0, "low": 1, "medium": 2, "high": 1, "critical": 1})

    def test_aggregate_empty(self):
        agg = cvss.aggregate_grade([])
        self.assertEqual((agg["grade"], agg["worst"], agg["average"], agg["count"]), ("A", None, None, 0))

    def test_vector_scores(self):
        cases = [("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
                 ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
                 ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
                 ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
                 ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)]
        for vector, expected in cases:
            self.assertEqual(cvss.base_score_from_vector(vector), expected, vector)
        self.assertIsNone(cvss.base_score_from_vector("AV:N/AC:L/Au:N/C:P/I:P/A:P"))

    def test_fallback_index_scores_match_their_vectors(self):
        entries = cve_db.load_fallback()
        self.assertGreaterEqual(len(entries), 30)
        for entry in entries:
            metric = entry["cvss"]
            self.assertEqual(cvss.base_score_from_vector(metric["vectorString"]), metric["baseScore"], entry["id"])
            self.assertEqual(cvss.severity_from_score(metric["baseScore"]).upper(), metric["baseSeverity"])


# ---------------------------------------------------------------------------
def nvd_item(cve_id, score, severity, version="3.1", lang_first="es"):
    key = {"3.1": "cvssMetricV31", "3.0": "cvssMetricV30", "2.0": "cvssMetricV2"}[version]
    metric = {"type": "Primary", "cvssData": {"version": version, "baseScore": score,
                                              "vectorString": f"CVSS:{version}/AV:N"}}
    if version == "2.0":
        metric["baseSeverity"] = severity
    else:
        metric["cvssData"]["baseSeverity"] = severity
    return {"cve": {
        "id": cve_id, "published": "2021-09-16T15:15:07.330",
        "descriptions": [{"lang": lang_first, "value": "descripcion"}, {"lang": "en", "value": f"about {cve_id}"}],
        "metrics": {key: [{"type": "Secondary", "cvssData": {"version": version, "baseScore": 1.0}}, metric]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-918"}, {"lang": "en", "value": "NVD-CWE-Other"}]}],
        "references": [{"url": f"https://example.test/{cve_id}"}, {"url": f"https://example.test/{cve_id}"}],
    }}


NVD_PAYLOAD = {"totalResults": 3, "vulnerabilities": [
    nvd_item("CVE-2017-9798", 7.5, "HIGH", "3.0"),
    nvd_item("CVE-2021-40438", 9.0, "CRITICAL"),
    nvd_item("CVE-2012-0053", 4.3, "MEDIUM", "2.0"),
]}


class CveCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = mock.patch.dict(os.environ, {"RECON_NVD_CACHE_DIR": self.tmp.name})
        env.start()
        self.addCleanup(env.stop)
        for name in ("NVD_API_KEY", "NVD_RATE_LIMIT", "RECON_NVD_OFFLINE"):
            os.environ.pop(name, None)
        cve_db.reset_state()
        self.addCleanup(cve_db.reset_state)
        self.requests = []

    def use_nvd(self, *responses):
        """Serve the given responses in order (the last one repeats)."""
        queue = list(responses)

        def handler(request):
            self.requests.append(request)
            item = queue.pop(0) if len(queue) > 1 else queue[0]
            if isinstance(item, Exception):
                raise item
            status, payload = item
            return httpx.Response(status, json=payload)
        patcher = mock.patch.object(cve_db, "_transport", httpx.MockTransport(handler))
        patcher.start()
        self.addCleanup(patcher.stop)


class NvdLookupTests(CveCase):
    def test_lookup_parses_and_sorts(self):
        self.use_nvd((200, NVD_PAYLOAD))
        cves = run(cve_db.lookup_cves("apache", "apache", "2.4.1"))
        self.assertEqual([c["id"] for c in cves], ["CVE-2021-40438", "CVE-2017-9798", "CVE-2012-0053"])
        top = cves[0]
        self.assertEqual(top["description"], "about CVE-2021-40438")
        self.assertEqual(top["cvss"], {"version": "3.1", "baseScore": 9.0, "baseSeverity": "CRITICAL",
                                       "vectorString": "CVSS:3.1/AV:N"})
        self.assertEqual(top["published"], "2021-09-16T15:15:07.330")
        self.assertEqual(top["references"], ["https://example.test/CVE-2021-40438"])
        self.assertEqual(top["cwe"], ["CWE-918"])
        self.assertEqual(cves[2]["cvss"]["version"], "2.0")
        self.assertEqual(cves[2]["cvss"]["baseSeverity"], "MEDIUM")

    def test_request_shape(self):
        self.use_nvd((200, NVD_PAYLOAD))
        run(cve_db.lookup_cves("apache", "apache", "2.4.1"))
        request = self.requests[0]
        self.assertEqual(request.url.host, "services.nvd.nist.gov")
        self.assertEqual(request.url.path, "/rest/json/cves/2.0")
        # scanner name "apache" is translated to the CPE product http_server
        self.assertEqual(request.url.params["cpeName"], "cpe:2.3:a:apache:http_server:2.4.1:*:*:*:*:*:*:*")
        self.assertIn("cpeName=cpe%3A2.3%3Aa%3Aapache%3Ahttp_server%3A2.4.1", str(request.url))
        self.assertNotIn("apikey", request.headers)

    def test_api_key_header_and_limit(self):
        self.use_nvd((200, NVD_PAYLOAD))
        with mock.patch.dict(os.environ, {"NVD_API_KEY": "sekrit"}):
            self.assertEqual(cve_db.rate_limit(), 50)
            run(cve_db.lookup_cves("nginx", "nginx", "1.18.0"))
        self.assertEqual(self.requests[0].headers["apiKey"], "sekrit")
        self.assertEqual(cve_db.rate_limit(), 5)

    def test_no_version_uses_virtual_match_string(self):
        self.use_nvd((200, {"totalResults": 0, "vulnerabilities": []}))
        res = run(cve_db.lookup_cves_detailed("some thing", "ACME"))
        self.assertEqual(self.requests[0].url.params["virtualMatchString"], "cpe:2.3:a:acme:some_thing")
        self.assertNotIn("cpeName", self.requests[0].url.params)
        self.assertEqual((res["source"], res["cves"]), ("nvd", []))

    def test_busy_then_ok_retries_once(self):
        self.use_nvd((429, {}), (200, NVD_PAYLOAD))
        with mock.patch.object(cve_db, "BACKOFF_BUSY", 0):
            res = run(cve_db.lookup_cves_detailed("apache", "apache", "2.4.1"))
        self.assertEqual(res["source"], "nvd")
        self.assertEqual(len(self.requests), 2)


class CacheTests(CveCase):
    def test_write_then_read_skips_nvd(self):
        self.use_nvd((200, NVD_PAYLOAD))
        first = run(cve_db.lookup_cves_detailed("apache", "apache", "2.4.1"))
        path = os.path.join(self.tmp.name, "apache_http_server_2.4.1.json")
        self.assertTrue(os.path.exists(path))
        second = run(cve_db.lookup_cves_detailed("apache", "apache", "2.4.1"))
        self.assertEqual((first["source"], second["source"]), ("nvd", "cache"))
        self.assertEqual(second["cves"], first["cves"])
        self.assertEqual(second["total"], 3)
        self.assertEqual(len(self.requests), 1)

    def test_other_version_is_a_different_entry(self):
        self.use_nvd((200, NVD_PAYLOAD))
        run(cve_db.lookup_cves("apache", "apache", "2.4.1"))
        run(cve_db.lookup_cves("apache", "apache", "2.4.2"))
        self.assertEqual(len(self.requests), 2)

    def test_ttl_expiry_refetches(self):
        self.use_nvd((200, NVD_PAYLOAD))
        run(cve_db.lookup_cves("apache", "apache", "2.4.1"))
        almost = time.time() + cve_db.CACHE_TTL - 60
        with mock.patch.object(cve_db.time, "time", return_value=almost):
            self.assertEqual(run(cve_db.lookup_cves_detailed("apache", "apache", "2.4.1"))["source"], "cache")
        expired = time.time() + cve_db.CACHE_TTL + 60
        with mock.patch.object(cve_db.time, "time", return_value=expired):
            self.assertIsNone(cve_db.cache_read("apache", "http_server", "2.4.1"))
            self.assertEqual(run(cve_db.lookup_cves_detailed("apache", "apache", "2.4.1"))["source"], "nvd")
        self.assertEqual(len(self.requests), 2)

    def test_corrupt_cache_file_is_ignored(self):
        self.use_nvd((200, NVD_PAYLOAD))
        with open(os.path.join(self.tmp.name, "apache_http_server_2.4.1.json"), "w") as fh:
            fh.write("{not json")
        self.assertEqual(run(cve_db.lookup_cves_detailed("apache", "apache", "2.4.1"))["source"], "nvd")

    def test_cache_filename_is_sanitized(self):
        path = cve_db.cache_path("joomla", "joomla\\!", "../../etc/passwd")
        self.assertEqual(os.path.dirname(path), self.tmp.name)
        self.assertNotIn("/", os.path.basename(path))

    def test_cache_dir_falls_back_when_unwritable(self):
        with mock.patch.dict(os.environ, {"RECON_NVD_CACHE_DIR": "/proc/nope/nvd"}):
            self.assertNotEqual(cve_db.cache_dir(), "/proc/nope/nvd")
            self.assertTrue(os.path.isdir(cve_db.cache_dir()))


class FallbackTests(CveCase):
    def test_unreachable_nvd_falls_back_and_logs(self):
        self.use_nvd(httpx.ConnectError("proxy says no"))
        with self.assertLogs("recon_suite.cve_db", level="WARNING") as logs:
            res = run(cve_db.lookup_cves_detailed("apache", "apache", "2.4.1"))
        self.assertEqual(res["source"], "fallback")
        self.assertIn("unreachable", res["error"])
        self.assertTrue(any("NVD unreachable, using fallback" in line for line in logs.output))
        ids = [c["id"] for c in res["cves"]]
        self.assertEqual(ids, ["CVE-2017-7679", "CVE-2021-40438", "CVE-2017-9798"])
        self.assertNotIn("CVE-2021-41773", ids)                      # 2.4.49 only
        self.assertTrue(all(c["source"] == "fallback" for c in res["cves"]))
        self.assertEqual(os.listdir(self.tmp.name), [])              # fallback answers are not cached

    def test_cooldown_stops_hammering_after_a_network_failure(self):
        self.use_nvd(httpx.ConnectError("down"))
        with self.assertLogs("recon_suite.cve_db", level="WARNING"):
            run(cve_db.lookup_cves("apache", "apache", "2.4.1"))
            run(cve_db.lookup_cves("nginx", "nginx", "1.13.0"))
            run(cve_db.lookup_cves("php", "php", "7.2.1"))
        self.assertEqual(len(self.requests), 1)
        cve_db.reset_state()
        with self.assertLogs("recon_suite.cve_db", level="WARNING"):
            run(cve_db.lookup_cves("php", "php", "7.2.2"))
        self.assertEqual(len(self.requests), 2)

    def test_http_error_falls_back_without_cooldown(self):
        self.use_nvd((503, {}), (503, {}), (200, NVD_PAYLOAD))
        with mock.patch.object(cve_db, "BACKOFF_BUSY", 0), self.assertLogs("recon_suite.cve_db", level="WARNING"):
            res = run(cve_db.lookup_cves_detailed("jquery", "jquery", "1.12.4"))
        self.assertEqual(res["source"], "fallback")
        self.assertIn("HTTP 503", res["error"])
        self.assertEqual(len(res["cves"]), 4)
        self.assertEqual(run(cve_db.lookup_cves_detailed("jquery", "jquery", "1.12.4"))["source"], "nvd")

    def test_offline_switch(self):
        self.use_nvd((200, NVD_PAYLOAD))
        with mock.patch.dict(os.environ, {"RECON_NVD_OFFLINE": "1"}), \
                self.assertLogs("recon_suite.cve_db", level="WARNING"):
            res = run(cve_db.lookup_cves_detailed("log4j", "apache", "2.14.1"))
        self.assertEqual(self.requests, [])
        self.assertEqual([c["id"] for c in res["cves"]], ["CVE-2021-44228", "CVE-2021-45046"])

    def test_version_ranges(self):
        match = cve_db.version_in_ranges
        self.assertTrue(match("2.4.49", [{"ge": "2.4.49", "le": "2.4.49"}]))
        self.assertFalse(match("2.4.50", [{"ge": "2.4.49", "le": "2.4.49"}]))
        self.assertTrue(match("3.4", [{"lt": "3.4.1"}]))
        self.assertFalse(match("3.4.1", [{"lt": "3.4.1"}]))
        self.assertTrue(match("4.3.0", [{"lt": "3.4.1"}, {"ge": "4.0.0", "lt": "4.3.1"}]))
        self.assertFalse(match("3.10.0", [{"lt": "3.9"}]))            # numeric, not string, compare
        self.assertTrue(match("1.0.1e", [{"le": "1.0.1"}]))
        self.assertFalse(match("", [{"lt": "9"}]))
        self.assertFalse(match("garbage", [{"lt": "9"}]))

    def test_fallback_patched_versions_are_clean(self):
        for product, vendor, version in (("apache", "apache", "2.4.58"), ("jquery", "jquery", "3.7.1"),
                                         ("nginx", "nginx", "1.25.3"), ("wordpress", "wordpress", "6.4.2")):
            self.assertEqual(cve_db.fallback_lookup(*cve_db.resolve_cpe(product, vendor), version), [], product)

    def test_fallback_without_version_flags_entries(self):
        cves = cve_db.fallback_lookup("jquery", "jquery")
        self.assertEqual(len(cves), 4)
        self.assertTrue(all(c["version_unconfirmed"] for c in cves))


class RateLimiterTests(unittest.TestCase):
    def test_sliding_window(self):
        async def go():
            limiter = cve_db.RateLimiter(lambda: 2, 0.2)
            start = time.monotonic()
            stamps = []
            for _ in range(5):
                await limiter.acquire()
                stamps.append(time.monotonic() - start)
            return stamps
        stamps = run(go())
        self.assertLess(stamps[1], 0.1)
        self.assertGreaterEqual(stamps[2], 0.2)
        self.assertGreaterEqual(stamps[4], 0.4)


# ---------------------------------------------------------------------------
try:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from routes import versions as versions_route
except ImportError:  # run outside backend/, or without fastapi
    versions_route = None


@unittest.skipIf(versions_route is None, "routes.versions not importable (run from backend/)")
class RouteTests(ScopedCase, CveCase):
    def setUp(self):
        ScopedCase.setUp(self)
        CveCase.setUp(self)
        app = FastAPI()
        app.include_router(versions_route.router)
        self.client = TestClient(app)

    def test_run_scan_maps_cves_grades_and_builds_findings(self):
        self.use_site(PAGES)
        self.use_nvd(httpx.ConnectError("offline"))
        with self.assertLogs("recon_suite.cve_db", level="WARNING"):
            result = run(versions_route.run_scan(TARGET + "/", push=False))
        comps = {c["product"]: c for c in result["components"]}
        self.assertEqual(result["grade"]["grade"], "F")
        self.assertTrue(result["cve_fallback_used"])
        self.assertEqual(comps["apache"]["grade"]["grade"], "F")
        self.assertEqual(comps["apache"]["cve_source"], "fallback")
        self.assertEqual(comps["wordpress"]["cves"], [])
        self.assertEqual(comps["wordpress"]["grade"]["grade"], "A")
        self.assertEqual({c["id"] for c in comps["jquery"]["cves"]}, set())   # 3.6.0 is past every range
        self.assertEqual(comps["shop-frontend"]["cve_source"], "skipped")
        self.assertEqual(result["components"][0]["grade"]["worst"], result["grade"]["worst"])
        apache = [f for f in result["findings"] if "apache/apache:2.4.1" in f["target"]]
        self.assertEqual(apache[0]["target"], TARGET + "/ component:apache/apache:2.4.1")
        self.assertEqual({f["source"] for f in apache}, {"versions"})
        self.assertEqual(sorted(f["severity"] for f in apache), ["critical", "critical", "high", "info"])
        self.assertTrue(any(f["title"].startswith("CVE-2021-40438 in apache 2.4.1") for f in apache))
        json.dumps(result)

    def test_scan_route_enforces_scope(self):
        resp = self.client.post("/api/versions/scan", json={"url": "http://elsewhere.test/"})
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["error"], "out_of_scope")
        self.assertEqual(self.client.post("/api/versions/scan", json={"url": "target.test"}).status_code, 400)

    def test_lookup_route(self):
        self.use_nvd((200, NVD_PAYLOAD))
        resp = self.client.post("/api/versions/lookup",
                                json={"product": "apache", "vendor": "apache", "version": "2.4.1"})
        body = resp.json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual((body["source"], body["count"], body["grade"]["grade"]), ("nvd", 3, "F"))
        self.assertEqual(self.client.post("/api/versions/lookup", json={"product": " "}).status_code, 400)

    def test_fingerprints_route(self):
        body = self.client.get("/api/versions/fingerprints").json()
        self.assertGreaterEqual(body["product_count"], 40)
        self.assertIn("apache", body["products"])
        self.assertIn("headers", body["fingerprints"])
        self.assertGreaterEqual(body["fallback_cves"], 30)


if __name__ == "__main__":
    unittest.main()
