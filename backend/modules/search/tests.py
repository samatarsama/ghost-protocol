"""Unit tests for the read-only crawl / index / search module.

Run:  cd backend && python3 -m unittest modules.search.tests -v

No network: the crawler talks to an ``httpx.MockTransport`` that also records
every request, so the tests can assert on exactly what was (not) sent.
"""
from __future__ import annotations

import asyncio
import os
import tempfile
import time
import unittest
import zlib

import httpx

try:
    import scope as scope_mod
except ImportError:  # run from the recon_suite root
    from backend import scope as scope_mod

from . import crawler, indexer, overview, parser, robots, search, snapshots
from .store import Store, fts_query

HOST = "site.test"
BASE = f"http://{HOST}"


def make_scope(**kw):
    data = {"owner": "tests", "hosts": [HOST], "ports": [80, 443],
            "url_prefixes": [BASE + "/"]}
    data.update(kw)
    return scope_mod.Scope.from_dict(data)


def html(title, body):
    return f"<html><head><title>{title}</title></head><body>{body}</body></html>"


class FakeSite:
    """Routes ``path -> (status, content_type, body[, headers])`` behind a MockTransport."""

    def __init__(self, routes):
        self.routes = dict(routes)
        self.requests = []          # (method, url, body bytes)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, str(request.url), request.content))
        path = request.url.raw_path.decode()
        entry = self.routes.get(path)
        if entry is None:
            return httpx.Response(404, headers={"content-type": "text/plain"}, content=b"nope")
        status, ctype, body, *rest = entry
        headers = {"content-type": ctype}
        if rest:
            headers.update(rest[0])
        if isinstance(body, str):
            body = body.encode()
        return httpx.Response(status, headers=headers, content=body)

    @property
    def transport(self):
        return httpx.MockTransport(self.handler)

    def paths(self):
        return [httpx.URL(u).raw_path.decode() for _, u, _ in self.requests]


def run(coro):
    return asyncio.run(coro)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = Store(os.path.join(self.tmp.name, "search.db"))
        self.addCleanup(self.store.close)
        previous = os.environ.get("RECON_REPORTS_DIR")
        os.environ["RECON_REPORTS_DIR"] = self.tmp.name   # keep the reports store empty
        self.addCleanup(lambda: os.environ.pop("RECON_REPORTS_DIR", None) if previous is None
                        else os.environ.__setitem__("RECON_REPORTS_DIR", previous))
        for name in ("modules.reports.store", "backend.modules.reports.store"):
            mod = __import__("sys").modules.get(name)
            if mod is not None:
                mod.reset_for_tests()

    def crawl(self, site, seeds, scope=None, **kw):
        kw.setdefault("rate_limit_per_host", 0)
        kw.setdefault("retry_backoff", 0)
        return run(crawler.crawl(
            seeds, scope=scope if scope is not None else make_scope(), store=self.store,
            transport=site.transport, robots_cache=robots.RobotsCache(), **kw))


# ---------------------------------------------------------------------------
class CanonicalizationTests(unittest.TestCase):
    def test_canonical_form(self):
        c = crawler.canonicalize_url
        self.assertEqual(c("HTTP://Site.Test:80/a/../b?z=1&a=2#frag"), "http://site.test/b?a=2&z=1")
        self.assertEqual(c("https://site.test:443"), "https://site.test/")
        self.assertEqual(c("http://site.test:8080/x"), "http://site.test:8080/x")
        self.assertEqual(c("/p?utm_source=x&id=3", base="http://site.test/dir/"),
                         "http://site.test/p?id=3")

    def test_rejects_uncrawlable(self):
        c = crawler.canonicalize_url
        for bad in ("javascript:alert(1)", "mailto:a@b.c", "ftp://site.test/x", "",
                    "http://user:pw@site.test/", "http://site.test:99999/", None):
            self.assertIsNone(c(bad), bad)

    def test_equivalent_urls_collapse(self):
        variants = ["http://site.test/a?b=1&c=2", "http://SITE.test/a?c=2&b=1#top",
                    "http://site.test:80/a?b=1&c=2"]
        self.assertEqual(len({crawler.canonicalize_url(v) for v in variants}), 1)

    def test_registrable_domain(self):
        self.assertEqual(crawler.registrable_domain("a.b.example.com"), "example.com")
        self.assertEqual(crawler.registrable_domain("www.example.co.uk"), "example.co.uk")
        self.assertEqual(crawler.registrable_domain("127.0.0.1"), "127.0.0.1")


class ScopeTests(Base):
    def test_out_of_scope_seed_sends_no_request(self):
        site = FakeSite({"/": (200, "text/html", html("x", "y"))})
        stats = self.crawl(site, ["http://evil.test/", "http://site.test.evil.test/"])
        self.assertEqual(site.requests, [])
        self.assertEqual(stats["pages_crawled"], 0)
        self.assertEqual(stats["requests_sent"], 0)
        self.assertEqual(len(stats["seeds_refused"]), 2)
        self.assertEqual(self.store.count_pages(), 0)

    def test_no_scope_loaded_refuses_everything(self):
        site = FakeSite({"/": (200, "text/html", html("x", "y"))})
        with self.assertRaises(crawler.OutOfScope):
            crawler.check_scope(None, BASE + "/")
        stats = run(crawler.crawl([BASE + "/"], scope=scope_mod.Scope(), store=self.store,
                                  transport=site.transport, robots_cache=robots.RobotsCache()))
        self.assertEqual(site.requests, [])
        self.assertEqual(stats["pages_crawled"], 0)

    def test_url_prefix_enforced_on_links_and_redirects(self):
        scope = make_scope(url_prefixes=[BASE + "/app/"])
        site = FakeSite({
            "/app/": (200, "text/html", html("App", '<a href="/app/in">in</a><a href="/admin">adm</a>'
                                                    '<a href="http://other.test/">o</a>')),
            "/app/in": (302, "text/html", "", {"location": "/secret"}),
            "/admin": (200, "text/html", html("admin", "x")),
            "/secret": (200, "text/html", html("secret", "x")),
        })
        stats = self.crawl(site, [BASE + "/app/"], scope=scope)
        paths = site.paths()
        self.assertIn("/app/", paths)
        self.assertIn("/app/in", paths)
        for forbidden in ("/admin", "/secret", "/robots.txt", "/sitemap.xml"):
            self.assertNotIn(forbidden, paths)
        self.assertTrue(all(HOST in u for _, u, _ in site.requests))
        self.assertGreaterEqual(stats["skipped"].get("out_of_scope", 0), 2)
        self.assertTrue(stats["warnings"])     # robots.txt was outside the prefix

    def test_userinfo_and_lookalike_hosts_refused(self):
        scope = make_scope()
        for bad in ("http://site.test@evil.test/", "http://site.test.evil.test/",
                    "http://evil.test/?http://site.test/", "https://site.test:8443/"):
            self.assertFalse(crawler.in_scope(scope, bad), bad)
        self.assertTrue(crawler.in_scope(scope, BASE + "/ok"))

    def test_loopback_admin_port_needs_explicit_listing(self):
        ranged = scope_mod.Scope.from_dict({
            "hosts": ["127.0.0.1"], "ports": ["8000-9100"], "url_prefixes": ["http://127.0.0.1:"]})
        self.assertTrue(crawler.in_scope(ranged, "http://127.0.0.1:8123/"))
        self.assertFalse(crawler.in_scope(ranged, "http://127.0.0.1:8080/"))    # admin port via range
        self.assertFalse(crawler.in_scope(ranged, "http://127.0.0.1:9200/"))
        self.assertFalse(crawler.in_scope(ranged, "http://127.0.0.1:22/"))      # port not in scope
        explicit = scope_mod.Scope.from_dict({
            "hosts": ["127.0.0.1"], "ports": ["8000-9100", 8080],
            "url_prefixes": ["http://127.0.0.1:"]})
        self.assertTrue(crawler.in_scope(explicit, "http://127.0.0.1:8080/"))
        by_prefix = scope_mod.Scope.from_dict({
            "hosts": ["127.0.0.1"], "ports": ["8000-9100"],
            "url_prefixes": ["http://127.0.0.1:9000/"]})
        self.assertTrue(crawler.in_scope(by_prefix, "http://127.0.0.1:9000/x"))

    def test_subdomains_only_when_requested_and_in_scope(self):
        routes = {"/": (200, "text/html", html("root", '<a href="http://docs.site.test/">d</a>'
                                                       '<a href="http://x.site.test/">x</a>'))}
        scope = make_scope(hosts=[HOST, "docs.site.test"],
                           url_prefixes=[BASE + "/", "http://docs.site.test/"])
        site = FakeSite(routes)
        self.crawl(site, [BASE + "/"], scope=scope)
        self.assertFalse([u for _, u, _ in site.requests if "docs.site.test" in u])
        site = FakeSite(routes)
        self.crawl(site, [BASE + "/"], scope=scope, include_subdomains=True)
        urls = [u for _, u, _ in site.requests]
        self.assertTrue([u for u in urls if "docs.site.test" in u])
        self.assertFalse([u for u in urls if "x.site.test" in u])   # not in scope


class RobotsTests(Base):
    ROBOTS = ("User-agent: *\nDisallow: /private/\nAllow: /private/public\n"
              "Disallow: /*.bak$\nCrawl-delay: 7\nSitemap: http://site.test/map.xml\n\n"
              "User-agent: ReconSuite\nDisallow: /nobots/\n")

    def test_parser_rules(self):
        r = robots.RobotsRules(self.ROBOTS)
        self.assertFalse(r.is_allowed(BASE + "/private/x", "OtherBot/1.0"))
        self.assertTrue(r.is_allowed(BASE + "/private/public/x", "OtherBot/1.0"))   # longest match
        self.assertFalse(r.is_allowed(BASE + "/a/file.bak", "OtherBot"))
        self.assertTrue(r.is_allowed(BASE + "/a/file.bak.txt", "OtherBot"))
        self.assertEqual(r.crawl_delay("OtherBot"), 7.0)
        self.assertEqual(r.sitemaps, ["http://site.test/map.xml"])
        # the specific group replaces "*" for our agent
        self.assertFalse(r.is_allowed(BASE + "/nobots/x", crawler.DEFAULT_USER_AGENT))
        self.assertTrue(r.is_allowed(BASE + "/private/x", crawler.DEFAULT_USER_AGENT))
        self.assertIsNone(r.crawl_delay(crawler.DEFAULT_USER_AGENT))

    def test_unavailable_vs_unreachable(self):
        cache = robots.RobotsCache()

        async def go(status):
            cache.clear()

            async def fetch(url):
                return status, ""
            return await cache.get(BASE + "/x", fetch)

        self.assertTrue(run(go(404)).is_allowed(BASE + "/x"))
        self.assertFalse(run(go(503)).is_allowed(BASE + "/x"))
        self.assertFalse(run(go(None)).is_allowed(BASE + "/x"))

    def test_cache_ttl(self):
        cache = robots.RobotsCache(ttl=3600)
        calls = []

        async def fetch(url):
            calls.append(url)
            return 200, "User-agent: *\nDisallow: /x\n"

        async def go():
            await cache.get(BASE + "/a", fetch)
            await cache.get(BASE + "/b", fetch)
        run(go())
        self.assertEqual(calls, [BASE + "/robots.txt"])
        cache._cache[BASE] = (time.monotonic() - 3601, cache._cache[BASE][1])
        run(go())
        self.assertEqual(len(calls), 2)

    def site(self):
        return FakeSite({
            "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow: /private/\n"),
            "/": (200, "text/html", html("Home", '<a href="/private/secret">s</a><a href="/open">o</a>')),
            "/private/secret": (200, "text/html", html("Secret", "hidden")),
            "/open": (200, "text/html", html("Open", "visible")),
        })

    def test_disallowed_path_is_never_requested(self):
        site = self.site()
        stats = self.crawl(site, [BASE + "/"])
        self.assertNotIn("/private/secret", site.paths())
        self.assertIn("/open", site.paths())
        self.assertEqual(stats["skipped"].get("robots_disallowed"), 1)
        self.assertIsNone(self.store.get_page(BASE + "/private/secret"))

    def test_ignore_robots_is_explicit_opt_in(self):
        site = self.site()
        self.crawl(site, [BASE + "/"], respect_robots=False)
        self.assertIn("/private/secret", site.paths())

    def test_crawl_delay_overrides_rate_limit(self):
        site = FakeSite({
            "/robots.txt": (200, "text/plain", "User-agent: *\nCrawl-delay: 0.3\n"),
            "/": (200, "text/html", html("Home", '<a href="/b">b</a>')),
            "/b": (200, "text/html", html("B", "b")),
        })
        t0 = time.monotonic()
        self.crawl(site, [BASE + "/"], rate_limit_per_host=0)
        # robots, sitemap, /, /b -> the last two are paced by the 0.3s crawl-delay
        self.assertGreaterEqual(time.monotonic() - t0, 0.55)

    def test_unreachable_robots_blocks_the_host(self):
        site = FakeSite({
            "/robots.txt": (503, "text/plain", "down"),
            "/": (200, "text/html", html("Home", "x")),
        })
        stats = self.crawl(site, [BASE + "/"])
        self.assertNotIn("/", site.paths())
        self.assertEqual(stats["pages_crawled"], 0)


class CrawlBehaviourTests(Base):
    def site(self, home_body="Welcome to the widget portal."):
        pdf = make_pdf("Quarterly widget report with turbine numbers")
        return FakeSite({
            "/robots.txt": (200, "text/plain", "User-agent: *\nDisallow:\n"),
            "/sitemap.xml": (200, "application/xml",
                             "<urlset><url><loc>http://site.test/from-sitemap</loc></url>"
                             "<url><loc>http://elsewhere.test/x</loc></url></urlset>"),
            "/": (200, "text/html; charset=utf-8",
                  html("Home", home_body + '<a href="/about#team">About us</a>'
                       '<a href="/about?b=2&a=1">dup1</a><a href="/about?a=1&b=2">dup2</a>'
                       '<a href="/files/report.pdf">Report</a><a href="/login">Sign in</a>'
                       '<a href="/api/v1/status">status</a><a href="/logo.png">logo</a>'
                       '<a href="http://external.test/">ext</a><img src="/img/a.png">'
                       '<script>var secret="ignored script text";</script>'),
                  {"server": "nginx/1.25", "set-cookie": "sid=TOPSECRETVALUE; Path=/; HttpOnly; Secure",
                   "x-internal-debug": "should-not-be-stored"}),
            "/about": (200, "text/html", html("About", "About the widget team.")),
            "/about?a=1&b=2": (200, "text/html", html("About q", "Query variant.")),
            "/files/report.pdf": (200, "application/pdf", pdf),
            "/login": (200, "text/html", html("Login", '<form method="post" action="/session">'
                       '<input name="user"><input type="password" name="pw">'
                       '<input type="hidden" name="csrf" value="TOKEN123"></form>')),
            "/api/v1/status": (200, "application/json", '{"status": "ok", "version": "4.2.1"}'),
            "/logo.png": (200, "image/png", b"\x89PNG" + b"\x00" * 64),
            "/from-sitemap": (200, "text/html", html("Mapped", "Found via sitemap.")),
        })

    def test_full_crawl_indexes_and_classifies(self):
        site = self.site()
        seen = []
        stats = self.crawl(site, [BASE + "/"], on_page=seen.append)
        self.assertEqual(stats["status"], "completed")
        self.assertEqual(stats["errors"], [])
        # dedup: /about fetched once, the two query orderings fetched once
        paths = site.paths()
        self.assertEqual(paths.count("/about"), 1)
        self.assertEqual(len([p for p in paths if p.startswith("/about?")]), 1)
        self.assertEqual(len(paths), len(set(paths)))
        self.assertFalse([u for _, u, _ in site.requests if "external.test" in u or "elsewhere.test" in u])
        self.assertNotIn("/img/a.png", paths)          # page resources are not crawled

        get = self.store.get_page
        home = get(BASE + "/")
        self.assertEqual(home["source"], "seed")
        self.assertEqual(home["title"], "Home")
        self.assertEqual(home["category"], "other")
        self.assertEqual(home["external_links"], 1)
        self.assertEqual(home["internal_links"], 6)
        self.assertNotIn("ignored script text", home["text_content"])
        self.assertEqual(get(BASE + "/login")["category"], "login")
        self.assertTrue(get(BASE + "/login")["authentication_required"])
        self.assertEqual(get(BASE + "/api/v1/status")["category"], "api")
        pdf = get(BASE + "/files/report.pdf")
        self.assertEqual(pdf["category"], "documentation")
        self.assertIn("turbine", pdf["text_content"])
        png = get(BASE + "/logo.png")
        self.assertEqual(png["category"], "media")
        self.assertEqual(png["text_content"], "")       # body never downloaded
        self.assertEqual(get(BASE + "/from-sitemap")["source"], "sitemap")
        self.assertEqual(stats["pages_indexed"], self.store.count_pages())
        self.assertEqual(len(seen), stats["pages_indexed"])
        self.assertEqual([d["url"] for d in self.store.list_documents()], [BASE + "/files/report.pdf"])

        # links, both directions, with anchor text
        out = {l["dst_url"]: l for l in self.store.get_links(BASE + "/", "out")}
        self.assertEqual(out[BASE + "/about"]["anchor_text"], "About us")
        self.assertEqual(out["http://external.test/"]["rel"], "external")
        self.assertEqual(out[BASE + "/img/a.png"]["rel"], "resource")
        self.assertEqual([l["src_url"] for l in self.store.get_links(BASE + "/about", "in")], [BASE + "/"])

    def test_only_plain_get_requests_and_no_secrets_stored(self):
        site = self.site()
        self.crawl(site, [BASE + "/"])
        self.assertTrue(site.requests)
        for method, url, body in site.requests:
            self.assertEqual(method, "GET")
            self.assertEqual(body, b"")
        self.assertNotIn("/session", site.paths())      # form action never requested
        home = self.store.get_page(BASE + "/")
        self.assertEqual(home["headers"]["server"], "nginx/1.25")
        self.assertNotIn("x-internal-debug", home["headers"])
        self.assertEqual(home["headers"]["set-cookie"], [{"name": "sid", "flags": ["Path=/", "HttpOnly", "Secure"]}])
        dump = "\n".join(self.store.conn.iterdump())
        self.assertNotIn("TOPSECRETVALUE", dump)
        self.assertNotIn("TOKEN123", dump)              # hidden input values dropped

    def test_page_record_shape(self):
        self.crawl(self.site(), [BASE + "/"])
        rec = self.store.list_pages(limit=1)[0]
        for key in ("id", "url", "host", "status_code", "title", "content_type", "category",
                    "authentication_required", "source", "content_preview", "content_hash",
                    "internal_links", "external_links", "body_size", "indexed_at", "last_seen_at"):
            self.assertIn(key, rec)
        self.assertRegex(rec["id"], r"^page_\d{5}$")
        self.assertRegex(rec["content_hash"], r"^sha256:[0-9a-f]{64}$")
        self.assertRegex(rec["indexed_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertIsInstance(rec["authentication_required"], bool)
        self.assertIs(rec["untrusted_content"], True)
        self.assertNotIn("text_content", rec)

    def test_limits(self):
        pages = {"/robots.txt": (404, "text/plain", "")}
        for i in range(40):
            pages[f"/p{i}"] = (200, "text/html", html(f"P{i}", f'<a href="/p{i + 1}">next</a>'))
        pages["/"] = (200, "text/html", html("Home", '<a href="/p0">start</a>'))
        site = FakeSite(pages)
        stats = self.crawl(site, [BASE + "/"], max_pages=5, max_depth=50)
        self.assertEqual(stats["pages_crawled"], 5)
        site = FakeSite(pages)
        self.store.conn.execute("DELETE FROM pages")
        stats = self.crawl(site, [BASE + "/"], max_pages=100, max_depth=2)
        self.assertEqual(sorted(p for p in site.paths() if p.startswith("/p")), ["/p0", "/p1"])

    def test_retries_then_records_error(self):
        site = FakeSite({
            "/robots.txt": (404, "text/plain", ""),
            "/": (200, "text/html", html("Home", '<a href="/broken">b</a>')),
            "/broken": (500, "text/html", "boom"),
        })
        stats = self.crawl(site, [BASE + "/"])
        self.assertEqual(site.paths().count("/broken"), 4)       # 1 try + 3 retries
        self.assertEqual(len(stats["errors"]), 1)
        self.assertEqual(stats["errors"][0]["url"], BASE + "/broken")
        self.assertIsNone(self.store.get_page(BASE + "/broken"))

    def test_total_time_limit(self):
        site = FakeSite({
            "/robots.txt": (404, "text/plain", ""),
            "/": (200, "text/html", html("Home", "".join(f'<a href="/p{i}">x</a>' for i in range(30)))),
        })
        stats = self.crawl(site, [BASE + "/"], rate_limit_per_host=0.2, total_timeout=0.7)
        self.assertTrue(stats["timed_out"])
        self.assertEqual(stats["status"], "timed_out")
        self.assertLess(len(site.requests), 10)

    def test_auth_detection(self):
        site = FakeSite({
            "/robots.txt": (404, "text/plain", ""),
            "/": (200, "text/html", html("Home", '<a href="/admin">a</a><a href="/acct">b</a>')),
            "/admin": (401, "text/html", "denied", {"www-authenticate": 'Basic realm="x"'}),
            "/acct": (302, "text/html", "", {"location": "/login?next=%2Facct"}),
            "/login?next=%2Facct": (200, "text/html", html("Login", "<form><input type=password></form>")),
        })
        self.crawl(site, [BASE + "/"])
        self.assertTrue(self.store.get_page(BASE + "/admin")["authentication_required"])
        self.assertTrue(self.store.get_page(BASE + "/acct")["authentication_required"])
        self.assertFalse(self.store.get_page(BASE + "/")["authentication_required"])
        self.assertEqual(self.store.get_metadata(BASE + "/acct")["redirect_location"],
                         BASE + "/login?next=%2Facct")


class SnapshotTests(Base):
    def crawl_home(self, body):
        site = FakeSite({"/robots.txt": (404, "text/plain", ""),
                         "/": (200, "text/html", html("Home", body))})
        return self.crawl(site, [BASE + "/"])

    def test_hash_is_stable_across_whitespace_noise(self):
        a = parser.content_hash("Hello   world\n\n again\u200b")
        b = parser.content_hash(" Hello world again ")
        self.assertEqual(a, b)
        self.assertNotEqual(a, parser.content_hash("Hello world again!"))
        self.assertRegex(a, r"^sha256:[0-9a-f]{64}$")

    def test_snapshot_only_on_change(self):
        url = BASE + "/"
        s1 = self.crawl_home("<p>Version one of the page.</p>")
        self.assertEqual((s1["pages_changed"], s1["pages_unchanged"]), (1, 0))
        first = self.store.get_page(url)
        self.assertEqual(len(self.store.list_snapshots(url)), 1)

        time.sleep(1.1)   # timestamps have 1s resolution
        s2 = self.crawl_home("<p>Version   one of the\n page.</p>")       # same text, new markup
        self.assertEqual((s2["pages_changed"], s2["pages_unchanged"]), (0, 1))
        again = self.store.get_page(url)
        self.assertEqual(len(self.store.list_snapshots(url)), 1)
        self.assertEqual(again["content_hash"], first["content_hash"])
        self.assertEqual(again["indexed_at"], first["indexed_at"])
        self.assertGreater(again["last_seen_at"], first["last_seen_at"])

        s3 = self.crawl_home("<p>Version two of the page. Now with a debug endpoint.</p>")
        self.assertEqual(s3["pages_changed"], 1)
        snaps = self.store.list_snapshots(url)
        self.assertEqual(len(snaps), 2)
        self.assertNotEqual(snaps[0]["content_hash"], snaps[1]["content_hash"])
        self.assertEqual(self.store.get_page(url)["content_hash"], snaps[1]["content_hash"])
        self.assertEqual(self.store.get_page(url)["source"], "seed")
        # FTS follows the update
        self.assertEqual(len(self.store.search("debug endpoint")), 1)
        self.assertEqual(self.store.search("Version one"), [])

        diff = snapshots.compare(url, snaps[0]["content_hash"], snaps[1]["content_hash"], store=self.store)
        self.assertFalse(diff["identical"])
        self.assertRegex(diff["summary"], r"^\+\d+ chars, -\d+ chars$")
        self.assertGreater(diff["chars_added"], diff["chars_removed"])
        self.assertTrue(any("debug endpoint" in p for p in diff["added_phrases"]))
        self.assertTrue(any("Version one" in p for p in diff["removed_phrases"]))
        self.assertEqual(diff["a"]["content_hash"], snaps[0]["content_hash"])
        self.assertEqual(diff["b"]["id"], snaps[1]["id"])
        self.assertNotIn("text_content", diff["a"])

        changed = snapshots.list_changed_since(first["indexed_at"], store=self.store)
        self.assertEqual([c["url"] for c in changed], [url])
        self.assertEqual(changed[0]["total_snapshots"], 2)
        self.assertEqual(snapshots.list_changed_since("2999-01-01T00:00:00Z", store=self.store), [])

    def test_store_compare_math(self):
        url = BASE + "/x"
        self.store.add_snapshot(url, "sha256:" + "a" * 64, 100, "Old", "alpha beta gamma",
                                captured_at="2026-01-01T00:00:00Z")
        self.store.add_snapshot(url, "sha256:" + "b" * 64, 160, "New", "alpha delta gamma epsilon",
                                captured_at="2026-01-01T01:00:00Z")
        d = self.store.compare_snapshots(url, "sha256:" + "a" * 64, "sha256:" + "b" * 64)
        self.assertEqual(d["size_delta"], 60)
        self.assertTrue(d["title_changed"])
        self.assertEqual(d["seconds_between"], 3600)
        self.assertEqual((d["chars_added"], d["chars_removed"]), (len("delta") + len("epsilon"), len("beta")))
        self.assertEqual(d["summary"], "+12 chars, -4 chars")
        self.assertEqual(self.store.compare_snapshots(url, "a" * 64, "b" * 64)["size_delta"], 60)  # bare hex
        with self.assertRaises(KeyError):
            self.store.compare_snapshots(url, "sha256:" + "a" * 64, "sha256:" + "f" * 64)


def page(url, title, text, **kw):
    d = {"url": url, "host": crawler.url_host(url), "path": "/", "status_code": 200, "title": title,
         "content_type": "text/html", "content_hash": parser.content_hash(title + text),
         "body_size": len(text), "text_content": text, "category": "other", "source": "link"}
    d.update(kw)
    return d


class SearchTests(Base):
    def setUp(self):
        super().setUp()
        s = self.store
        s.upsert_page(page("http://a.test/docs", "Developer API Documentation",
                           "Use the REST API with an OAuth token to list invoices.", category="api"))
        s.upsert_page(page("http://a.test/blog", "Company blog",
                           "We mention the api once in this long post about office plants and coffee.",
                           discovered_at="2026-01-01T00:00:00Z"))
        s.upsert_page(page("http://b.test/login", "Sign in", "Enter your password to continue.",
                           category="login", authentication_required=True, status_code=401))
        s.upsert_page(page("http://b.test/x", "Notes", 'Weird "quoted" text AND NOT (parens) near* col:on'))

    def test_fts_hits_and_ranking(self):
        self.assertTrue(self.store.fts_enabled)
        hits = search.keyword_search("api", store=self.store)
        self.assertEqual([h["url"] for h in hits], ["http://a.test/docs", "http://a.test/blog"])  # title match first
        self.assertGreater(hits[0]["score"], hits[1]["score"])
        self.assertIn("[", hits[1]["snippet"])
        self.assertEqual([h["url"] for h in search.keyword_search("oauth invoices", store=self.store)],
                         ["http://a.test/docs"])
        self.assertEqual(search.keyword_search("nonexistentterm", store=self.store), [])
        self.assertEqual([h["url"] for h in search.keyword_search("invoic*", store=self.store)],
                         ["http://a.test/docs"])

    def test_filters(self):
        k = search.keyword_search
        self.assertEqual(len(k("api", host="a.test", store=self.store)), 2)
        self.assertEqual(k("api", host="b.test", store=self.store), [])
        self.assertEqual([h["url"] for h in k("api", category="api", store=self.store)], ["http://a.test/docs"])
        self.assertEqual(len(k("api", limit=1, store=self.store)), 1)

    def test_any_term_fallback(self):
        hits = search.keyword_search("password zebra", store=self.store)
        self.assertEqual([h["url"] for h in hits], ["http://b.test/login"])
        self.assertEqual(hits[0]["match_mode"], "any")

    def test_hostile_query_syntax_is_neutralised(self):
        for q in ('"unbalanced', "AND OR NOT", "col:on (", "near*", "a NEAR(b", "*", "';--", ""):
            search.keyword_search(q, store=self.store)       # must not raise
        self.assertEqual(fts_query('foo" OR bar*'), '"foo" "OR" "bar"*')

    def test_metadata_and_hybrid(self):
        m = search.metadata_search
        self.assertEqual([p["url"] for p in m(auth_required=True, store=self.store)], ["http://b.test/login"])
        self.assertEqual([p["url"] for p in m(status_code=401, store=self.store)], ["http://b.test/login"])
        self.assertEqual(len(m(host="a.test", store=self.store)), 2)
        self.assertEqual(len(m(discovered_after="2026-06-01T00:00:00Z", store=self.store)), 3)
        h = search.hybrid_search
        self.assertEqual([p["url"] for p in h("api", discovered_after="2026-06-01T00:00:00Z", store=self.store)],
                         ["http://a.test/docs"])
        self.assertEqual(h("password", auth_required=False, store=self.store), [])
        self.assertEqual(len(h("password", auth_required=True, status_code=401, store=self.store)), 1)
        self.assertEqual(len(h(None, host="b.test", store=self.store)), 2)

    def test_like_fallback_without_fts(self):
        self.store.fts_enabled = False
        hits = self.store.search("oauth invoices")
        self.assertEqual([h["url"] for h in hits], ["http://a.test/docs"])
        self.assertEqual(self.store.search("zebra"), [])

    def test_store_aggregates(self):
        self.assertEqual(self.store.all_hosts(), ["a.test", "b.test"])
        self.assertEqual(self.store.count_pages(), 4)
        self.assertEqual(self.store.count_pages(host="a.test"), 2)
        self.assertEqual(self.store.all_categories(), {"api": 1, "other": 2, "login": 1})
        self.assertEqual(len(self.store.list_pages(limit=2, offset=3)), 1)
        self.assertIsNone(self.store.get_page("http://a.test/missing"))


class OverviewTests(Base):
    def test_aggregation_math(self):
        s = self.store
        host = "www.shop.test"
        for i in range(7):
            s.upsert_page(page(f"http://{host}/p{i}", f"P{i}", f"text {i}"))
        s.upsert_page(page(f"http://{host}/f/manual.pdf", "Manual", "pdf text",
                           content_type="application/pdf", path="/f/manual.pdf"))
        s.upsert_page(page(f"http://{host}/sheet", "Sheet", "",
                           content_type="application/vnd.ms-excel", path="/sheet"))
        s.upsert_page(page("http://api.shop.test/", "API", "api host"))
        s.upsert_page(page("http://unrelated.test/", "Other", "other host"))
        s.add_link(f"http://{host}/p0", "http://cdn.shop.test/lib.js", "resource", "")
        s.add_link(f"http://{host}/p0", "http://notshop.test/", "external", "")

        plan = [("api_docs", 3), ("technical_docs", 2), ("application_overview", 1),
                ("changed_content", 2), ("other_observations", 1), ("made_up_category", 1)]
        ids = []
        for cat, n in plan:
            for i in range(n):
                ids.append(s.add_observation(url=f"http://{host}/p{i}", host=host,
                                             observation=f"{cat} {i}", category=cat)["id"])
        s.add_observation(url="http://unrelated.test/", host="unrelated.test", observation="elsewhere")
        s.update_observation_status(ids[0], "confirmed")
        s.update_observation_status(ids[1], "dismissed")
        s.update_observation_status(ids[2], "confirmed")
        run_id = s.start_crawl_run(host)
        s.finish_crawl_run(run_id, "completed", 9)

        o = run(overview.domain_overview(host, store=s))
        self.assertEqual(o["host"], host)
        self.assertEqual(o["indexed_pages"], 9)
        self.assertEqual(o["analyzed_pages"], 9)
        self.assertEqual(o["relevant_observations"], 10)
        self.assertEqual(o["manual_review_pending"], 7)
        self.assertEqual(o["categorization"], {"api_docs": 3, "technical_docs": 2, "application_overview": 1,
                                               "changed_content": 2, "other_observations": 2})
        self.assertEqual(sum(o["categorization"].values()), o["relevant_observations"])
        self.assertEqual(o["documents_found"], 2)
        self.assertEqual(o["subdomains_known"], 3)        # www, api (index) + cdn (link)
        self.assertEqual([q["stage"] for q in o["analysis_queue"]],
                         ["url_discovery", "content_indexing", "ai_classification", "evidence_validation"])
        self.assertEqual([q["status"] for q in o["analysis_queue"]],
                         ["completed", "completed", "completed", "pending_review"])
        self.assertRegex(o["last_crawl"], r"^\d{4}-")

        for oid in ids[3:]:
            s.update_observation_status(oid, "confirmed")
        o = run(overview.domain_overview(host, store=s))
        self.assertEqual(o["manual_review_pending"], 0)
        self.assertEqual(o["analysis_queue"][3]["status"], "completed")
        self.assertEqual(o["relevant_observations"], 10)

    def test_empty_host(self):
        o = run(overview.domain_overview("nothing.test", store=self.store))
        self.assertEqual((o["indexed_pages"], o["relevant_observations"], o["documents_found"]), (0, 0, 0))
        self.assertEqual({q["status"] for q in o["analysis_queue"]}, {"pending"})
        self.assertIsNone(o["last_crawl"])
        self.assertEqual(sum(o["categorization"].values()), 0)


# ---------------------------------------------------------------------------
def make_pdf(text, compress=True):
    content = f"BT /F1 12 Tf 72 720 Td ({text}) Tj ET".encode()
    stream = zlib.compress(content) if compress else content
    filt = b"/Filter /FlateDecode " if compress else b""
    return (b"%PDF-1.4\n1 0 obj << /Title (Widget Report) /Author (QA Team) >> endobj\n"
            b"2 0 obj << /Type /Page >> endobj\n"
            b"3 0 obj << " + filt + b"/Length " + str(len(stream)).encode() + b" >>\nstream\n"
            + stream + b"\nendstream\nendobj\n%%EOF\n")


class ParserTests(unittest.TestCase):
    def test_html(self):
        doc = (b'<html lang="en"><head><title> My  Page </title><meta name="description" content="A desc">'
               b'<meta name="generator" content="WordPress 6.4"><link rel="canonical" href="/canon">'
               b'<style>.x{color:red}</style></head><body><h1>Heading</h1><p>Para&nbsp;one &amp; two</p>'
               b'<a href="rel/link">Rel <b>bold</b></a><a href="mailto:x@y.z">mail</a>'
               b'<a href="javascript:void(0)">js</a><a href="#top">frag</a>'
               b'<a rel="nofollow" href="https://o.test/p">out</a><img src="/i.png" alt="pic">'
               b'<form action="/search"><input name="q"><select name="s"></select></form>'
               b'<script>document.write("<a href=/hidden>h</a>")</script></body></html>')
        out = parser.extract_html(doc, "http://site.test/dir/page")
        self.assertEqual(out["title"], "My Page")
        self.assertIn("Heading Para one & two", out["text"])
        self.assertNotIn("color:red", out["text"])
        self.assertNotIn("document.write", out["text"])
        links = {l["url"]: l for l in out["links"]}
        self.assertEqual(set(links), {"http://site.test/dir/rel/link", "https://o.test/p", "http://site.test/i.png"})
        self.assertEqual(links["http://site.test/dir/rel/link"]["anchor_text"], "Rel bold")
        self.assertTrue(links["https://o.test/p"]["nofollow"])
        self.assertEqual(links["http://site.test/i.png"]["kind"], "resource")
        self.assertEqual(out["meta"]["description"], "A desc")
        self.assertEqual(out["meta"]["generator"], "WordPress 6.4")
        self.assertEqual(out["meta"]["canonical"], "http://site.test/canon")
        self.assertEqual(out["meta"]["lang"], "en")
        self.assertEqual(out["forms"], [{"action": "http://site.test/search", "method": "get",
                                         "inputs": [{"name": "q", "type": "text"}, {"name": "s", "type": "select"}],
                                         "has_password": False}])

    def test_html_garbage_does_not_raise(self):
        for junk in (b"", b"<<<>>>", b"\xff\xfe\x00<a href=", b"<a href='http://[bad'>x</a>", os.urandom(512)):
            out = parser.extract_html(junk, "http://site.test/")
            self.assertEqual(set(out), {"title", "text", "links", "meta", "forms"})

    def test_pdf(self):
        for compress in (True, False):
            out = parser.extract_pdf(make_pdf("Hello \\(PDF\\) world", compress))
            self.assertEqual(out["text"], "Hello (PDF) world")
            self.assertEqual(out["title"], "Widget Report")
            self.assertEqual(out["metadata"]["author"], "QA Team")
            self.assertEqual(out["metadata"]["pages"], 1)
            self.assertEqual(out["metadata"]["extraction_method"], "text_operators")
        kerned = b"%PDF-1.4\nstream\nBT [(Ker) -20 (ned te) 5 (xt)] TJ ET\nendstream\n"
        self.assertEqual(parser.extract_pdf(kerned)["text"], "Kerned text")
        fallback = parser.extract_pdf(b"%PDF-1.7\nplain readable words here\n\x00\x01\x02")
        self.assertEqual(fallback["metadata"]["extraction_method"], "strings_fallback")
        self.assertIn("plain readable words here", fallback["text"])
        parser.extract_pdf(os.urandom(2048))       # must not raise

    def test_json_and_plain(self):
        out = parser.extract_json(b'{"openapi": "3.0.1", "info": {"title": "Pet API"}, "paths": {"/pets": {}}}')
        self.assertEqual(out["title"], "Pet API")
        self.assertIn("/pets", out["text"])
        self.assertEqual(out["metadata"]["api_paths"], ["/pets"])
        bad = parser.extract_json(b"{not json")
        self.assertFalse(bad["metadata"]["json_valid"])
        self.assertEqual(parser.extract_plain(b"a\x00b\t\tc\r\n d")["text"], "a b c d")
        self.assertEqual(parser.extract_plain("blåbær".encode("latin-1"), "latin-1")["text"], "blåbær")

    def test_classify(self):
        c = indexer.classify
        self.assertEqual(c("http://x/api/v1", "text/html"), "api")
        self.assertEqual(c("http://x/d", "text/html", "Swagger UI"), "api")
        self.assertEqual(c("http://x/a.docx", "application/octet-stream"), "documentation")
        self.assertEqual(c("http://x/v", "video/mp4"), "media")
        self.assertEqual(c("http://x/s.css", "text/css"), "static")
        self.assertEqual(c("http://x/c", "text/html", "", [{"has_password": False}]), "form")
        self.assertEqual(c("http://x/c", "text/html", "", [{"has_password": True}]), "login")
        self.assertEqual(c("http://x/docs/intro", "text/html"), "documentation")
        self.assertEqual(c("http://x/", "text/html"), "other")
        self.assertTrue(indexer.looks_like_login_url("http://x/account/login?next=/"))
        self.assertFalse(indexer.looks_like_login_url("http://x/authors/list"))


class RouteTests(Base):
    def setUp(self):
        super().setUp()
        try:
            from fastapi import FastAPI
            from fastapi.testclient import TestClient
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"fastapi test client unavailable: {exc}")
        try:
            from routes import search as routes_search
        except ImportError:
            from backend.routes import search as routes_search
        os.environ["RECON_SEARCH_DB"] = self.store.db_path
        self.addCleanup(os.environ.pop, "RECON_SEARCH_DB", None)
        previous = scope_mod.get_current_scope()
        self.addCleanup(scope_mod.set_current_scope, previous)
        scope_mod.set_current_scope(make_scope())
        app = FastAPI()
        app.include_router(routes_search.router)
        self.client = TestClient(app)
        self.store.upsert_page(page(BASE + "/docs", "API docs", "token endpoint reference", category="api"))
        self.store.add_snapshot(BASE + "/docs", "sha256:" + "1" * 64, 10, "API docs", "token endpoint")
        self.store.add_link(BASE + "/", BASE + "/docs", "internal", "Docs")
        self.store.conn.commit()

    def test_crawl_refuses_out_of_scope_seed_before_queueing(self):
        r = self.client.post("/api/search/crawl", json={"seeds": [BASE + "/", "http://evil.test/"]})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(r.json()["error"], "out_of_scope")
        self.assertEqual([x["url"] for x in r.json()["refused"]], ["http://evil.test/"])
        scope_mod.set_current_scope(None)
        r = self.client.post("/api/search/crawl", json={"seeds": [BASE + "/"]})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(self.client.post("/api/search/crawl", json={"seeds": []}).status_code, 422)
        self.assertEqual(self.client.post("/api/search/crawl", json={
            "seeds": [BASE + "/"], "rate_limit_per_host": 0}).status_code, 422)

    def test_query_endpoints_return_structured_records(self):
        c = self.client
        hits = c.post("/api/search/query", json={"q": "token"}).json()
        self.assertEqual([h["url"] for h in hits], [BASE + "/docs"])
        self.assertIs(hits[0]["untrusted_content"], True)
        self.assertEqual(c.post("/api/search/query", json={"q": "token", "host": "nope.test"}).json(), [])
        pg = c.get("/api/search/page", params={"url": "HTTP://SITE.test/docs#x"}).json()
        self.assertEqual(pg["id"], hits[0]["id"])
        self.assertEqual(pg["text_content"], "token endpoint reference")
        self.assertIn("untrusted", pg["untrusted_notice"])
        self.assertEqual(c.get("/api/search/page", params={"url": BASE + "/zzz"}).status_code, 404)
        self.assertEqual(c.get("/api/search/hosts").json()[0]["host"], HOST)
        self.assertEqual(c.get("/api/search/hosts").json()[0]["pages"], 1)
        self.assertEqual(c.get("/api/search/links", params={"url": BASE + "/docs", "direction": "in"}).json()["count"], 1)
        self.assertEqual(c.get("/api/search/links", params={"url": BASE, "direction": "sideways"}).status_code, 422)
        self.assertEqual(c.get("/api/search/snapshots", params={"url": BASE + "/docs"}).json()["count"], 1)
        self.assertEqual(c.get("/api/search/documents").json(), [])
        self.assertEqual(c.get("/api/search/metadata", params={"url": BASE + "/docs"}).json()["metadata"], {})
        self.assertEqual(c.get("/api/search/subdomains", params={"domain": "site.test"}).json()["count"], 1)
        r = c.post("/api/search/compare_snapshots", json={"url": BASE + "/docs", "hash_a": "x", "hash_b": "y"})
        self.assertEqual(r.status_code, 404)
        self.assertEqual(c.post("/api/search/compare_snapshots", json={"url": BASE + "/docs"}).status_code, 400)
        self.store.add_snapshot(BASE + "/docs", "sha256:" + "2" * 64, 30, "API docs v2", "token endpoint and more")
        ids = [str(x["id"]) for x in c.get("/api/search/snapshots", params={"url": BASE + "/docs"}).json()["snapshots"]]
        by_id = c.post("/api/search/compare_snapshots",
                       json={"url": BASE + "/docs", "snapshot_a": ids[0], "snapshot_b": ids[1]}).json()
        by_hash = c.post("/api/search/compare_snapshots", json={
            "url": BASE + "/docs", "hash_a": "sha256:" + "1" * 64, "hash_b": "sha256:" + "2" * 64}).json()
        self.assertEqual(by_id, by_hash)
        self.assertTrue(by_id["changed"])
        self.assertEqual((by_id["size_delta"], by_id["summary"]), (20, "+8 chars, -0 chars"))
        link = c.get("/api/search/links", params={"url": BASE + "/docs", "direction": "in"}).json()["links"][0]
        self.assertEqual((link["url"], link["text"]), (BASE + "/", "Docs"))

    def test_observations_roundtrip(self):
        c = self.client
        r = c.post("/api/search/findings", json={"url": BASE + "/docs", "observation": "Exposes token endpoint docs",
                                                 "severity": "low", "category": "api_docs"})
        self.assertEqual(r.status_code, 200)
        obs = r.json()
        self.assertEqual((obs["source"], obs["status"], obs["host"]), ("ai_recon", "pending_review", HOST))
        self.assertEqual(c.post("/api/search/findings", json={"url": BASE, "observation": "x",
                                                              "severity": "apocalyptic"}).status_code, 422)
        self.assertEqual(len(c.get("/api/search/findings", params={"host": HOST}).json()), 1)
        self.assertEqual(c.get("/api/search/findings", params={"host": "other.test"}).json(), [])
        ov = c.get("/api/search/overview", params={"host": HOST}).json()
        self.assertEqual((ov["relevant_observations"], ov["manual_review_pending"]), (1, 1))
        self.assertEqual(ov["categorization"]["api_docs"], 1)
        r = c.patch(f"/api/search/findings/{obs['id']}", json={"status": "confirmed"})
        self.assertEqual(r.json()["status"], "confirmed")
        self.assertEqual(c.patch(f"/api/search/findings/{obs['id']}", json={"status": "bogus"}).status_code, 400)
        self.assertEqual(c.get("/api/search/overview", params={"host": HOST}).json()["manual_review_pending"], 0)


if __name__ == "__main__":
    unittest.main()
