"""Offline unit tests for the dork catalog + /api/dorks routes.

    cd backend && python3 -m unittest modules.recon.tests_dorks -v

No network, no API key. Route scope-refusal is exercised by calling the route
handlers directly after setting a current scope (no HTTP test client needed).
"""
import unittest

from . import dork_catalog as dc

# Routes + scope are importable whether the app runs from backend/ or root.
try:
    import scope as scope_mod
    from routes import dorks as dork_routes
except ImportError:  # pragma: no cover
    from backend import scope as scope_mod  # type: ignore
    from backend.routes import dorks as dork_routes  # type: ignore


class CatalogCoverage(unittest.TestCase):
    def test_minimum_size(self):
        self.assertGreaterEqual(len(dc.CATALOG), 200, "need >=200 dorks")

    def test_minimum_categories(self):
        cats = {d["category"] for d in dc.CATALOG}
        self.assertGreaterEqual(len(cats), 15, "need >=15 categories")

    def test_every_category_has_meta_and_dorks(self):
        counts = {c["slug"]: c["count"] for c in dc.list_categories()}
        for d in dc.CATALOG:
            self.assertIn(d["category"], dc.CATEGORY_META,
                          f"{d['id']} uses unknown category {d['category']}")
        for slug, count in counts.items():
            self.assertGreater(count, 0, f"category {slug} has no dorks")

    def test_unique_ids(self):
        ids = [d["id"] for d in dc.CATALOG]
        self.assertEqual(len(ids), len(set(ids)), "duplicate dork ids")

    def test_entry_shape(self):
        required = {"id", "category", "title", "description", "google_query",
                    "bing_query", "severity", "tags", "requires_target"}
        for d in dc.CATALOG:
            self.assertTrue(required.issubset(d), f"{d['id']} missing keys")
            self.assertIn(d["severity"], dc.SEVERITIES)
            self.assertIsInstance(d["tags"], list)
            self.assertIsInstance(d["requires_target"], bool)

    def test_bing_has_no_inurl(self):
        # Bing lacks inurl:/intext:, so Bing variants must not use them.
        for d in dc.CATALOG:
            self.assertNotIn("inurl:", d["bing_query"], f"{d['id']} bing uses inurl:")
            self.assertNotIn("intext:", d["bing_query"], f"{d['id']} bing uses intext:")

    def test_has_targetless_dorks(self):
        wide = [d for d in dc.CATALOG if not d["requires_target"]]
        self.assertGreaterEqual(len(wide), 1, "need some targetless wide-net dorks")
        for d in wide:
            self.assertNotIn("{d}", d["google_query"], f"{d['id']} is targetless but uses {{d}}")


class SearchFacets(unittest.TestCase):
    def test_search_by_query(self):
        hits = dc.search_dorks("login")
        self.assertTrue(hits)
        self.assertTrue(all("login" in (
            h["title"] + h["description"] + " ".join(h["tags"]) +
            h["google_query"] + h["bing_query"] + h["id"]).lower() for h in hits))

    def test_search_by_category(self):
        hits = dc.search_dorks("", category="config_files")
        self.assertTrue(hits)
        self.assertTrue(all(h["category"] == "config_files" for h in hits))

    def test_search_by_severity(self):
        hits = dc.search_dorks("", severity="high")
        self.assertTrue(hits)
        self.assertTrue(all(h["severity"] == "high" for h in hits))

    def test_search_by_tag(self):
        hits = dc.search_dorks("", tags=["secrets"])
        self.assertTrue(hits)
        self.assertTrue(all("secrets" in [t.lower() for t in h["tags"]] for h in hits))

    def test_combined_facets_and(self):
        hits = dc.search_dorks("", category="secrets_credentials", severity="high")
        self.assertTrue(hits)
        for h in hits:
            self.assertEqual(h["category"], "secrets_credentials")
            self.assertEqual(h["severity"], "high")

    def test_no_match(self):
        self.assertEqual(dc.search_dorks("zzz-not-a-real-term-xyz"), [])


class Builders(unittest.TestCase):
    def test_build_queries_substitutes_domain(self):
        qs = dc.build_queries("config-01", "example.com", "google")
        self.assertEqual(len(qs), 1)
        self.assertIn("example.com", qs[0]["query"])
        self.assertNotIn("{d}", qs[0]["query"])
        self.assertTrue(qs[0]["url"].startswith("https://www.google.com/search?q="))
        self.assertFalse(qs[0]["placeholder_unfilled"])

    def test_build_queries_both_engines(self):
        qs = dc.build_queries("login-pages-01", "example.com", "both")
        engines = {q["engine"] for q in qs}
        self.assertEqual(engines, {"google", "bing"})

    def test_build_queries_no_domain_leaves_placeholder(self):
        qs = dc.build_queries("config-01", None, "google")
        self.assertIn("{d}", qs[0]["query"])
        self.assertIsNone(qs[0]["url"])
        self.assertTrue(qs[0]["placeholder_unfilled"])

    def test_targetless_builds_url_without_domain(self):
        qs = dc.build_queries("config-12", None, "google")  # requires_target false
        self.assertIsNotNone(qs[0]["url"])
        self.assertFalse(qs[0]["placeholder_unfilled"])

    def test_build_all_category(self):
        items = dc.build_all("config_files", "example.com", "google")
        self.assertTrue(items)
        self.assertTrue(all(it["queries"] for it in items))

    def test_build_many_skips_unknown(self):
        items = dc.build_many(["config-01", "does-not-exist"], "example.com", "google")
        self.assertEqual(len(items), 1)

    def test_unknown_id_raises(self):
        with self.assertRaises(ValueError):
            dc.build_queries("nope", "example.com")

    def test_unknown_engine_raises(self):
        with self.assertRaises(ValueError):
            dc.build_queries("config-01", "example.com", "ftp")

    def test_unknown_category_raises(self):
        with self.assertRaises(ValueError):
            dc.build_all("not_a_category", "example.com")


class RouteScopeEnforcement(unittest.TestCase):
    def setUp(self):
        self._prev = scope_mod.get_current_scope()
        sc = scope_mod.Scope(owner="t", hosts=["example.com", "127.0.0.1"],
                             ports=[80, 443], url_prefixes=[])
        scope_mod.set_current_scope(sc)

    def tearDown(self):
        scope_mod.set_current_scope(self._prev)

    def _status(self, resp):
        # Route returns either a dict (200) or a JSONResponse (error).
        return getattr(resp, "status_code", 200)

    def test_in_scope_build_ok(self):
        resp = dork_routes.build(dork_routes.BuildBody(
            ids=["config-01"], domain="example.com", engine="google"))
        self.assertEqual(self._status(resp), 200)
        self.assertEqual(resp["count"], 1)
        self.assertIn("example.com", resp["items"][0]["queries"][0]["query"])

    def test_out_of_scope_build_refused(self):
        resp = dork_routes.build(dork_routes.BuildBody(
            ids=["config-01"], domain="evil.com", engine="google"))
        self.assertEqual(self._status(resp), 403)

    def test_out_of_scope_build_category_refused(self):
        resp = dork_routes.build_category(dork_routes.BuildCategoryBody(
            category="config_files", domain="evil.com"))
        self.assertEqual(self._status(resp), 403)

    def test_in_scope_build_category_ok(self):
        resp = dork_routes.build_category(dork_routes.BuildCategoryBody(
            category="config_files", domain="127.0.0.1"))
        self.assertEqual(self._status(resp), 200)
        self.assertTrue(resp["count"] >= 1)

    def test_no_domain_always_allowed(self):
        # Targetless / template builds don't need scope.
        resp = dork_routes.build(dork_routes.BuildBody(
            ids=["config-12"], domain=None, engine="google"))
        self.assertEqual(self._status(resp), 200)

    def test_single_dork_out_of_scope_refused(self):
        resp = dork_routes.get_one("config-01", domain="evil.com", engine="google")
        self.assertEqual(self._status(resp), 403)

    def test_single_targetless_dork_ignores_scope(self):
        # requires_target false -> scope not checked even with a domain given
        resp = dork_routes.get_one("config-12", domain="evil.com", engine="google")
        self.assertEqual(self._status(resp), 200)

    def test_export_out_of_scope_refused(self):
        resp = dork_routes.export(domain="evil.com", category="config_files",
                                  ids=None, engine="google", target=None, format="txt")
        self.assertEqual(self._status(resp), 403)


if __name__ == "__main__":
    unittest.main()
