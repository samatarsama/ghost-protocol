#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit tests for the assets subsystem.

Run from backend/:
    python3 -m unittest modules.assets.tests -v

The import sweep is tested with mocked other modules: we seed a
findings.jsonl / subdork_results.jsonl in the temp reports dir and leave the
search store absent, so the sweep exercises the file-based paths without any
sibling module being loaded.
"""

import json
import os
import tempfile
import unittest

from modules.assets import store


class AssetsTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("RECON_REPORTS_DIR", None)
        store.reset_for_tests()

    def _write_jsonl(self, name, rows):
        path = os.path.join(self._tmp.name, name)
        with open(path, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        return path


class TestCrud(AssetsTestBase):
    def test_add_returns_prefixed_id(self):
        aid = store.add_asset({"kind": "domain", "value": "example.com", "source": "manual"})
        self.assertTrue(aid.startswith("ast_"))
        rec = store.get(aid)
        self.assertEqual(rec["value"], "example.com")
        self.assertEqual(rec["kind"], "domain")

    def test_stable_id_for_same_triple(self):
        a = store.add_asset({"kind": "ip", "value": "1.2.3.4", "workspace_id": "ws_1"})
        b = store.add_asset({"kind": "ip", "value": "1.2.3.4", "workspace_id": "ws_1"})
        self.assertEqual(a, b)

    def test_workspace_changes_id(self):
        a = store.add_asset({"kind": "ip", "value": "1.2.3.4", "workspace_id": "ws_1"})
        b = store.add_asset({"kind": "ip", "value": "1.2.3.4", "workspace_id": "ws_2"})
        self.assertNotEqual(a, b)

    def test_dedup_bumps_last_seen_and_merges(self):
        aid = store.add_asset({"kind": "domain", "value": "x.com", "source": "subdork",
                               "tags": ["a"], "metadata": {"k1": 1}})
        first = store.get(aid)["last_seen_at"]
        store.add_asset({"kind": "domain", "value": "x.com", "source": "subdork",
                         "tags": ["b"], "metadata": {"k2": 2}})
        rec = store.get(aid)
        self.assertEqual(sorted(rec["tags"]), ["a", "b"])
        self.assertEqual(rec["metadata"], {"k1": 1, "k2": 2})
        self.assertGreaterEqual(rec["last_seen_at"], first)

    def test_dedup_keeps_higher_confidence(self):
        aid = store.add_asset({"kind": "domain", "value": "x.com", "confidence": "low"})
        store.add_asset({"kind": "domain", "value": "x.com", "confidence": "high"})
        self.assertEqual(store.get(aid)["confidence"], "high")

    def test_dedup_survives_reload(self):
        aid = store.add_asset({"kind": "domain", "value": "x.com"})
        store.add_asset({"kind": "domain", "value": "x.com", "tags": ["t"]})
        store.load(force=True)
        self.assertEqual(store.get(aid)["tags"], ["t"])

    def test_list_filters(self):
        store.add_asset({"kind": "domain", "value": "a.com", "source": "subdork", "workspace_id": "w1", "tags": ["x"]})
        store.add_asset({"kind": "ip", "value": "9.9.9.9", "source": "shodan", "workspace_id": "w2"})
        store.add_asset({"kind": "url", "value": "http://a.com/p", "source": "crawler", "workspace_id": "w1"})
        self.assertEqual(len(store.list_assets(kind="domain")), 1)
        self.assertEqual(len(store.list_assets(source="shodan")), 1)
        self.assertEqual(len(store.list_assets(workspace_id="w1")), 2)
        self.assertEqual(len(store.list_assets(tag="x")), 1)
        self.assertEqual(len(store.list_assets(query="9.9.9")), 1)
        self.assertEqual(len(store.list_assets(limit=2)), 2)

    def test_update(self):
        aid = store.add_asset({"kind": "domain", "value": "a.com"})
        rec = store.update(aid, tags=["flagged"], notes="look here", confidence="high")
        self.assertEqual(rec["tags"], ["flagged"])
        self.assertEqual(rec["notes"], "look here")
        self.assertEqual(rec["confidence"], "high")
        self.assertIsNone(store.update("ast_nope", notes="x"))


class TestGraphStats(AssetsTestBase):
    def test_graph_parent_chain(self):
        root = store.add_asset({"kind": "domain", "value": "example.com"})
        sub = store.add_asset({"kind": "subdomain", "value": "a.example.com", "parent_id": root})
        store.add_asset({"kind": "url", "value": "http://a.example.com/x", "parent_id": sub})
        g = store.graph()
        self.assertEqual(len(g["nodes"]), 3)
        self.assertEqual(len(g["edges"]), 2)

    def test_graph_rooted_subtree(self):
        root = store.add_asset({"kind": "domain", "value": "example.com"})
        sub = store.add_asset({"kind": "subdomain", "value": "a.example.com", "parent_id": root})
        store.add_asset({"kind": "url", "value": "http://a.example.com/x", "parent_id": sub})
        store.add_asset({"kind": "domain", "value": "unrelated.com"})
        g = store.graph(root=root)
        vals = {n["value"] for n in g["nodes"]}
        self.assertIn("example.com", vals)
        self.assertIn("a.example.com", vals)
        self.assertNotIn("unrelated.com", vals)

    def test_stats(self):
        store.add_asset({"kind": "domain", "value": "a.com", "source": "subdork"})
        store.add_asset({"kind": "domain", "value": "b.com", "source": "subdork"})
        store.add_asset({"kind": "ip", "value": "1.1.1.1", "source": "shodan"})
        s = store.stats()
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["by_kind"]["domain"], 2)
        self.assertEqual(s["by_source"]["shodan"], 1)


class TestImportSweep(AssetsTestBase):
    def test_sweep_findings_file(self):
        self._write_jsonl("findings.jsonl", [
            {"id": "f1", "source": "subdork", "target": "a.example.com", "severity": "info"},
            {"id": "f2", "source": "shodan", "target": "1.2.3.4", "severity": "medium"},
            {"id": "f3", "source": "owasp", "target": "http://example.com/x", "severity": "high"},
        ])
        summary = store.import_from_sources()
        self.assertEqual(summary["findings"], 3)
        kinds = {a["kind"] for a in store.list_assets()}
        self.assertIn("subdomain", kinds)
        self.assertIn("ip", kinds)
        self.assertIn("url", kinds)

    def test_sweep_subdork_results_file(self):
        self._write_jsonl("subdork_results.jsonl", [
            {"host": "mail.example.com", "sources": ["crt.sh"]},
            {"subdomain": "vpn.example.com"},
        ])
        summary = store.import_from_sources()
        self.assertEqual(summary["subdomains"], 2)
        vals = {a["value"] for a in store.list_assets()}
        self.assertIn("mail.example.com", vals)
        self.assertIn("vpn.example.com", vals)

    def test_sweep_is_idempotent(self):
        self._write_jsonl("findings.jsonl", [
            {"id": "f1", "source": "subdork", "target": "a.example.com"},
        ])
        store.import_from_sources()
        n1 = len(store.list_assets())
        store.import_from_sources()
        n2 = len(store.list_assets())
        self.assertEqual(n1, n2, "re-sweeping must not create duplicate assets")

    def test_sweep_tags_workspace(self):
        self._write_jsonl("findings.jsonl", [
            {"id": "f1", "source": "subdork", "target": "a.example.com"},
        ])
        store.import_from_sources(workspace_id="ws_abc")
        rows = store.list_assets(workspace_id="ws_abc")
        self.assertEqual(len(rows), 1)

    def test_sweep_empty_is_safe(self):
        summary = store.import_from_sources()
        self.assertEqual(summary["created_or_bumped"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
