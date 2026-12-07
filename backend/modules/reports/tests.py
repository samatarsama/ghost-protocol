#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit tests for the reports & marking subsystem.

Run from backend/:
    python3 -m unittest modules.reports.tests -v

Each test runs against a fresh temp directory so nothing touches the real
reports/ folder. We point RECON_REPORTS_DIR at the temp dir and reset the
store's in-memory index between tests.
"""

import os
import tempfile
import unittest

from modules.reports import export, marking, store


SOURCES = ["shodan", "subdork", "sqli", "xss", "port"]


def _seed_finding(i):
    return {
        "source": SOURCES[i % len(SOURCES)],
        "target": f"host{i % 2}.example.com",
        "title": f"Finding number {i}",
        "severity": ["info", "low", "medium", "high", "critical"][i % 5],
        "evidence": f"evidence {i}",
        "payload": f"payload-{i}",
        "response_snippet": f"HTTP/1.1 200 snippet {i}",
        "detected_at": "2026-01-01T00:00:00Z",
    }


class ReportsTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("RECON_REPORTS_DIR", None)
        store.reset_for_tests()


class TestStore(ReportsTestBase):
    def test_add_finding_returns_stable_id(self):
        f = _seed_finding(1)
        a = store.add_finding(f)
        b = store.add_finding(dict(f))
        self.assertEqual(a, b, "same content must map to same id")

    def test_dedup_bumps_seen_count(self):
        f = _seed_finding(3)
        fid = store.add_finding(f)
        store.add_finding(dict(f))
        store.add_finding(dict(f))
        rec = store.get_finding(fid)
        self.assertEqual(rec["seen_count"], 3)
        self.assertEqual(rec["first_seen"], rec["first_seen"])  # present
        self.assertIsNotNone(rec["last_seen"])

    def test_dedup_survives_reload(self):
        f = _seed_finding(4)
        fid = store.add_finding(f)
        store.add_finding(dict(f))
        store.load(force=True)  # replay the JSONL from disk
        self.assertEqual(store.get_finding(fid)["seen_count"], 2)

    def test_different_payload_is_a_new_finding(self):
        f1 = _seed_finding(5)
        f2 = dict(f1, payload="different-payload")
        self.assertNotEqual(store.add_finding(f1), store.add_finding(f2))

    def test_get_missing_finding(self):
        self.assertIsNone(store.get_finding("deadbeef0000"))

    def test_list_findings_filters(self):
        for i in range(10):
            store.add_finding(_seed_finding(i))
        all_f = store.list_findings()
        self.assertEqual(len(all_f), 10)

        # filter by target
        t0 = store.list_findings(target="host0.example.com")
        self.assertTrue(all(f["target"] == "host0.example.com" for f in t0))
        self.assertEqual(len(t0), 5)

        # filter by source
        sq = store.list_findings(source="sqli")
        self.assertTrue(all(f["source"] == "sqli" for f in sq))

        # filter by severity
        crit = store.list_findings(severity="critical")
        self.assertTrue(all(f["severity"] == "critical" for f in crit))

        # combined target + severity
        combo = store.list_findings(target="host0.example.com", severity="critical")
        for f in combo:
            self.assertEqual(f["target"], "host0.example.com")
            self.assertEqual(f["severity"], "critical")

    def test_list_findings_marked_filter(self):
        ids = [store.add_finding(_seed_finding(i)) for i in range(4)]
        marking.mark(ids[0], reason="look here")
        marked = store.list_findings(marked=True)
        unmarked = store.list_findings(marked=False)
        self.assertEqual([f["id"] for f in marked], [ids[0]])
        self.assertEqual(len(unmarked), 3)
        self.assertNotIn(ids[0], [f["id"] for f in unmarked])

    def test_list_findings_severity_sorted(self):
        for i in range(10):
            store.add_finding(_seed_finding(i))
        rows = store.list_findings()
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        keys = [order[r["severity"]] for r in rows]
        self.assertEqual(keys, sorted(keys), "must be severity-sorted critical-first")


class TestMarking(ReportsTestBase):
    def test_mark_requires_existing_finding(self):
        with self.assertRaises(ValueError):
            marking.mark("nope00000000", reason="x")

    def test_mark_rejects_bad_priority(self):
        fid = store.add_finding(_seed_finding(1))
        with self.assertRaises(ValueError):
            marking.mark(fid, reason="x", priority="supercritical")

    def test_mark_creates_record(self):
        fid = store.add_finding(_seed_finding(1))
        m = marking.mark(fid, reason="injectable", priority="high", plan="# Plan\nstep")
        self.assertEqual(m["finding_id"], fid)
        self.assertEqual(m["priority"], "high")
        self.assertEqual(m["status"], "open")
        self.assertIn("Plan", m["plan"])
        self.assertEqual(m["notes"], [])

    def test_update_mark_appends_note_history(self):
        fid = store.add_finding(_seed_finding(1))
        m = marking.mark(fid, reason="x")
        marking.update_mark(m["id"], note="first note")
        marking.update_mark(m["id"], note="second note")
        rec = marking.update_mark(m["id"], note="third note")
        texts = [n["text"] for n in rec["notes"]]
        self.assertEqual(texts, ["first note", "second note", "third note"])
        for n in rec["notes"]:
            self.assertIn("at", n)
            self.assertTrue(n["at"])

    def test_update_mark_note_history_survives_reload(self):
        fid = store.add_finding(_seed_finding(1))
        m = marking.mark(fid, reason="x")
        marking.update_mark(m["id"], note="n1")
        marking.update_mark(m["id"], note="n2")
        store.load(force=True)
        rec = store.get_mark(m["id"])
        self.assertEqual([n["text"] for n in rec["notes"]], ["n1", "n2"])

    def test_update_mark_status_and_plan(self):
        fid = store.add_finding(_seed_finding(1))
        m = marking.mark(fid, reason="x")
        rec = marking.update_mark(m["id"], status="in_progress", plan="new plan")
        self.assertEqual(rec["status"], "in_progress")
        self.assertEqual(rec["plan"], "new plan")
        # plan replaces (one document), notes append (a log)
        rec2 = marking.update_mark(m["id"], plan="newer plan")
        self.assertEqual(rec2["plan"], "newer plan")

    def test_update_mark_rejects_bad_status(self):
        fid = store.add_finding(_seed_finding(1))
        m = marking.mark(fid, reason="x")
        with self.assertRaises(ValueError):
            marking.update_mark(m["id"], status="halfway")

    def test_update_unknown_mark(self):
        with self.assertRaises(ValueError):
            marking.update_mark("mdeadbeef000", note="x")

    def test_list_marks_joins_finding_and_filters_status(self):
        f1 = store.add_finding(_seed_finding(1))
        f2 = store.add_finding(_seed_finding(2))
        m1 = marking.mark(f1, reason="a", priority="urgent")
        marking.mark(f2, reason="b", priority="low")
        marking.update_mark(m1["id"], status="done")

        allm = marking.list_marks()
        self.assertEqual(len(allm), 2)
        self.assertIsNotNone(allm[0]["finding"])
        # urgent sorts first
        self.assertEqual(allm[0]["priority"], "urgent")

        done = marking.list_marks(status="done")
        self.assertEqual(len(done), 1)
        self.assertEqual(done[0]["id"], m1["id"])


class TestExport(ReportsTestBase):
    def _seed(self):
        ids = [store.add_finding(_seed_finding(i)) for i in range(5)]
        m1 = marking.mark(ids[0], reason="sqli candidate", priority="urgent",
                          plan="# Plan\n\n- enumerate params\n- try `' OR 1=1`\n\n**Goal:** dump db")
        marking.update_mark(m1["id"], note="confirmed reflected error")
        marking.mark(ids[4], reason="open port", priority="medium",
                     plan="Check service banner and default creds.")
        return store.list_findings(), marking.list_marks()

    def test_export_json_nonempty_and_valid(self):
        import json
        findings, marks = self._seed()
        out = export.export_json(findings, marks)
        self.assertGreater(len(out), 100)
        doc = json.loads(out)
        self.assertEqual(doc["summary"]["total_findings"], 5)
        self.assertEqual(doc["summary"]["marked_count"], 2)
        self.assertEqual(len(doc["findings"]), 5)

    def test_export_markdown_nonempty(self):
        findings, marks = self._seed()
        out = export.export_markdown(findings, marks)
        self.assertGreater(len(out), 100)
        self.assertIn("# Recon Report", out)
        self.assertIn("Marked for Deeper Testing", out)
        self.assertIn("Finding number 0", out)

    def test_export_html_nonempty_and_has_marks(self):
        findings, marks = self._seed()
        out = export.export_html(findings, marks)
        self.assertGreater(len(out), 1000)
        self.assertIn("<!DOCTYPE html>", out)
        self.assertIn("DEEP TEST", out)
        self.assertIn("Finding number 0", out)
        # plan markdown rendered to HTML, not left as raw markdown
        self.assertIn("<li>enumerate params</li>", out)
        self.assertIn("<strong>Goal:</strong>", out)

    def test_md_to_html_escapes(self):
        out = export.md_to_html("a <script>alert(1)</script> b")
        self.assertNotIn("<script>", out)
        self.assertIn("&lt;script&gt;", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
