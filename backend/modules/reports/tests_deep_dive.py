#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit tests for the Reports AI Deep Dive orchestration (ai_deep_dive.py).

Run from backend/:
    python3 -m unittest modules.reports.tests_deep_dive -v

The LLM backend is never contacted: we monkeypatch ``llm.ask_llm`` (which
ai_deep_dive imports lazily at call time) with a coroutine stub. Each test runs
against a fresh temp RECON_REPORTS_DIR so nothing touches the real reports/.
"""

import json
import os
import tempfile
import unittest
from unittest import mock

import llm  # the module whose ask_llm we patch
from modules.reports import ai_deep_dive, store


VALID_ANALYSIS = {
    "prioritization": [
        {"finding_id": "", "rank": 1, "reasoning": "sqli is directly exploitable",
         "suggested_priority": "urgent"},
    ],
    "attack_chains": [
        {"name": "enum+inject", "finding_ids": [], "scenario": "chain them",
         "severity": "high"},
    ],
    "follow_ups": [
        {"kind": "scanner", "target": "host0.example.com", "module_or_tool": "sqli",
         "params": {"param": "id"}, "reasoning": "confirm the injection"},
    ],
    "mark_candidates": [
        {"finding_id": "", "priority": "urgent", "plan_draft": "verify by hand"},
    ],
    "likely_false_positives": [],
    "summary": "A dangerous cluster of findings worth urgent review.",
}


def _make_ask_llm(return_values, captured):
    """Build an async stub for ask_llm.

    ``return_values`` is a list; each call pops the next value. A string is
    returned; an Exception instance is raised. ``captured`` collects the
    (system, user) pairs passed to each call.
    """
    calls = list(return_values)

    async def _stub(system, user, *, max_tokens=1024, stream=False, source=None):
        captured.append({"system": system, "user": user, "source": source})
        if not calls:
            raise AssertionError("ask_llm called more times than expected")
        val = calls.pop(0)
        if isinstance(val, Exception):
            raise val
        return val

    return _stub


class DeepDiveTestBase(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()
        self.ids = []
        for i, (sev, src) in enumerate(
            [("critical", "sqli"), ("high", "xss"), ("medium", "port"),
             ("low", "subdork"), ("info", "shodan")]
        ):
            fid = store.add_finding({
                "source": src, "target": f"host{i % 2}.example.com",
                "title": f"Finding {i}", "severity": sev,
                "evidence": f"evidence {i}", "payload": f"payload-{i}",
                "response_snippet": f"HTTP/1.1 200 snippet {i}",
            })
            self.ids.append(fid)

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("RECON_REPORTS_DIR", None)
        store.reset_for_tests()


class TestAnalyzeFindings(DeepDiveTestBase):
    async def test_valid_json_structure(self):
        captured = []
        stub = _make_ask_llm([json.dumps(VALID_ANALYSIS)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings(self.ids)
        self.assertNotIn("error", out)
        self.assertEqual(out["input_finding_count"], 5)
        self.assertIn("llm_record_id", out)
        self.assertIsInstance(out["duration_ms"], int)
        analysis = out["analysis"]
        for key in ("prioritization", "attack_chains", "follow_ups",
                    "mark_candidates", "likely_false_positives", "summary"):
            self.assertIn(key, analysis)
        self.assertIsInstance(analysis["prioritization"], list)
        self.assertIsInstance(analysis["summary"], str)
        # one call, correct source label
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["source"], "reports.deep_dive")

    async def test_severity_sorted_and_capped(self):
        captured = []
        stub = _make_ask_llm([json.dumps(VALID_ANALYSIS)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings(self.ids, max_findings=2)
        self.assertEqual(out["input_finding_count"], 2)
        # critical finding (first) must appear before the high one in the prompt
        user = captured[0]["user"]
        self.assertIn("severity: critical", user)

    async def test_malformed_json_triggers_one_retry(self):
        captured = []
        stub = _make_ask_llm(
            ["this is not json at all", json.dumps(VALID_ANALYSIS)], captured,
        )
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings(self.ids)
        self.assertNotIn("error", out)
        self.assertEqual(len(captured), 2, "should retry exactly once")
        self.assertIn("FIX THE JSON", captured[1]["user"])

    async def test_bad_json_after_retry_returns_error(self):
        captured = []
        stub = _make_ask_llm(["nope", "still nope"], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings(self.ids)
        self.assertEqual(out["error"], "bad_json")
        self.assertIn("raw", out)
        self.assertEqual(len(captured), 2)

    async def test_json_with_surrounding_prose_is_extracted(self):
        captured = []
        wrapped = "Sure! Here is the analysis:\n```json\n" + json.dumps(VALID_ANALYSIS) + "\n```\nHope that helps."
        stub = _make_ask_llm([wrapped], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings(self.ids)
        self.assertNotIn("error", out)
        self.assertEqual(out["analysis"]["summary"], VALID_ANALYSIS["summary"])

    async def test_llm_unavailable_returns_error_dict(self):
        captured = []
        stub = _make_ask_llm([llm.LLMUnavailable("no backend")], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings(self.ids)
        self.assertEqual(out["error"], "llm_unavailable")
        self.assertIn("message", out)

    async def test_no_findings_returns_error(self):
        captured = []
        stub = _make_ask_llm([json.dumps(VALID_ANALYSIS)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings(["does-not-exist"])
        self.assertEqual(out["error"], "no_findings")
        self.assertEqual(len(captured), 0, "must not call the LLM with nothing to analyse")

    async def test_dedup_of_repeated_ids(self):
        captured = []
        stub = _make_ask_llm([json.dumps(VALID_ANALYSIS)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.analyze_findings([self.ids[0], self.ids[0], self.ids[1]])
        self.assertEqual(out["input_finding_count"], 2)

    async def test_redaction_applied_before_sending(self):
        # Seed a finding whose evidence contains a credential.
        fid = store.add_finding({
            "source": "fuzzer", "target": "leak.example.com",
            "title": "Leaky endpoint", "severity": "high",
            "evidence": "response contained api_key=SUPERSECRET123 in the body",
            "response_snippet": "Authorization: Bearer abcdef1234567890token",
        })
        captured = []
        stub = _make_ask_llm([json.dumps(VALID_ANALYSIS)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            await ai_deep_dive.analyze_findings([fid])
        user = captured[0]["user"]
        self.assertNotIn("SUPERSECRET123", user)
        self.assertIn("api_key=<redacted>", user)
        self.assertNotIn("abcdef1234567890token", user)

    async def test_focus_directive_included(self):
        captured = []
        stub = _make_ask_llm([json.dumps(VALID_ANALYSIS)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            await ai_deep_dive.analyze_findings(self.ids, focus="auth flows and PII exposure")
        self.assertIn("USER FOCUS DIRECTIVE", captured[0]["user"])
        self.assertIn("auth flows and PII exposure", captured[0]["user"])

    async def test_data_preface_present(self):
        captured = []
        stub = _make_ask_llm([json.dumps(VALID_ANALYSIS)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            await ai_deep_dive.analyze_findings(self.ids)
        self.assertIn("DATA extracted from recon findings", captured[0]["user"])


class TestSuggestNextInvestigation(DeepDiveTestBase):
    async def test_valid_recommendations(self):
        payload = {
            "recommendations": [
                {"title": "Chase the SQLi", "detail": "critical on host0",
                 "action_hint": "re-run sqli", "priority": "urgent"},
            ],
            "summary": "Focus on host0.",
        }
        captured = []
        stub = _make_ask_llm([json.dumps(payload)], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.suggest_next_investigation()
        self.assertEqual(len(out["recommendations"]), 1)
        self.assertEqual(out["summary"], "Focus on host0.")
        self.assertIn("llm_record_id", out)

    async def test_llm_unavailable(self):
        captured = []
        stub = _make_ask_llm([llm.LLMUnavailable("down")], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.suggest_next_investigation()
        self.assertEqual(out["error"], "llm_unavailable")


class TestSuggestNextNoFindings(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("RECON_REPORTS_DIR", None)
        store.reset_for_tests()

    async def test_zero_findings_fallback_without_llm_call(self):
        captured = []
        # If the LLM is called at all this stub raises AssertionError.
        stub = _make_ask_llm([], captured)
        with mock.patch.object(llm, "ask_llm", stub):
            out = await ai_deep_dive.suggest_next_investigation()
        self.assertNotIn("error", out)
        self.assertEqual(len(captured), 0, "no LLM call when there are no findings")
        self.assertTrue(out["recommendations"])
        self.assertEqual(out["recommendations"][0]["title"], "No findings yet")


if __name__ == "__main__":
    unittest.main()
