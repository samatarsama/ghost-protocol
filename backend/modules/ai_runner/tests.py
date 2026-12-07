#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tests.py -- unit tests for the AI Engagement Runner.

Run from backend/::

    python -I -m pytest modules/ai_runner/tests.py -q
    # or, without pytest:
    python -I modules/ai_runner/tests.py

Everything runs offline: the LLM is monkeypatched and tool dispatch is faked, so
no network, no model credentials, and no live server are needed.
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import unittest

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

# Isolate all JSONL stores in a scratch dir before importing the modules.
_TMP = tempfile.mkdtemp(prefix="ai_runner_tests_")
os.environ["RECON_REPORTS_DIR"] = _TMP

import scope as scope_mod  # noqa: E402

from modules.ai_runner import planner, runner, store, tools_catalog  # noqa: E402
from modules.ai_runner.models import RunConfig  # noqa: E402
from modules.engagements import store as eng_store  # noqa: E402


def run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


def _loaded_scope():
    return scope_mod.Scope(
        owner="t@local", hosts=["127.0.0.1", "localhost"],
        ports=[80, 443, "8000-9100"],
        url_prefixes=["http://127.0.0.1:", "http://localhost:"],
    )


class ToolValidationTests(unittest.TestCase):
    def test_forbidden_denied(self):
        d, _ = tools_catalog.validate_tool_call("scope_set_bypass", {}, "autonomous")
        self.assertEqual(d, "deny")
        d, _ = tools_catalog.validate_tool_call("engagement_delete", {}, "autonomous")
        self.assertEqual(d, "deny")

    def test_unknown_denied(self):
        d, _ = tools_catalog.validate_tool_call("rm_rf_slash", {}, "autonomous")
        self.assertEqual(d, "deny")

    def test_safe_allowed(self):
        d, _ = tools_catalog.validate_tool_call("scope_check", {"host": "x"}, "autonomous")
        self.assertEqual(d, "allow")
        d, _ = tools_catalog.validate_tool_call("recon_subdomains", {}, "approve_each")
        self.assertEqual(d, "allow")

    def test_destructive_requires_approval_in_approve_each(self):
        d, _ = tools_catalog.validate_tool_call("reports_mark", {}, "approve_each")
        self.assertEqual(d, "approve")
        d, _ = tools_catalog.validate_tool_call("notification_publish", {}, "autonomous")
        self.assertEqual(d, "approve")

    def test_marks_allowed_in_autonomous_with_marks(self):
        d, _ = tools_catalog.validate_tool_call("reports_mark", {}, "autonomous_with_marks")
        self.assertEqual(d, "allow")
        # but other destructive still needs approval in that mode
        d, _ = tools_catalog.validate_tool_call("notification_publish", {}, "autonomous_with_marks")
        self.assertEqual(d, "approve")

    def test_plan_only_executes_nothing(self):
        d, _ = tools_catalog.validate_tool_call("reports_mark", {}, "plan_only")
        self.assertEqual(d, "deny")

    def test_modkit_poc_is_destructive(self):
        # poc-kind module -> destructive -> approve in autonomous.
        args = {"module_id": "poc/open_redirect"}
        self.assertTrue(tools_catalog.is_poc_modkit(args))
        d, _ = tools_catalog.validate_tool_call("modkit_run", args, "autonomous")
        self.assertEqual(d, "approve")
        # non-poc modkit -> safe -> allow.
        args2 = {"module_id": "discovery/tls_info"}
        self.assertFalse(tools_catalog.is_poc_modkit(args2))
        d, _ = tools_catalog.validate_tool_call("modkit_run", args2, "autonomous")
        self.assertEqual(d, "allow")

    def test_no_bypass_tool_in_manifest(self):
        # Invariant #2/#3: nothing bypass/delete/settings/purge is dispatchable.
        for name in tools_catalog.FORBIDDEN_TOOLS:
            self.assertNotIn(name, tools_catalog.TOOL_MANIFEST)
        for name in tools_catalog.TOOL_MANIFEST:
            self.assertNotIn("bypass", name)
            self.assertNotIn("delete", name)


class _Harness(unittest.TestCase):
    """Shared setup: a fresh engagement, loaded scope, faked LLM + dispatcher."""

    def setUp(self):
        store.reset_for_tests()
        runner.reset_time_fn()
        runner.set_dispatcher(None)
        eng_store.reset_for_tests()
        scope_mod.set_current_scope(_loaded_scope())
        scope_mod.set_bypass(False)
        self.eid = eng_store.add_engagement({
            "name": "T " + os.urandom(4).hex(), "category": "web",
            "goals": [{"title": "probe", "kind": "scan", "target": "http://127.0.0.1:8000/"}],
        })
        self.dispatched = []
        self._orig_pick = planner.pick_next_step

    def tearDown(self):
        planner.pick_next_step = self._orig_pick
        runner.set_dispatcher(None)
        runner.reset_time_fn()
        scope_mod.set_bypass(False)

    def fake_dispatch(self, result, code=200):
        async def _d(method, path, *, query=None, body=None, headers=None):
            self.dispatched.append({"method": method, "path": path,
                                    "query": query, "body": body, "headers": headers})
            return {"status_code": code, "json": result, "text": ""}
        runner.set_dispatcher(_d)

    def fake_pick(self, scripted):
        """scripted: list of proposal dicts, one per pick call, then done."""
        calls = {"i": 0}

        async def _pick(eng_state, recent, tools):
            i = calls["i"]
            calls["i"] += 1
            if i < len(scripted):
                return scripted[i]
            return {"tool": "", "args": {}, "goal_id": "", "reasoning": "", "done": True}
        planner.pick_next_step = _pick
        return calls

    def cfg(self, **kw):
        base = dict(engagement_id=self.eid, mode="autonomous", max_minutes=30,
                    max_llm_calls=40, max_tool_calls=60, pause_on_critical=False)
        base.update(kw)
        return RunConfig(**base)


class StartPreconditionTests(_Harness):
    def test_scope_mandatory(self):
        scope_mod.set_current_scope(None)
        with self.assertRaises(runner.RunStartError):
            run(runner.start_run(self.eid, self.cfg()))

    def test_goals_required(self):
        eid = eng_store.add_engagement({"name": "nogoals", "category": "web"})
        with self.assertRaises(runner.RunStartError):
            run(runner.start_run(eid, RunConfig(engagement_id=eid)))

    def test_one_active_run_per_engagement(self):
        self.fake_pick([{"tool": "scope_check", "args": {"host": "127.0.0.1"},
                         "goal_id": "", "reasoning": "r", "done": False}])
        self.fake_dispatch({"ok": True})
        # First start, then immediately try a second before the first finishes.

        async def scenario():
            # A pick that blocks so the first run stays active.
            gate = asyncio.Event()

            async def _slow_pick(*a, **k):
                await gate.wait()
                return {"done": True}
            planner.pick_next_step = _slow_pick
            rid = await runner.start_run(self.eid, self.cfg())
            await asyncio.sleep(0)
            with self.assertRaises(runner.ActiveRunExists):
                await runner.start_run(self.eid, self.cfg())
            gate.set()
            await store.get_task(rid)
            return rid
        run(scenario())


class LoopTests(_Harness):
    def test_two_safe_steps_execute(self):
        self.fake_pick([
            {"tool": "scope_check", "args": {"host": "127.0.0.1"},
             "goal_id": "g", "reasoning": "check scope", "done": False},
            {"tool": "search_overview", "args": {},
             "goal_id": "g", "reasoning": "overview", "done": False},
        ])
        self.fake_dispatch({"ok": True, "n": 1})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg())
            await store.get_task(rid)
            return store.load(rid)
        snap = run(scenario())
        self.assertEqual(snap["status"], "completed")
        executed = [s for s in snap["steps"] if s["outcome"] == "executed"]
        self.assertEqual(len(executed), 2)
        self.assertEqual(snap["budget_used"]["tool_calls"], 2)
        # scope verdict recorded for the target-bound tool
        sc = next(s for s in snap["steps"] if s["tool"] == "scope_check")
        self.assertEqual(sc["scope_verdict"], "in_scope")

    def test_out_of_scope_denied(self):
        self.fake_pick([
            {"tool": "scanner_sqli", "args": {"url": "http://evil.example/x"},
             "goal_id": "g", "reasoning": "oob", "done": False},
        ])
        self.fake_dispatch({"ok": True})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg())
            await store.get_task(rid)
            return store.load(rid)
        snap = run(scenario())
        step = snap["steps"][0]
        self.assertEqual(step["scope_verdict"], "out_of_scope")
        self.assertEqual(step["outcome"], "denied")
        # nothing was dispatched for the out-of-scope target
        self.assertFalse(any(d["path"].endswith("/sqli") for d in self.dispatched))

    def test_bypass_logs_but_runs(self):
        scope_mod.set_bypass(True, reason="test engagement", confirm="SKRU AV")
        self.fake_pick([
            {"tool": "scanner_sqli", "args": {"url": "http://anything.example/x"},
             "goal_id": "g", "reasoning": "bp", "done": False},
        ])
        self.fake_dispatch({"ok": True})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg())
            await store.get_task(rid)
            return store.load(rid)
        snap = run(scenario())
        step = snap["steps"][0]
        self.assertEqual(step["scope_verdict"], "bypass_on")
        self.assertEqual(step["outcome"], "executed")

    def test_budget_minutes_stops(self):
        # Fake clock that jumps past the minute budget on the 2nd read.
        ticks = {"t": 0.0}

        def clock():
            ticks["t"] += 60.0 * 20  # +20 minutes each read
            return ticks["t"]
        runner.set_time_fn(clock)
        self.fake_pick([
            {"tool": "search_overview", "args": {}, "goal_id": "g",
             "reasoning": "x", "done": False}
        ] * 50)
        self.fake_dispatch({"ok": True})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg(max_minutes=30))
            await store.get_task(rid)
            return store.load(rid)
        snap = run(scenario())
        self.assertEqual(snap["status"], "completed")
        self.assertIn("max_minutes", snap["stop_reason"])

    def test_budget_tool_calls_stops(self):
        self.fake_pick([
            {"tool": "search_overview", "args": {}, "goal_id": "g",
             "reasoning": "x", "done": False}
        ] * 50)
        self.fake_dispatch({"ok": True})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg(max_tool_calls=3))
            await store.get_task(rid)
            return store.load(rid)
        snap = run(scenario())
        self.assertEqual(snap["status"], "completed")
        self.assertIn("max_tool_calls", snap["stop_reason"])
        self.assertLessEqual(snap["budget_used"]["tool_calls"], 3)

    def test_stop_is_immediate(self):
        async def scenario():
            gate = asyncio.Event()
            started = asyncio.Event()

            async def _slow_pick(*a, **k):
                started.set()
                await gate.wait()
                return {"done": True}
            planner.pick_next_step = _slow_pick
            rid = await runner.start_run(self.eid, self.cfg())
            await started.wait()
            res = await runner.stop_run(rid)   # cancels the task
            return store.load(rid), res
        snap, _ = run(scenario())
        self.assertEqual(snap["status"], "stopped")

    def test_approval_flow_wait_then_approve(self):
        self.fake_pick([
            {"tool": "reports_mark", "args": {"target": "http://127.0.0.1:8000/",
             "title": "x", "source": "ai_recon"},
             "goal_id": "g", "reasoning": "mark it", "done": False},
        ])
        self.fake_dispatch({"mark_id": "m_123"})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg(mode="approve_each"))
            await store.get_task(rid)                 # loop pauses for approval
            mid = store.load(rid)
            res = await runner.approve_run(rid, True, "ok")
            await store.get_task(rid)                 # resumed loop runs to done
            return mid, store.load(rid), res
        waiting, final, _ = run(scenario())
        self.assertEqual(waiting["status"], "waiting_approval")
        self.assertIsNotNone(waiting["pending_approval"])
        self.assertEqual(final["status"], "completed")
        # The approved step executes after the OK; its note records the approval.
        mark_step = next(s for s in final["steps"] if s["tool"] == "reports_mark")
        self.assertEqual(mark_step["outcome"], "executed")
        self.assertEqual(mark_step["note"], "ok")            # the approval note
        self.assertIsNone(final["pending_approval"])
        self.assertTrue(any(d["path"].endswith("/mark") for d in self.dispatched))

    def test_approval_reject_does_not_dispatch(self):
        self.fake_pick([
            {"tool": "notification_publish", "args": {"title": "hi"},
             "goal_id": "g", "reasoning": "notify", "done": False},
        ])
        self.fake_dispatch({"ok": True})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg(mode="approve_each"))
            await store.get_task(rid)
            await runner.approve_run(rid, False, "no")
            await store.get_task(rid)
            return store.load(rid)
        snap = run(scenario())
        rejected = [s for s in snap["steps"] if s["outcome"] == "rejected"]
        self.assertTrue(rejected)
        self.assertFalse(any("notifications" in d["path"] for d in self.dispatched))

    def test_critical_pauses(self):
        self.fake_pick([
            {"tool": "owasp_scan", "args": {"url": "http://127.0.0.1:8000/"},
             "goal_id": "g", "reasoning": "scan", "done": False},
        ])
        self.fake_dispatch({"findings": [{"severity": "critical", "title": "rce"}]})

        async def scenario():
            rid = await runner.start_run(self.eid, self.cfg(pause_on_critical=True))
            await store.get_task(rid)
            return store.load(rid)
        snap = run(scenario())
        self.assertEqual(snap["status"], "paused")
        self.assertTrue(snap["steps"][0]["critical"])


class PlannerTests(_Harness):
    def test_compose_parses_valid_json(self):
        import llm as llm_mod

        async def fake_ask(system, user, **k):
            return ('{"name":"Login audit","description":"d","category":"web",'
                    '"goals":[{"title":"test login","kind":"scan",'
                    '"target":"http://127.0.0.1:8000/login","required_count":2}]}')
        orig = llm_mod.ask_llm
        llm_mod.ask_llm = fake_ask
        planner.ask_llm = fake_ask
        try:
            draft = run(planner.compose_engagement_plan("audit the login", _loaded_scope().to_dict(), 0))
        finally:
            llm_mod.ask_llm = orig
            planner.ask_llm = orig
        self.assertEqual(draft["name"], "Login audit")
        self.assertEqual(draft["category"], "web")
        self.assertEqual(len(draft["goals"]), 1)
        self.assertEqual(draft["goals"][0]["required_count"], 2)

    def test_compose_fenced_json(self):
        async def fake_ask(system, user, **k):
            return "```json\n{\"name\":\"x\",\"goals\":[{\"title\":\"g1\"}]}\n```"
        orig = planner.ask_llm
        planner.ask_llm = fake_ask
        try:
            draft = run(planner.compose_engagement_plan("x", None, 0))
        finally:
            planner.ask_llm = orig
        self.assertEqual(draft["name"], "x")

    def test_next_step_retries_once_then_fails(self):
        calls = {"n": 0}

        async def bad_ask(system, user, **k):
            calls["n"] += 1
            return "not json at all"
        orig = planner.ask_llm
        planner.ask_llm = bad_ask
        try:
            with self.assertRaises(planner.PlannerError):
                run(planner.pick_next_step({"id": "e", "goals": []}, [], []))
        finally:
            planner.ask_llm = orig
        # one initial attempt + exactly one retry = 2 LLM calls
        self.assertEqual(calls["n"], 2)

    def test_next_step_retry_succeeds(self):
        calls = {"n": 0}

        async def flaky_ask(system, user, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                return "garbage"
            return '{"tool":"scope_get","args":{},"goal_id":"g","reasoning":"r","done":false}'
        orig = planner.ask_llm
        planner.ask_llm = flaky_ask
        try:
            prop = run(planner.pick_next_step({"id": "e", "goals": []}, [], []))
        finally:
            planner.ask_llm = orig
        self.assertEqual(prop["tool"], "scope_get")
        self.assertEqual(calls["n"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
