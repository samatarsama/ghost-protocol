#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit tests for the engagements subsystem.

Run from backend/:
    python3 -m unittest modules.engagements.tests -v

Each test runs against a fresh temp directory so nothing touches the real
reports/ or scope/ folders. RECON_REPORTS_DIR / RECON_SCOPE_DIR point at the
temp dir and the stores' in-memory indexes are reset between tests.
"""

import json
import multiprocessing
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from modules.engagements import progress, store
from modules.engagements.models import EngagementCreate, GoalCreate


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _three_goals():
    return [
        {"title": "Enumerate all public subdomains", "kind": "recon", "tool": "subdork"},
        {"title": "Port scan live hosts", "kind": "scan", "tool": "port"},
        {"title": "Review auth flows by hand", "kind": "manual"},
    ]


class EngagementsTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("RECON_REPORTS_DIR", None)
        store.reset_for_tests()

    def make(self, name="NRK external attack surface", **kw):
        data = {"name": name, "category": "recon"}
        data.update(kw)
        return store.add_engagement(data)


# --------------------------------------------------------------------------
# Store: CRUD
# --------------------------------------------------------------------------

class TestCrud(EngagementsTestBase):
    def test_create_and_get(self):
        eid = self.make(description="VDP", goals=_three_goals(), scope_ref="nrk.json")
        self.assertRegex(eid, r"^eng_[0-9a-f]{12}$")
        rec = store.get(eid)
        self.assertEqual(rec["name"], "NRK external attack surface")
        self.assertEqual(rec["status"], "draft")
        self.assertEqual(rec["category"], "recon")
        self.assertEqual(rec["scope_ref"], "nrk.json")
        self.assertEqual(len(rec["goals"]), 3)
        for g in rec["goals"]:
            self.assertRegex(g["id"], r"^goal_[0-9a-f]{8}$")
            self.assertFalse(g["done"])
        self.assertEqual(rec["goals"][0]["tool"], "subdork")
        self.assertTrue(rec["created_at"] and rec["updated_at"])

    def test_id_is_stable_hash_of_name_and_created_at(self):
        eid = self.make(created_at="2026-01-01T00:00:00Z")
        self.assertEqual(eid, store.engagement_id("NRK external attack surface",
                                                  "2026-01-01T00:00:00Z"))

    def test_same_name_same_second_gets_distinct_ids(self):
        a = self.make(created_at="2026-01-01T00:00:00Z")
        b = self.make(created_at="2026-01-01T00:00:00Z")
        self.assertNotEqual(a, b)
        self.assertEqual(len(store.list()), 2)

    def test_get_missing_returns_none(self):
        self.assertIsNone(store.get("eng_doesnotexist"))

    def test_blank_name_rejected(self):
        with self.assertRaises(ValueError):
            store.add_engagement({"name": "   "})

    def test_update_fields(self):
        eid = self.make()
        rec = store.update(eid, name="Renamed", notes="hello", tags=["vdp"],
                           assignees=["kari"], end_date="2027-01-31")
        self.assertEqual(rec["name"], "Renamed")
        self.assertEqual(store.get(eid)["tags"], ["vdp"])
        self.assertEqual(store.get(eid)["assignees"], ["kari"])
        self.assertEqual(store.get(eid)["end_date"], "2027-01-31")

    def test_update_rejects_protected_fields(self):
        eid = self.make()
        for field in ("status", "id", "goals", "created_at"):
            with self.assertRaises(ValueError):
                store.update(eid, **{field: "x"})
        self.assertEqual(store.get(eid)["status"], "draft")

    def test_update_missing_raises(self):
        with self.assertRaises(store.NotFound):
            store.update("eng_nope", name="x")

    def test_returned_records_are_copies(self):
        eid = self.make(goals=_three_goals())
        rec = store.get(eid)
        rec["name"] = "mutated"
        rec["goals"].clear()
        self.assertEqual(store.get(eid)["name"], "NRK external attack surface")
        self.assertEqual(len(store.get(eid)["goals"]), 3)

    def test_index_rebuilt_by_replay(self):
        eid = self.make(goals=_three_goals())
        gid = store.get(eid)["goals"][0]["id"]
        store.mark_goal_done(eid, gid)
        store.set_status(eid, "running")
        store.reset_for_tests()              # drop memory, keep the file
        rec = store.get(eid)
        self.assertEqual(rec["status"], "running")
        self.assertTrue(rec["goals"][0]["done"])
        # append-only: one line per write, last one wins
        with open(os.path.join(self._tmp.name, "engagements.jsonl")) as fh:
            lines = [json.loads(x) for x in fh if x.strip()]
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(x["id"] == eid for x in lines))

    def test_torn_final_line_is_tolerated(self):
        eid = self.make()
        with open(os.path.join(self._tmp.name, "engagements.jsonl"), "a") as fh:
            fh.write('{"id": "eng_torn", "name": "half')
        store.reset_for_tests()
        self.assertIsNotNone(store.get(eid))
        self.assertIsNone(store.get("eng_torn"))

    def test_picks_up_writes_from_another_process(self):
        eid = self.make()
        # Simulate a second worker appending a newer version of the record.
        rec = store.get(eid)
        rec["name"] = "changed elsewhere"
        with open(os.path.join(self._tmp.name, "engagements.jsonl"), "a") as fh:
            fh.write(json.dumps(rec) + "\n")
        self.assertEqual(store.get(eid)["name"], "changed elsewhere")
        # ... and a mutation here builds on it rather than clobbering it.
        store.update(eid, notes="mine")
        self.assertEqual(store.get(eid)["name"], "changed elsewhere")


def _worker_add_goals(reports_dir, eid, start, count):
    os.environ["RECON_REPORTS_DIR"] = reports_dir
    store.reset_for_tests()
    for i in range(start, start + count):
        store.add_goal(eid, {"title": f"goal {i}"})


class TestConcurrency(EngagementsTestBase):
    def test_parallel_processes_do_not_lose_updates(self):
        eid = self.make()
        ctx = multiprocessing.get_context("fork")
        procs = [ctx.Process(target=_worker_add_goals, args=(self._tmp.name, eid, n * 100, 15))
                 for n in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(30)
            self.assertEqual(p.exitcode, 0)
        titles = [g["title"] for g in store.get(eid)["goals"]]
        self.assertEqual(len(titles), 60)
        self.assertEqual(len(set(titles)), 60)


# --------------------------------------------------------------------------
# Store: status, archive, listing
# --------------------------------------------------------------------------

class TestStatus(EngagementsTestBase):
    def test_happy_path_transitions(self):
        eid = self.make()
        self.assertEqual(store.set_status(eid, "running")["status"], "running")
        self.assertEqual(store.set_status(eid, "paused")["status"], "paused")
        self.assertEqual(store.set_status(eid, "running")["status"], "running")
        self.assertEqual(store.set_status(eid, "completed")["status"], "completed")
        self.assertEqual(store.set_status(eid, "running")["status"], "running")  # reopen

    def test_first_run_stamps_start_date(self):
        eid = self.make()
        self.assertIsNone(store.get(eid)["start_date"])
        rec = store.set_status(eid, "running")
        self.assertEqual(rec["start_date"], datetime.now(timezone.utc).strftime("%Y-%m-%d"))

    def test_run_keeps_explicit_start_date(self):
        eid = self.make(start_date="2026-02-02")
        self.assertEqual(store.set_status(eid, "running")["start_date"], "2026-02-02")

    def test_invalid_transitions_rejected(self):
        eid = self.make()
        for bad in ("paused", "completed"):
            with self.assertRaises(store.InvalidTransition):
                store.set_status(eid, bad)
        self.assertEqual(store.get(eid)["status"], "draft")
        store.set_status(eid, "running")
        with self.assertRaises(store.InvalidTransition):
            store.set_status(eid, "draft")

    def test_unknown_status_rejected(self):
        eid = self.make()
        with self.assertRaises(ValueError):
            store.set_status(eid, "exploded")

    def test_same_status_is_noop(self):
        eid = self.make()
        before = store.get(eid)
        self.assertEqual(store.set_status(eid, "draft"), before)
        with open(os.path.join(self._tmp.name, "engagements.jsonl")) as fh:
            self.assertEqual(len(fh.readlines()), 1)

    def test_set_status_missing_raises(self):
        with self.assertRaises(store.NotFound):
            store.set_status("eng_nope", "running")

    def test_archive_does_not_delete(self):
        eid = self.make(goals=_three_goals())
        store.set_status(eid, "running")
        rec = store.archive(eid)
        self.assertEqual(rec["status"], "archived")
        self.assertEqual(rec["previous_status"], "running")
        self.assertEqual(len(store.get(eid)["goals"]), 3)

    def test_archive_excluded_from_default_list(self):
        keep = self.make("keep")
        gone = self.make("gone")
        store.archive(gone)
        self.assertEqual([r["id"] for r in store.list()], [keep])
        self.assertEqual([r["id"] for r in store.list(archived=True)], [gone])
        self.assertEqual([r["id"] for r in store.list(status="archived")], [gone])

    def test_unarchive_restores_previous_status(self):
        eid = self.make()
        store.set_status(eid, "running")
        store.set_status(eid, "paused")
        store.archive(eid)
        rec = store.unarchive(eid)
        self.assertEqual(rec["status"], "paused")
        self.assertIsNone(rec["previous_status"])
        self.assertEqual([r["id"] for r in store.list()], [eid])


class TestList(EngagementsTestBase):
    def test_filter_by_status_and_category(self):
        a = self.make("a", category="web")
        b = self.make("b", category="api")
        c = self.make("c", category="web")
        store.set_status(a, "running")
        self.assertEqual({r["id"] for r in store.list()}, {a, b, c})
        self.assertEqual({r["id"] for r in store.list(status="running")}, {a})
        self.assertEqual({r["id"] for r in store.list(status="draft")}, {b, c})
        self.assertEqual({r["id"] for r in store.list(category="web")}, {a, c})
        self.assertEqual({r["id"] for r in store.list(category="web", status="draft")}, {c})
        self.assertEqual(store.list(category="mobile"), [])

    def test_workspace_filter(self):
        a = self.make("a", workspace_id="ws_nrk")
        b = self.make("b", workspace_id="ws_other")
        c = self.make("c")  # no workspace
        self.assertEqual({r["id"] for r in store.list()}, {a, b, c})
        self.assertEqual({r["id"] for r in store.list(workspace_id="ws_nrk")}, {a})
        self.assertEqual({r["id"] for r in store.list(workspace_id="ws_other")}, {b})
        self.assertEqual(store.list(workspace_id="ws_unknown"), [])
        self.assertIsNone(store.get(c)["workspace_id"])

    def test_workspace_filter_combines_with_archive(self):
        a = self.make("a", workspace_id="ws_nrk")
        b = self.make("b", workspace_id="ws_nrk")
        store.archive(b)
        self.assertEqual({r["id"] for r in store.list(workspace_id="ws_nrk")}, {a})
        self.assertEqual({r["id"] for r in store.list(workspace_id="ws_nrk", archived=True)}, {b})


# --------------------------------------------------------------------------
# Store: goals
# --------------------------------------------------------------------------

class TestGoals(EngagementsTestBase):
    def setUp(self):
        super().setUp()
        self.eid = self.make(goals=_three_goals())
        self.gids = [g["id"] for g in store.get(self.eid)["goals"]]

    def goal(self, i=0):
        return store.get(self.eid)["goals"][i]

    def test_add_goal(self):
        g = store.add_goal(self.eid, {"title": "Get 5 findings", "kind": "finding_count",
                                      "required_count": 5})
        self.assertRegex(g["id"], r"^goal_[0-9a-f]{8}$")
        self.assertEqual(len(store.get(self.eid)["goals"]), 4)
        self.assertEqual(store.get(self.eid)["goals"][-1]["required_count"], 5)

    def test_add_goal_validates(self):
        with self.assertRaises(ValueError):
            store.add_goal(self.eid, {"title": ""})
        with self.assertRaises(ValueError):
            store.add_goal(self.eid, {"title": "x", "kind": "nonsense"})
        with self.assertRaises(ValueError):
            store.add_goal(self.eid, {"title": "x", "required_count": 0})
        with self.assertRaises(store.NotFound):
            store.add_goal("eng_nope", {"title": "x"})

    def test_mark_done_and_undo(self):
        self.assertTrue(store.mark_goal_done(self.eid, self.gids[0])["done"])
        self.assertTrue(self.goal(0)["done"])
        self.assertFalse(store.mark_goal_done(self.eid, self.gids[0], done=False)["done"])
        self.assertFalse(self.goal(0)["done"])

    def test_mark_done_unknown_goal(self):
        with self.assertRaises(store.NotFound):
            store.mark_goal_done(self.eid, "goal_missing")

    def test_update_goal(self):
        g = store.update_goal(self.eid, self.gids[1], title="New title", note="n",
                              target="example.com", required_count=3)
        self.assertEqual((g["title"], g["note"], g["target"], g["required_count"]),
                         ("New title", "n", "example.com", 3))
        self.assertIsNone(store.update_goal(self.eid, self.gids[1],
                                            required_count=None)["required_count"])
        with self.assertRaises(ValueError):
            store.update_goal(self.eid, self.gids[1], linked_job_ids=["x"])

    def test_attach_job_and_finding(self):
        g = store.attach_job(self.eid, self.gids[0], "job-1")
        self.assertEqual(g["linked_job_ids"], ["job-1"])
        self.assertIn("job-1", g["linked_at"])
        g = store.attach_finding(self.eid, self.gids[0], "abc123def456")
        self.assertEqual(g["linked_finding_ids"], ["abc123def456"])
        # other goals untouched
        self.assertEqual(self.goal(1)["linked_job_ids"], [])

    def test_attach_is_idempotent(self):
        store.attach_job(self.eid, self.gids[0], "job-1")
        with open(os.path.join(self._tmp.name, "engagements.jsonl")) as fh:
            before = len(fh.readlines())
        g = store.attach_job(self.eid, self.gids[0], "job-1")
        self.assertEqual(g["linked_job_ids"], ["job-1"])
        with open(os.path.join(self._tmp.name, "engagements.jsonl")) as fh:
            self.assertEqual(len(fh.readlines()), before)

    def test_attach_rejects_empty_and_unknown(self):
        with self.assertRaises(ValueError):
            store.attach_job(self.eid, self.gids[0], "  ")
        with self.assertRaises(store.NotFound):
            store.attach_job(self.eid, "goal_missing", "job-1")
        with self.assertRaises(store.NotFound):
            store.attach_finding("eng_nope", self.gids[0], "f1")

    def test_detach(self):
        store.attach_job(self.eid, self.gids[0], "job-1")
        store.attach_job(self.eid, self.gids[0], "job-2")
        store.attach_finding(self.eid, self.gids[0], "f1")
        g = store.detach_job(self.eid, self.gids[0], "job-1")
        self.assertEqual(g["linked_job_ids"], ["job-2"])
        self.assertNotIn("job-1", g["linked_at"])
        g = store.detach_finding(self.eid, self.gids[0], "f1")
        self.assertEqual(g["linked_finding_ids"], [])
        # detaching something that is not attached is a quiet no-op
        self.assertEqual(store.detach_job(self.eid, self.gids[0], "never")["linked_job_ids"],
                         ["job-2"])

    def test_remove_goal(self):
        rec = store.remove_goal(self.eid, self.gids[1])
        self.assertEqual([g["id"] for g in rec["goals"]], [self.gids[0], self.gids[2]])
        with self.assertRaises(store.NotFound):
            store.remove_goal(self.eid, self.gids[1])


# --------------------------------------------------------------------------
# Progress
# --------------------------------------------------------------------------

class TestProgress(EngagementsTestBase):
    def test_no_goals(self):
        p = progress.compute_progress(store.get(self.make()))
        self.assertEqual((p["fraction"], p["done"], p["total"], p["label"]), (0.0, 0, 0, "0/0"))
        self.assertEqual(p["by_goal"], [])

    def test_done_over_total_without_required_count(self):
        eid = self.make(goals=_three_goals())
        gids = [g["id"] for g in store.get(eid)["goals"]]
        store.mark_goal_done(eid, gids[0])
        p = progress.compute_progress(store.get(eid))
        self.assertEqual((p["done"], p["total"], p["label"]), (1, 3, "1/3"))
        self.assertAlmostEqual(p["fraction"], 1 / 3, places=3)
        self.assertEqual(p["percent"], 33)
        self.assertEqual([g["id"] for g in p["by_goal"]], gids)
        self.assertEqual([g["done"] for g in p["by_goal"]], [True, False, False])

    def test_attachments_alone_do_not_complete_a_plain_goal(self):
        eid = self.make(goals=_three_goals())
        gids = [g["id"] for g in store.get(eid)["goals"]]
        store.mark_goal_done(eid, gids[0])
        store.attach_job(eid, gids[1], "fake-job-id")
        p = progress.compute_progress(store.get(eid))
        self.assertEqual(p["percent"], 33)
        self.assertEqual(p["by_goal"][1]["fraction"], 0.0)

    def test_all_done(self):
        eid = self.make(goals=_three_goals())
        for g in store.get(eid)["goals"]:
            store.mark_goal_done(eid, g["id"])
        p = progress.compute_progress(store.get(eid))
        self.assertEqual((p["fraction"], p["label"]), (1.0, "3/3"))

    def test_finding_count_goal_counts_findings_not_jobs(self):
        eid = self.make(goals=[{"title": "Get 4 findings", "kind": "finding_count",
                                "required_count": 4}])
        gid = store.get(eid)["goals"][0]["id"]
        store.attach_job(eid, gid, "job-1")          # must not count
        store.attach_finding(eid, gid, "f1")
        p = progress.compute_progress(store.get(eid))
        self.assertEqual(p["by_goal"][0], {"id": gid, "done": False, "fraction": 0.25,
                                           "count": 1, "required_count": 4})
        self.assertEqual((p["fraction"], p["done"]), (0.25, 0))

    def test_finding_count_goal_completes_at_target_and_caps(self):
        eid = self.make(goals=[{"title": "Get 2 findings", "kind": "finding_count",
                                "required_count": 2}])
        gid = store.get(eid)["goals"][0]["id"]
        for f in ("f1", "f2", "f3"):
            store.attach_finding(eid, gid, f)
        p = progress.compute_progress(store.get(eid))
        self.assertEqual((p["fraction"], p["done"], p["label"]), (1.0, 1, "1/1"))
        self.assertFalse(store.get(eid)["goals"][0]["done"])   # reached, not hand-ticked

    def test_mixed_goals_are_weighted_by_completion(self):
        eid = self.make(goals=[
            {"title": "manual, done", "kind": "manual"},
            {"title": "manual, open", "kind": "manual"},
            {"title": "Get 4 findings", "kind": "finding_count", "required_count": 4},
            {"title": "Run 2 scans", "kind": "scan", "required_count": 2},
        ])
        gids = [g["id"] for g in store.get(eid)["goals"]]
        store.mark_goal_done(eid, gids[0])
        store.attach_finding(eid, gids[2], "f1")
        store.attach_finding(eid, gids[2], "f2")     # 2/4 = 0.5
        store.attach_job(eid, gids[3], "j1")         # 1/2 = 0.5
        store.attach_finding(eid, gids[3], "f9")     # findings don't count for a scan goal
        p = progress.compute_progress(store.get(eid))
        self.assertEqual([g["fraction"] for g in p["by_goal"]], [1.0, 0.0, 0.5, 0.5])
        self.assertEqual(p["fraction"], 0.5)          # (1 + 0 + .5 + .5) / 4
        self.assertEqual(p["label"], "1/4")

    def test_ticking_a_count_goal_overrides_the_count(self):
        eid = self.make(goals=[{"title": "Get 5", "kind": "finding_count", "required_count": 5}])
        gid = store.get(eid)["goals"][0]["id"]
        store.mark_goal_done(eid, gid)
        self.assertEqual(progress.compute_progress(store.get(eid))["fraction"], 1.0)

    def test_activity_counts_recent_attachments(self):
        eid = self.make(goals=_three_goals())
        gids = [g["id"] for g in store.get(eid)["goals"]]
        store.attach_job(eid, gids[0], "j1")
        store.attach_finding(eid, gids[1], "f1")
        rec = store.get(eid)
        self.assertEqual(progress.compute_progress(rec)["activity"], 2)
        # two days later, with nothing new, it has gone quiet
        later = datetime.now(timezone.utc) + timedelta(days=2)
        self.assertEqual(progress.compute_progress(rec, now=later)["activity"], 0)

    def test_activity_uses_resolved_record_timestamps(self):
        eid = self.make(goals=_three_goals())
        gids = [g["id"] for g in store.get(eid)["goals"]]
        store.attach_job(eid, gids[0], "j1")
        store.attach_job(eid, gids[0], "j-old")
        store.attach_finding(eid, gids[1], "f1")
        rec = store.get(eid)
        now = datetime.now(timezone.utc) + timedelta(days=10)   # attach stamps are stale
        jobs = {"j1": {"id": "j1", "finished_at": (now - timedelta(hours=1)).timestamp()},
                "j-old": {"id": "j-old", "finished_at": (now - timedelta(days=3)).timestamp()}}
        findings = {"f1": {"id": "f1", "last_seen": _iso(now - timedelta(hours=2))}}
        p = progress.compute_progress(rec, jobs=jobs, findings=findings, now=now)
        self.assertEqual(p["activity"], 2)
        self.assertEqual(p["last_activity"], _iso(now - timedelta(hours=1)))

    def test_same_record_on_two_goals_counts_once(self):
        eid = self.make(goals=_three_goals())
        gids = [g["id"] for g in store.get(eid)["goals"]]
        store.attach_job(eid, gids[0], "j1")
        store.attach_job(eid, gids[1], "j1")
        self.assertEqual(progress.compute_progress(store.get(eid))["activity"], 1)

    def test_overdue(self):
        today = datetime.now(timezone.utc).date()
        past = (today - timedelta(days=1)).isoformat()
        future = (today + timedelta(days=1)).isoformat()
        self.assertTrue(progress.is_overdue({"status": "running", "end_date": past}))
        self.assertFalse(progress.is_overdue({"status": "running", "end_date": future}))
        self.assertFalse(progress.is_overdue({"status": "running", "end_date": today.isoformat()}))
        self.assertFalse(progress.is_overdue({"status": "completed", "end_date": past}))
        self.assertFalse(progress.is_overdue({"status": "archived", "end_date": past}))
        self.assertFalse(progress.is_overdue({"status": "running", "end_date": None}))
        self.assertFalse(progress.is_overdue({"status": "running", "end_date": "garbage"}))


class TestModels(unittest.TestCase):
    def test_create_defaults_and_cleaning(self):
        m = EngagementCreate(name="  x  ", tags=[" a ", "a", ""], scope_ref="  ")
        self.assertEqual((m.name, m.tags, m.scope_ref, m.category), ("x", ["a"], None, "general"))

    def test_bad_values_rejected(self):
        for kwargs in ({"name": ""}, {"name": "x", "category": "space"},
                       {"name": "x", "end_date": "next tuesday"},
                       {"name": "x", "goals": [{"title": ""}]}):
            with self.assertRaises(ValueError):
                EngagementCreate(**kwargs)
        with self.assertRaises(ValueError):
            GoalCreate(title="x", required_count=0)

    def test_dates_accept_date_and_datetime(self):
        m = EngagementCreate(name="x", start_date="2026-12-06", end_date="2026-12-31T23:59:59Z")
        self.assertEqual(m.end_date, "2026-12-31T23:59:59Z")


# --------------------------------------------------------------------------
# Routes
# --------------------------------------------------------------------------

class TestRoutes(EngagementsTestBase):
    def setUp(self):
        super().setUp()
        try:
            from fastapi import FastAPI
            from fastapi.testclient import TestClient
        except Exception as exc:  # noqa: BLE001
            self.skipTest(f"fastapi test client unavailable: {exc}")
        import scope as scope_mod
        from modules.reports import store as findings_store
        from routes import engagements as routes_eng
        from routes import scope as routes_scope

        self.scope_mod = scope_mod
        self.findings_store = findings_store
        self.routes_eng = routes_eng
        findings_store.reset_for_tests()
        self.addCleanup(findings_store.reset_for_tests)

        # Scope dir + "current scope" file both live in the temp dir.
        self.scope_dir = os.path.join(self._tmp.name, "scope")
        os.makedirs(self.scope_dir)
        os.environ["RECON_SCOPE_DIR"] = self.scope_dir
        self.addCleanup(os.environ.pop, "RECON_SCOPE_DIR", None)
        old_current = routes_scope.CURRENT_SCOPE_PATH
        routes_scope.CURRENT_SCOPE_PATH = os.path.join(self.scope_dir, "current.json")
        self.addCleanup(setattr, routes_scope, "CURRENT_SCOPE_PATH", old_current)
        self.addCleanup(scope_mod.set_current_scope, scope_mod.get_current_scope())

        app = FastAPI()
        app.include_router(routes_eng.router)
        self.client = TestClient(app)

    def create(self, headers=None, **kw):
        body = {"name": "NRK external attack surface", "category": "recon",
                "goals": _three_goals()}
        body.update(kw)
        r = self.client.post("/api/engagements", json=body, headers=headers or {})
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()

    def write_scope(self, name, data):
        path = os.path.join(self.scope_dir, name)
        with open(path, "w") as fh:
            json.dump(data, fh)
        return path

    def test_create_returns_detail_with_progress(self):
        e = self.create(description="d", scope_ref="nrk.json")
        self.assertRegex(e["id"], r"^eng_[0-9a-f]{12}$")
        self.assertEqual(e["status"], "draft")
        self.assertEqual(e["progress"]["label"], "0/3")
        self.assertEqual(e["linked_jobs"], [])
        self.assertEqual(e["scope"], {"ref": "nrk.json", "exists": False,
                                      "error": "file not found"})

    def test_create_validation(self):
        self.assertEqual(self.client.post("/api/engagements", json={}).status_code, 422)
        self.assertEqual(self.client.post("/api/engagements",
                                          json={"name": "x", "category": "nope"}).status_code, 422)

    def test_smoke_flow_33_percent_then_archive(self):
        e = self.create()
        eid, gids = e["id"], [g["id"] for g in e["goals"]]
        r = self.client.patch(f"/api/engagements/{eid}/goals/{gids[0]}", json={"done": True})
        self.assertEqual(r.status_code, 200, r.text)
        r = self.client.post(f"/api/engagements/{eid}/goals/{gids[1]}/attach",
                             json={"job_id": "fake-job-123"})
        self.assertEqual(r.status_code, 200, r.text)
        d = self.client.get(f"/api/engagements/{eid}").json()
        self.assertEqual(d["progress"]["percent"], 33)
        self.assertEqual(d["progress"]["label"], "1/3")
        self.assertEqual(d["linked_jobs"][0]["id"], "fake-job-123")
        self.assertFalse(d["linked_jobs"][0]["resolved"])
        self.assertEqual(d["linked_jobs"][0]["goal_ids"], [gids[1]])
        self.assertEqual([x["id"] for x in self.client.get("/api/engagements").json()], [eid])

        r = self.client.post(f"/api/engagements/{eid}/status", json={"status": "archived"})
        self.assertEqual(r.json()["status"], "archived")
        self.assertEqual(self.client.get("/api/engagements").json(), [])
        self.assertEqual([x["id"] for x in
                          self.client.get("/api/engagements?archived=true").json()], [eid])
        self.assertEqual(self.client.get(f"/api/engagements/{eid}").status_code, 200)

    def test_status_route_rules(self):
        eid = self.create()["id"]
        url = f"/api/engagements/{eid}/status"
        self.assertEqual(self.client.post(url, json={"status": "paused"}).status_code, 409)
        self.assertEqual(self.client.post(url, json={"status": "bogus"}).status_code, 422)
        self.assertEqual(self.client.post(url, json={"status": "running"}).json()["status"],
                         "running")
        self.assertEqual(self.client.post("/api/engagements/eng_nope/status",
                                          json={"status": "running"}).status_code, 404)

    def test_patch_engagement(self):
        eid = self.create(end_date="2027-01-01")["id"]
        r = self.client.patch(f"/api/engagements/{eid}", json={
            "name": "Renamed", "category": "web", "assignees": ["kari", "ola"],
            "notes": "n", "tags": ["vdp"], "end_date": None})
        self.assertEqual(r.status_code, 200, r.text)
        d = r.json()
        self.assertEqual((d["name"], d["category"], d["assignees"], d["tags"], d["end_date"]),
                         ("Renamed", "web", ["kari", "ola"], ["vdp"], None))
        # status is not patchable here and unknown fields are ignored
        r = self.client.patch(f"/api/engagements/{eid}", json={"status": "completed"})
        self.assertEqual(r.json()["status"], "draft")
        self.assertEqual(self.client.patch(f"/api/engagements/{eid}",
                                           json={"name": None}).status_code, 422)
        self.assertEqual(self.client.patch(f"/api/engagements/{eid}",
                                           json={"end_date": "soon"}).status_code, 422)
        self.assertEqual(self.client.patch("/api/engagements/eng_nope",
                                           json={"name": "x"}).status_code, 404)

    def test_goal_routes(self):
        e = self.create()
        eid = e["id"]
        r = self.client.post(f"/api/engagements/{eid}/goals",
                             json={"title": "Get 2 findings", "kind": "finding_count",
                                   "required_count": 2})
        self.assertEqual(r.status_code, 201, r.text)
        gid = r.json()["goal"]["id"]
        self.assertEqual(r.json()["engagement"]["progress"]["total"], 4)

        r = self.client.patch(f"/api/engagements/{eid}/goals/{gid}",
                              json={"title": "Get 1 finding", "required_count": 1,
                                    "note": "n", "target": "t"})
        self.assertEqual(r.json()["goal"]["required_count"], 1)
        r = self.client.patch(f"/api/engagements/{eid}/goals/{gid}", json={"required_count": None})
        self.assertIsNone(r.json()["goal"]["required_count"])
        self.assertEqual(self.client.patch(f"/api/engagements/{eid}/goals/{gid}",
                                           json={"required_count": 0}).status_code, 422)
        self.assertEqual(self.client.patch(f"/api/engagements/{eid}/goals/goal_nope",
                                           json={"done": True}).status_code, 404)

        self.assertEqual(self.client.post(f"/api/engagements/{eid}/goals/{gid}/attach",
                                          json={}).status_code, 422)
        r = self.client.post(f"/api/engagements/{eid}/goals/{gid}/attach",
                             json={"finding_id": "f1"})
        self.assertEqual(r.json()["goal"]["linked_finding_ids"], ["f1"])
        r = self.client.post(f"/api/engagements/{eid}/goals/{gid}/detach",
                             json={"finding_id": "f1"})
        self.assertEqual(r.json()["goal"]["linked_finding_ids"], [])

        r = self.client.delete(f"/api/engagements/{eid}/goals/{gid}")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["engagement"]["progress"]["total"], 3)
        self.assertEqual(self.client.delete(f"/api/engagements/{eid}/goals/{gid}").status_code, 404)

    def test_linked_finding_resolves_to_real_record(self):
        fid = self.findings_store.add_finding({
            "source": "sqli", "target": "app.example.com", "title": "SQLi in id",
            "severity": "high", "payload": "'"})
        e = self.create(goals=[{"title": "Get 1 finding", "kind": "finding_count",
                                "required_count": 1}])
        gid = e["goals"][0]["id"]
        self.client.post(f"/api/engagements/{e['id']}/goals/{gid}/attach",
                         json={"finding_id": fid})
        d = self.client.get(f"/api/engagements/{e['id']}").json()
        f = d["linked_findings"][0]
        self.assertTrue(f["resolved"])
        self.assertEqual((f["title"], f["severity"], f["target"]),
                         ("SQLi in id", "high", "app.example.com"))
        self.assertEqual(d["progress"]["label"], "1/1")

    def test_linked_job_resolves_from_job_log(self):
        import jobs as jobs_mod
        log = os.path.join(self._tmp.name, "jobs.jsonl")
        with open(log, "w") as fh:
            fh.write(json.dumps({"id": "job-logged", "name": "port 127.0.0.1", "kind": "port",
                                 "status": "completed", "started_at": 1.0, "finished_at": 2.0,
                                 "result": {"big": "blob"}}) + "\n")
        old = jobs_mod.JOBS_LOG
        jobs_mod.JOBS_LOG = log
        self.addCleanup(setattr, jobs_mod, "JOBS_LOG", old)
        e = self.create()
        self.client.post(f"/api/engagements/{e['id']}/goals/{e['goals'][0]['id']}/attach",
                         json={"job_id": "job-logged"})
        j = self.client.get(f"/api/engagements/{e['id']}").json()["linked_jobs"][0]
        self.assertTrue(j["resolved"])
        self.assertEqual((j["kind"], j["status"]), ("port", "completed"))
        self.assertNotIn("result", j)

    def test_workspace_header_contract(self):
        a = self.create(headers={"X-Workspace-Id": "ws_nrk"}, name="a")
        b = self.create(headers={"X-Workspace-Id": "ws_other"}, name="b")
        c = self.create(name="c")
        self.assertEqual((a["workspace_id"], b["workspace_id"], c["workspace_id"]),
                         ("ws_nrk", "ws_other", None))

        def ids(url, ws=None):
            r = self.client.get(url, headers={"X-Workspace-Id": ws} if ws else {})
            return {x["id"] for x in r.json()}

        self.assertEqual(ids("/api/engagements"), {a["id"], b["id"], c["id"]})
        self.assertEqual(ids("/api/engagements", "ws_nrk"), {a["id"]})
        self.assertEqual(ids("/api/engagements?workspace_id=ws_other"), {b["id"]})
        # explicit query beats the header
        self.assertEqual(ids("/api/engagements?workspace_id=ws_other", "ws_nrk"), {b["id"]})

        # another workspace's engagement is invisible, for reads and writes
        h = {"X-Workspace-Id": "ws_nrk"}
        self.assertEqual(self.client.get(f"/api/engagements/{b['id']}", headers=h).status_code, 404)
        self.assertEqual(self.client.post(f"/api/engagements/{b['id']}/status", headers=h,
                                          json={"status": "running"}).status_code, 404)
        self.assertEqual(self.client.patch(f"/api/engagements/{b['id']}", headers=h,
                                           json={"name": "x"}).status_code, 404)
        self.assertEqual(store.get(b["id"])["status"], "draft")
        # own and unscoped ones are reachable
        self.assertEqual(self.client.get(f"/api/engagements/{a['id']}", headers=h).status_code, 200)
        self.assertEqual(self.client.get(f"/api/engagements/{c['id']}", headers=h).status_code, 200)
        # stats follow the header too
        s = self.client.get("/api/engagements/stats", headers=h).json()
        self.assertEqual(s["total"], 1)
        # "none" (what the workspace router sends when nothing is active) = no workspace
        self.assertEqual(ids("/api/engagements", "none"), {a["id"], b["id"], c["id"]})
        # junk header values are refused rather than stored
        self.assertEqual(self.client.get("/api/engagements",
                                         headers={"X-Workspace-Id": "a b/../c"}).status_code, 400)

    def test_list_filters_and_activity_sort(self):
        a = self.create(name="quiet", category="web")
        b = self.create(name="busy", category="api")
        self.client.post(f"/api/engagements/{b['id']}/goals/{b['goals'][0]['id']}/attach",
                         json={"job_id": "j1"})
        self.client.post(f"/api/engagements/{b['id']}/status", json={"status": "running"})
        rows = self.client.get("/api/engagements").json()
        self.assertEqual([r["id"] for r in rows], [b["id"], a["id"]])
        self.assertEqual(rows[0]["progress"]["activity"], 1)
        self.assertEqual([r["id"] for r in self.client.get("/api/engagements?status=running").json()],
                         [b["id"]])
        self.assertEqual([r["id"] for r in self.client.get("/api/engagements?category=web").json()],
                         [a["id"]])
        self.assertEqual(self.client.get("/api/engagements?status=nope").status_code, 422)

    def test_stats(self):
        past = (datetime.now(timezone.utc).date() - timedelta(days=2)).isoformat()
        a = self.create(name="a", category="web", end_date=past)
        b = self.create(name="b", category="api")
        c = self.create(name="c", category="api", end_date=past)
        self.client.post(f"/api/engagements/{a['id']}/status", json={"status": "running"})
        self.client.post(f"/api/engagements/{c['id']}/status", json={"status": "archived"})
        s = self.client.get("/api/engagements/stats").json()
        self.assertEqual(s["total"], 3)
        self.assertEqual(s["by_status"], {"draft": 1, "running": 1, "paused": 0,
                                          "completed": 0, "archived": 1})
        self.assertEqual((s["by_category"]["web"], s["by_category"]["api"]), (1, 1))
        self.assertEqual([x["id"] for x in s["active"]], [a["id"]])
        self.assertEqual([x["id"] for x in s["overdue"]], [a["id"]])   # archived c is not overdue
        self.assertEqual((s["active_count"], s["overdue_count"]), (1, 1))
        self.assertNotEqual(b["id"], a["id"])

    def test_scope_files_listing(self):
        self.write_scope("nrk.json", {"owner": "NRK", "hosts": ["a", "b"], "url_prefixes": []})
        self.write_scope("junk.json", {"hello": "world"})
        with open(os.path.join(self.scope_dir, "readme.txt"), "w") as fh:
            fh.write("x")
        files = {f["ref"]: f for f in self.client.get("/api/engagements/scope_files").json()["files"]}
        self.assertEqual(set(files), {"nrk.json", "junk.json"})
        self.assertEqual((files["nrk.json"]["valid"], files["nrk.json"]["owner"],
                          files["nrk.json"]["hosts"]), (True, "NRK", 2))
        self.assertFalse(files["junk.json"]["valid"])

    def test_load_scope_sets_current_scope(self):
        self.write_scope("nrk.json", {"owner": "NRK", "authorized_at": "2026-12-01",
                                      "hosts": ["nrk.no"], "ports": [443],
                                      "url_prefixes": ["https://nrk.no"], "notes": "VDP"})
        for ref in ("nrk.json", "scope/nrk.json", os.path.join(self.scope_dir, "nrk.json")):
            self.scope_mod.set_current_scope(None)
            eid = self.create(scope_ref=ref)["id"]
            r = self.client.post(f"/api/engagements/{eid}/load_scope")
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertTrue(body["loaded"])
            self.assertEqual(body["scope"]["owner"], "NRK")
            self.assertEqual(body["engagement_id"], eid)
            current = self.scope_mod.get_current_scope()
            self.assertEqual(current.hosts, ["nrk.no"])
        self.assertTrue(os.path.exists(os.path.join(self.scope_dir, "current.json")))
        self.assertTrue(self.client.get(f"/api/engagements/{eid}").json()["scope"]["exists"])

    def test_load_scope_refuses_bad_refs(self):
        outside = os.path.join(self._tmp.name, "outside.json")
        with open(outside, "w") as fh:
            json.dump({"hosts": ["evil.test"]}, fh)
        self.write_scope("junk.json", {"hello": "world"})
        with open(os.path.join(self.scope_dir, "broken.json"), "w") as fh:
            fh.write("{not json")
        with open(os.path.join(self.scope_dir, "notes.txt"), "w") as fh:
            fh.write("{}")
        os.symlink(outside, os.path.join(self.scope_dir, "link.json"))
        self.scope_mod.set_current_scope(None)
        cases = [(None, 400), ("missing.json", 404), (outside, 400), ("../outside.json", 400),
                 ("link.json", 400), ("junk.json", 400), ("broken.json", 400), ("notes.txt", 400)]
        for ref, code in cases:
            eid = self.create(scope_ref=ref)["id"]
            r = self.client.post(f"/api/engagements/{eid}/load_scope")
            self.assertEqual(r.status_code, code, f"{ref}: {r.text}")
            self.assertIsNone(self.scope_mod.get_current_scope(), ref)
        self.assertEqual(self.client.post("/api/engagements/eng_nope/load_scope").status_code, 404)


if __name__ == "__main__":
    unittest.main()
