#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit tests for the notifications subsystem.

Run from backend/:
    python3 -m unittest modules.notifications.tests -v
"""

import os
import tempfile
import unittest

from modules.notifications import bus, store


class NotificationsTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()
        bus.reset_for_tests()

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("RECON_REPORTS_DIR", None)
        store.reset_for_tests()
        bus.reset_for_tests()


class TestStore(NotificationsTestBase):
    def test_persist_and_list(self):
        rec = store.persist(store.normalize({"title": "hi", "level": "info"}))
        self.assertTrue(rec["id"].startswith("ntf_"))
        rows = store.list_notifications()
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["read"])

    def test_bad_level_falls_back_to_info(self):
        rec = store.normalize({"title": "x", "level": "nonsense"})
        self.assertEqual(rec["level"], "info")

    def test_bad_ref_dropped(self):
        rec = store.normalize({"title": "x", "ref": {"kind": "bogus", "id": "1"}})
        self.assertIsNone(rec["ref"])
        ok = store.normalize({"title": "x", "ref": {"kind": "finding", "id": "f1"}})
        self.assertEqual(ok["ref"]["kind"], "finding")

    def test_unread_filter(self):
        a = store.persist(store.normalize({"title": "a"}))
        store.persist(store.normalize({"title": "b"}))
        store.mark_read([a["id"]])
        unread = store.list_notifications(unread=True)
        self.assertEqual([n["title"] for n in unread], ["b"])

    def test_mark_all_read(self):
        store.persist(store.normalize({"title": "a"}))
        store.persist(store.normalize({"title": "b"}))
        changed = store.mark_read(all_=True)
        self.assertEqual(changed, 2)
        self.assertEqual(store.unread_count(), 0)

    def test_since_filter(self):
        a = store.persist(store.normalize({"title": "a", "at": "2026-01-01T00:00:00Z"}))
        store.persist(store.normalize({"title": "b", "at": "2026-06-01T00:00:00Z"}))
        rows = store.list_notifications(since="2026-03-01T00:00:00Z")
        self.assertEqual([n["title"] for n in rows], ["b"])
        self.assertNotIn(a["id"], [n["id"] for n in rows])

    def test_workspace_filter(self):
        store.persist(store.normalize({"title": "a", "workspace_id": "w1"}))
        store.persist(store.normalize({"title": "b", "workspace_id": "w2"}))
        rows = store.list_notifications(workspace_id="w1")
        self.assertEqual([n["title"] for n in rows], ["a"])

    def test_clear_all(self):
        store.persist(store.normalize({"title": "a"}))
        store.persist(store.normalize({"title": "b"}))
        removed = store.clear_all()
        self.assertEqual(removed, 2)
        self.assertEqual(store.list_notifications(), [])

    def test_persistence_survives_reload(self):
        store.persist(store.normalize({"title": "a"}))
        store.load(force=True)
        self.assertEqual(len(store.list_notifications()), 1)


class TestBus(NotificationsTestBase):
    def test_publish_persists_and_buffers(self):
        rec = bus.publish({"title": "hi", "level": "success"})
        self.assertEqual(rec["level"], "success")
        self.assertEqual(len(store.list_notifications()), 1)
        self.assertEqual(bus.recent()[-1]["id"], rec["id"])

    def test_subscriber_receives_published(self):
        q, unsub = bus.subscribe()
        try:
            rec = bus.publish({"title": "live"})
            got = q.get(timeout=2.0)
            self.assertEqual(got["id"], rec["id"])
        finally:
            unsub()
        self.assertEqual(bus.subscriber_count(), 0)

    def test_finding_added_only_high_critical(self):
        self.assertIsNone(bus.finding_added({"severity": "low", "title": "t"}))
        rec = bus.finding_added({"severity": "critical", "title": "boom", "id": "f1",
                                 "source": "sqli", "target": "x"})
        self.assertEqual(rec["level"], "critical")
        self.assertEqual(rec["ref"], {"kind": "finding", "id": "f1"})

    def test_job_completed_builder(self):
        rec = bus.job_completed({"id": 7, "kind": "sqli", "status": "done", "summary": "2 hits"})
        self.assertEqual(rec["level"], "success")
        self.assertEqual(rec["ref"], {"kind": "job", "id": "7"})

    def test_scope_bypass_builder(self):
        on = bus.scope_bypass_changed(True, reason="NRK VDP")
        self.assertEqual(on["level"], "warn")
        off = bus.scope_bypass_changed(False)
        self.assertEqual(off["level"], "info")

    def test_engagement_status_builder(self):
        rec = bus.engagement_status_changed({"id": "e1", "name": "NRK", "status": "active"})
        self.assertEqual(rec["ref"], {"kind": "engagement", "id": "e1"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
