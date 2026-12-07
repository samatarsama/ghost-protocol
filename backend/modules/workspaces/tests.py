#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Unit tests for the workspaces subsystem.

Run from backend/:
    python3 -m unittest modules.workspaces.tests -v
"""

import os
import tempfile
import unittest

from modules.workspaces import store


class WorkspacesTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        os.environ["RECON_REPORTS_DIR"] = self._tmp.name
        store.reset_for_tests()

    def tearDown(self):
        self._tmp.cleanup()
        os.environ.pop("RECON_REPORTS_DIR", None)
        store.reset_for_tests()


class TestCrud(WorkspacesTestBase):
    def test_create_assigns_prefixed_id(self):
        rec = store.create_workspace({"name": "NRK VDP"})
        self.assertTrue(rec["id"].startswith("ws_"))
        self.assertEqual(rec["name"], "NRK VDP")
        self.assertFalse(rec["deleted"])

    def test_get_and_list(self):
        a = store.create_workspace({"name": "A"})
        b = store.create_workspace({"name": "B"})
        self.assertEqual(store.get_workspace(a["id"])["name"], "A")
        ids = {w["id"] for w in store.list_workspaces()}
        self.assertEqual(ids, {a["id"], b["id"]})

    def test_update_fields(self):
        a = store.create_workspace({"name": "A", "color": "#111111"})
        upd = store.update_workspace(a["id"], {"description": "hi", "color": "#222222"})
        self.assertEqual(upd["description"], "hi")
        self.assertEqual(upd["color"], "#222222")
        self.assertEqual(upd["name"], "A")  # unchanged

    def test_update_unknown_returns_none(self):
        self.assertIsNone(store.update_workspace("ws_deadbeef", {"name": "x"}))

    def test_soft_delete_hides_from_list(self):
        a = store.create_workspace({"name": "A"})
        b = store.create_workspace({"name": "B"})
        self.assertTrue(store.delete_workspace(a["id"]))
        ids = {w["id"] for w in store.list_workspaces()}
        self.assertEqual(ids, {b["id"]})
        # still visible with include_deleted
        ids2 = {w["id"] for w in store.list_workspaces(include_deleted=True)}
        self.assertIn(a["id"], ids2)
        # get hides it by default
        self.assertIsNone(store.get_workspace(a["id"]))
        self.assertIsNotNone(store.get_workspace(a["id"], include_deleted=True))

    def test_delete_twice_returns_false(self):
        a = store.create_workspace({"name": "A"})
        self.assertTrue(store.delete_workspace(a["id"]))
        self.assertFalse(store.delete_workspace(a["id"]))

    def test_tag_filter(self):
        store.create_workspace({"name": "A", "tags": ["vdp"]})
        store.create_workspace({"name": "B", "tags": ["bounty"]})
        rows = store.list_workspaces(tag="vdp")
        self.assertEqual([w["name"] for w in rows], ["A"])

    def test_persistence_survives_reload(self):
        a = store.create_workspace({"name": "A"})
        store.update_workspace(a["id"], {"description": "persisted"})
        store.load(force=True)
        self.assertEqual(store.get_workspace(a["id"])["description"], "persisted")


class TestActivation(WorkspacesTestBase):
    def test_activate_sets_current(self):
        a = store.create_workspace({"name": "A"})
        self.assertIsNone(store.get_current_workspace())
        store.set_current_workspace(a["id"])
        self.assertEqual(store.get_current_workspace()["id"], a["id"])
        self.assertEqual(store.current_workspace_id(), a["id"])

    def test_activate_unknown_raises(self):
        with self.assertRaises(KeyError):
            store.set_current_workspace("ws_nope")

    def test_deactivate(self):
        a = store.create_workspace({"name": "A"})
        store.set_current_workspace(a["id"])
        store.set_current_workspace(None)
        self.assertIsNone(store.get_current_workspace())

    def test_deleting_current_clears_it(self):
        a = store.create_workspace({"name": "A"})
        store.set_current_workspace(a["id"])
        store.delete_workspace(a["id"])
        self.assertIsNone(store.get_current_workspace())
        self.assertIsNone(store.current_workspace_id())


if __name__ == "__main__":
    unittest.main(verbosity=2)
