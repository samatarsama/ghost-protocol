#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
marking.py - the "mark for deeper testing" workflow.

A mark pins a finding as worth a closer, manual look. It carries:

  - reason     : a short why-this-matters
  - priority   : low | medium | high | urgent (triage order)
  - status     : open | in_progress | done | dismissed (workflow state)
  - plan       : one longer document - the attack plan for the deep test.
                 Overwritten on each update (it is a single living document).
  - notes      : an append-only log; every note is kept with a timestamp.

Marks live in store.marks; this module is the logic layer on top. Each update
appends a fresh full record to the JSONL log (the store is append-only), so
the note history is the accumulation of every note ever added.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import List, Optional

from . import store
from .models import PRIORITY_ORDER

_VALID_PRIORITY = {"low", "medium", "high", "urgent"}
_VALID_STATUS = {"open", "in_progress", "done", "dismissed"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _mark_id(finding_id: str) -> str:
    """A mark id is stable per finding: sha256(finding_id) truncated.

    One mark per finding keeps the UI simple; re-marking an already-marked
    finding updates the existing mark rather than creating a duplicate.
    """
    return "m" + hashlib.sha256(finding_id.encode("utf-8")).hexdigest()[:11]


def mark(
    finding_id: str,
    *,
    reason: str = "",
    priority: str = "medium",
    plan: str = "",
) -> dict:
    """Flag a finding for deeper testing. Returns the mark record.

    Raises ValueError if the finding does not exist or priority is invalid.
    If the finding is already marked, this refreshes reason/priority/plan and
    keeps the existing note history and status.
    """
    if priority not in _VALID_PRIORITY:
        raise ValueError(f"invalid priority: {priority!r}")
    if store.get_finding(finding_id) is None:
        raise ValueError(f"unknown finding: {finding_id!r}")

    mid = _mark_id(finding_id)
    now = _now_iso()
    existing = store.get_mark(mid)
    if existing:
        rec = dict(existing)
        rec["reason"] = reason or rec.get("reason", "")
        rec["priority"] = priority
        if plan:
            rec["plan"] = plan
        rec["updated_at"] = now
    else:
        rec = {
            "id": mid,
            "finding_id": finding_id,
            "reason": reason,
            "priority": priority,
            "status": "open",
            "plan": plan,
            "notes": [],
            "created_at": now,
            "updated_at": now,
        }
    store.put_mark(rec)
    return rec


def update_mark(
    mark_id: str,
    *,
    note: Optional[str] = None,
    status: Optional[str] = None,
    plan: Optional[str] = None,
) -> dict:
    """Update a mark. Returns the new record.

    - note   : appended to the note log (never overwrites); gets a timestamp.
    - status : replaces the workflow state.
    - plan   : replaces the attack-plan document.

    Raises ValueError for an unknown mark id or an invalid status.
    """
    rec = store.get_mark(mark_id)
    if rec is None:
        raise ValueError(f"unknown mark: {mark_id!r}")
    rec = dict(rec)
    rec["notes"] = list(rec.get("notes", []))

    now = _now_iso()
    changed = False

    if note is not None and note != "":
        rec["notes"].append({"text": note, "at": now})
        changed = True
    if status is not None:
        if status not in _VALID_STATUS:
            raise ValueError(f"invalid status: {status!r}")
        rec["status"] = status
        changed = True
    if plan is not None:
        rec["plan"] = plan
        changed = True

    if changed:
        rec["updated_at"] = now
        store.put_mark(rec)
    return rec


def list_marks(*, status: Optional[str] = None) -> List[dict]:
    """All marks, each joined with its finding, priority-sorted.

    Each returned row is the mark record plus a `finding` key holding the full
    finding dict (or None if it has since vanished), so the UI has the whole
    picture in one call.
    """
    rows = []
    for m in store.all_marks():
        if status is not None and m.get("status") != status:
            continue
        joined = dict(m)
        joined["finding"] = store.get_finding(m.get("finding_id"))
        rows.append(joined)

    rows.sort(
        key=lambda r: (
            PRIORITY_ORDER.get(r.get("priority", "medium"), 99),
            _neg_time(r.get("updated_at", "")),
        )
    )
    return rows


def _neg_time(iso: str):
    return tuple(-ord(c) for c in iso)
