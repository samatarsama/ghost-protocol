#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
store.py - JSONL-backed storage for engagements, with an in-memory index.

One file holds everything:

    reports/engagements.jsonl   append-only log of engagement records

Like the reports store, we never rewrite a line in place. Every change
(a status flip, a goal ticked off, a job attached) appends the whole updated
engagement record; the last line for an id wins when the log is replayed.
Goals live inside their engagement record, so removing a goal is just an
append of the engagement without it. Nothing is ever deleted - archiving
only sets ``status = "archived"``.

Concurrency: every mutation runs inside ``_mutation()``, which holds the
process-wide RLock *and* an exclusive fcntl.flock on the log for the whole
read-modify-append cycle, and replays the log first if another process has
appended since we last looked. Two workers updating the same engagement can
therefore not lose each other's writes. Reads come from the in-memory index,
refreshed by replay whenever the file's size/mtime has changed.

Everything here works with plain dicts. Validation lives in models.py and in
the route layer; the store normalises records through the Engagement model
on the way in so what is on disk always has the full shape.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Dict, Iterator, List, Optional, Tuple

try:  # POSIX file locking. Degrades to a no-op lock on platforms without it.
    import fcntl
except ImportError:  # pragma: no cover - Windows / exotic
    fcntl = None

from .models import ALLOWED_TRANSITIONS, STATUSES, Engagement, Goal


class NotFound(KeyError):
    """Raised when an engagement or goal id does not exist."""

    def __str__(self) -> str:  # KeyError would wrap the message in quotes
        return str(self.args[0]) if self.args else "not found"


class InvalidTransition(ValueError):
    """Raised when a status change is not allowed from the current status."""


# --------------------------------------------------------------------------
# Paths. Same convention as modules/reports/store.py: repo-root/reports unless
# RECON_REPORTS_DIR overrides it (the tests point that at a scratch dir).
# --------------------------------------------------------------------------

def _default_reports_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "reports")


REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()


def _path() -> str:
    return os.path.join(REPORTS_DIR, "engagements.jsonl")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# In-memory index. Guarded by a lock so the FastAPI threadpool is safe.
# --------------------------------------------------------------------------

_lock = threading.RLock()
_engagements: Dict[str, dict] = {}
_signature: Optional[Tuple[int, int]] = None   # (size, mtime_ns) of the replayed log
_loaded = False


def engagement_id(name: str, created_at: str, salt: str = "") -> str:
    """Stable id: 'eng_' + first 12 hex chars of sha256(name|created_at[|salt])."""
    raw = "\x00".join([name or "", created_at or ""] + ([salt] if salt else []))
    return "eng_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def new_goal_id() -> str:
    return "goal_" + uuid.uuid4().hex[:8]


def _file_signature() -> Optional[Tuple[int, int]]:
    try:
        st = os.stat(_path())
    except OSError:
        return None
    return (st.st_size, st.st_mtime_ns)


def _replay(fh) -> Dict[str, dict]:
    """Replay an open JSONL log into {id: latest_record}. Later lines win."""
    out: Dict[str, dict] = {}
    fh.seek(0)
    for line in fh:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue  # tolerate a torn final line
        rid = rec.get("id") if isinstance(rec, dict) else None
        if rid:
            out[rid] = rec
    return out


def load(force: bool = False) -> None:
    """Rebuild the in-memory index from disk if it is missing or stale."""
    global _loaded, _engagements, _signature
    with _lock:
        sig = _file_signature()
        if _loaded and not force and sig == _signature:
            return
        if sig is None:
            _engagements = {}
        else:
            with open(_path(), "r", encoding="utf-8") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
                try:
                    _engagements = _replay(fh)
                    st = os.fstat(fh.fileno())
                    sig = (st.st_size, st.st_mtime_ns)
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        _signature = sig
        _loaded = True


def reset_for_tests() -> None:
    """Drop the in-memory index so the next call re-reads REPORTS_DIR.

    Picks up a RECON_REPORTS_DIR that a test set after import time.
    """
    global _loaded, _engagements, _signature, REPORTS_DIR
    with _lock:
        REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()
        _engagements = {}
        _signature = None
        _loaded = False


@contextmanager
def _mutation() -> Iterator["_Writer"]:
    """Exclusive read-modify-append section, safe across threads and processes."""
    global _loaded, _engagements, _signature
    with _lock:
        os.makedirs(REPORTS_DIR, exist_ok=True)
        with open(_path(), "a+", encoding="utf-8") as fh:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                st = os.fstat(fh.fileno())
                if not _loaded or (st.st_size, st.st_mtime_ns) != _signature:
                    _engagements = _replay(fh)
                    _loaded = True
                yield _Writer(fh)
                fh.flush()
                st = os.fstat(fh.fileno())
                _signature = (st.st_size, st.st_mtime_ns)
            finally:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


class _Writer:
    """Handed out by _mutation(); persists a record and updates the index."""

    def __init__(self, fh) -> None:
        self._fh = fh

    def put(self, record: dict) -> dict:
        # Normalise through the model so the stored shape is always complete.
        rec = Engagement.model_validate(record).model_dump()
        self._fh.seek(0, os.SEEK_END)
        self._fh.write(json.dumps(rec, ensure_ascii=False, sort_keys=True) + "\n")
        self._fh.flush()
        os.fsync(self._fh.fileno())
        _engagements[rec["id"]] = rec
        return _copy(rec)


def _copy(rec: dict) -> dict:
    return json.loads(json.dumps(rec))


def _require(eid: str) -> dict:
    rec = _engagements.get(eid)
    if rec is None:
        raise NotFound(f"engagement {eid} not found")
    return _copy(rec)


def _find_goal(rec: dict, goal_id: str) -> dict:
    for g in rec.get("goals", []):
        if g.get("id") == goal_id:
            return g
    raise NotFound(f"goal {goal_id} not found in engagement {rec.get('id')}")


def _build_goal(goal: dict) -> dict:
    data = dict(goal)
    if not data.get("id"):
        data["id"] = new_goal_id()
    return Goal.model_validate(data).model_dump()


# --------------------------------------------------------------------------
# Engagements
# --------------------------------------------------------------------------

def add_engagement(engagement: dict) -> str:
    """Create an engagement from a plain dict. Returns the new id.

    ``engagement`` is shaped like EngagementCreate. ``goals`` may be dicts
    without ids; ids are assigned here. The id is a hash of name+created_at;
    if two engagements with the same name land in the same second, a counter
    salt keeps them distinct instead of one overwriting the other.
    """
    with _mutation() as w:
        now = _now_iso()
        created = engagement.get("created_at") or now
        name = (engagement.get("name") or "").strip()
        if not name:
            raise ValueError("engagement name must not be blank")
        eid = engagement_id(name, created)
        n = 1
        while eid in _engagements:
            n += 1
            eid = engagement_id(name, created, salt=str(n))
        rec = {k: v for k, v in engagement.items() if v is not None}
        rec.update({
            "id": eid,
            "name": name,
            "status": engagement.get("status") or "draft",
            "goals": [_build_goal(g) for g in engagement.get("goals") or []],
            "created_at": created,
            "updated_at": now,
        })
        w.put(rec)
        return eid


def get(eid: str) -> Optional[dict]:
    """Return one engagement record (a copy), or None."""
    load()
    with _lock:
        rec = _engagements.get(eid)
        return _copy(rec) if rec else None


def list_engagements(
    *,
    status: Optional[str] = None,
    category: Optional[str] = None,
    workspace_id: Optional[str] = None,
    archived: bool = False,
) -> List[dict]:
    """Return engagements matching every filter given, newest update first.

    ``archived=False`` (the default) hides archived engagements; ``archived=True``
    returns only archived ones. Asking for ``status="archived"`` explicitly
    implies ``archived=True``.
    """
    load()
    if status == "archived":
        archived = True
    with _lock:
        rows = []
        for rec in _engagements.values():
            is_archived = rec.get("status") == "archived"
            if is_archived != bool(archived):
                continue
            if status is not None and rec.get("status") != status:
                continue
            if category is not None and rec.get("category") != category:
                continue
            if workspace_id is not None and rec.get("workspace_id") != workspace_id:
                continue
            rows.append(_copy(rec))
    rows.sort(key=lambda r: (r.get("updated_at", ""), r.get("created_at", "")), reverse=True)
    return rows


# Fields update() may change. Status, goals and identity go through their own
# functions so the transition rules and goal bookkeeping can't be bypassed.
UPDATABLE = ("name", "description", "category", "assignees", "notes", "tags",
             "start_date", "end_date", "scope_ref", "workspace_id")


def update(eid: str, **fields) -> dict:
    """Update top-level fields of an engagement. Returns the updated record."""
    unknown = [k for k in fields if k not in UPDATABLE]
    if unknown:
        raise ValueError(f"cannot update field(s): {', '.join(sorted(unknown))}")
    with _mutation() as w:
        rec = _require(eid)
        rec.update(fields)
        rec["updated_at"] = _now_iso()
        return w.put(rec)


def set_status(eid: str, new_status: str) -> dict:
    """Move an engagement to ``new_status``, enforcing ALLOWED_TRANSITIONS.

    Setting the current status again is a no-op. The first move to "running"
    stamps start_date if it is empty. Archiving remembers the status it came
    from so a restore can offer it back.
    """
    if new_status not in STATUSES:
        raise ValueError(f"unknown status {new_status!r}")
    with _mutation() as w:
        rec = _require(eid)
        current = rec.get("status", "draft")
        if new_status == current:
            return rec
        if new_status not in ALLOWED_TRANSITIONS.get(current, set()):
            raise InvalidTransition(f"cannot move engagement from {current} to {new_status}")
        now = _now_iso()
        if new_status == "archived":
            rec["previous_status"] = current
        elif current == "archived":
            rec["previous_status"] = None
        if new_status == "running" and not rec.get("start_date"):
            rec["start_date"] = now[:10]
        rec["status"] = new_status
        rec["updated_at"] = now
        return w.put(rec)


def archive(eid: str) -> dict:
    """Archive an engagement (status = "archived"). Never deletes anything."""
    return set_status(eid, "archived")


def unarchive(eid: str) -> dict:
    """Restore an archived engagement to the status it had before archiving."""
    rec = get(eid)
    if rec is None:
        raise NotFound(f"engagement {eid} not found")
    if rec.get("status") != "archived":
        return rec
    return set_status(eid, rec.get("previous_status") or "draft")


# --------------------------------------------------------------------------
# Goals
# --------------------------------------------------------------------------

def add_goal(engagement_id_: str, goal: dict) -> dict:
    """Append a goal to an engagement. Returns the stored goal (with its id)."""
    with _mutation() as w:
        rec = _require(engagement_id_)
        g = _build_goal(goal)
        if any(x.get("id") == g["id"] for x in rec["goals"]):
            g["id"] = new_goal_id()
        rec["goals"].append(g)
        rec["updated_at"] = _now_iso()
        w.put(rec)
        return dict(g)


GOAL_UPDATABLE = ("title", "kind", "target", "tool", "done", "required_count", "note")


def update_goal(engagement_id_: str, goal_id: str, **fields) -> dict:
    """Update fields of one goal. Returns the updated goal."""
    unknown = [k for k in fields if k not in GOAL_UPDATABLE]
    if unknown:
        raise ValueError(f"cannot update goal field(s): {', '.join(sorted(unknown))}")
    with _mutation() as w:
        rec = _require(engagement_id_)
        g = _find_goal(rec, goal_id)
        g.update(fields)
        rec["updated_at"] = _now_iso()
        saved = w.put(rec)
        return _find_goal(saved, goal_id)


def mark_goal_done(engagement_id_: str, goal_id: str, done: bool = True) -> dict:
    """Tick (or untick) a goal. Returns the updated goal."""
    return update_goal(engagement_id_, goal_id, done=bool(done))


def remove_goal(engagement_id_: str, goal_id: str) -> dict:
    """Remove a goal from an engagement. Returns the updated engagement."""
    with _mutation() as w:
        rec = _require(engagement_id_)
        _find_goal(rec, goal_id)  # 404 if absent
        rec["goals"] = [g for g in rec["goals"] if g.get("id") != goal_id]
        rec["updated_at"] = _now_iso()
        return w.put(rec)


def _link(engagement_id_: str, goal_id: str, field: str, value: str, attach: bool) -> dict:
    value = (value or "").strip()
    if not value:
        raise ValueError("id to link must not be empty")
    with _mutation() as w:
        rec = _require(engagement_id_)
        g = _find_goal(rec, goal_id)
        ids = g.setdefault(field, [])
        stamps = g.setdefault("linked_at", {})
        if attach and value not in ids:
            ids.append(value)
            stamps[value] = _now_iso()
        elif not attach and value in ids:
            ids.remove(value)
            # Keep the stamp if the same id is still linked through the other list.
            other = "linked_finding_ids" if field == "linked_job_ids" else "linked_job_ids"
            if value not in g.get(other, []):
                stamps.pop(value, None)
        else:
            return dict(g)  # nothing to change; don't grow the log
        rec["updated_at"] = _now_iso()
        saved = w.put(rec)
        return _find_goal(saved, goal_id)


def attach_job(engagement_id_: str, goal_id: str, job_id: str) -> dict:
    """Count a job toward a goal. Idempotent. Returns the updated goal."""
    return _link(engagement_id_, goal_id, "linked_job_ids", job_id, True)


def attach_finding(engagement_id_: str, goal_id: str, finding_id: str) -> dict:
    """Count a finding toward a goal. Idempotent. Returns the updated goal."""
    return _link(engagement_id_, goal_id, "linked_finding_ids", finding_id, True)


def detach_job(engagement_id_: str, goal_id: str, job_id: str) -> dict:
    return _link(engagement_id_, goal_id, "linked_job_ids", job_id, False)


def detach_finding(engagement_id_: str, goal_id: str, finding_id: str) -> dict:
    return _link(engagement_id_, goal_id, "linked_finding_ids", finding_id, False)


# The public name asked for by the module contract. Defined last, and nothing
# above calls the builtin by its bare name, so shadowing it here is harmless.
list = list_engagements  # noqa: A001
