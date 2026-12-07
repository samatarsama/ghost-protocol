#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""store.py -- persistence + live-run registry for the AI runner.

Run records live append-only in ``reports/ai_runs.jsonl`` (last line for an id
wins, like the engagements store). An in-memory map keeps the live ``Run``
objects plus their asyncio.Task handles so an active run can be stopped, resumed
after approval, and looked up without a disk round-trip.

This module holds no business logic -- the runner owns state transitions. Here
we only save/replay/snapshot and track which runs are live.
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from typing import Dict, List, Optional

from .models import Run

try:  # POSIX locking; degrades to a no-op elsewhere
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


def _default_reports_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "reports")


def _reports_dir() -> str:
    return os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()


def _path() -> str:
    return os.path.join(_reports_dir(), "ai_runs.jsonl")


_lock = threading.RLock()
# run_id -> {"run": Run, "task": asyncio.Task|None, "stop": bool}
_live: Dict[str, dict] = {}


def new_run_id() -> str:
    return "run_" + uuid.uuid4().hex[:10]


# ---------------------------------------------------------------------------
# Disk
# ---------------------------------------------------------------------------
def save(run: Run) -> None:
    """Append the run's current state as one JSONL line. Never raises up."""
    path = _path()
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        line = json.dumps(run.model_dump(), ensure_ascii=False, default=str) + "\n"
        with _lock:
            with open(path, "a", encoding="utf-8") as fh:
                if fcntl is not None:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                try:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                finally:
                    if fcntl is not None:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError as exc:  # pragma: no cover
        print(f"[ai_runner.store] save failed: {exc!r}")


def _replay() -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    path = _path()
    if not os.path.exists(path):
        return out
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                rid = rec.get("id") if isinstance(rec, dict) else None
                if rid:
                    out[rid] = rec
    except OSError:  # pragma: no cover
        return out
    return out


def load(run_id: str) -> Optional[dict]:
    """Return the latest persisted snapshot for a run id (a plain dict), or None.

    A live run is returned from memory so its in-flight state is current.
    """
    with _lock:
        if run_id in _live:
            return _live[run_id]["run"].model_dump()
    return _replay().get(run_id)


def list_runs(engagement_id: Optional[str] = None,
              status: Optional[str] = None) -> List[dict]:
    """All runs (live state overlaid on disk), newest first."""
    with _lock:
        merged = _replay()
        for rid, entry in _live.items():
            merged[rid] = entry["run"].model_dump()
    rows = list(merged.values())
    if engagement_id:
        rows = [r for r in rows if r.get("engagement_id") == engagement_id]
    if status:
        rows = [r for r in rows if r.get("status") == status]
    rows.sort(key=lambda r: r.get("started_at", ""), reverse=True)
    return rows


# ---------------------------------------------------------------------------
# Live registry
# ---------------------------------------------------------------------------
def register_live(run: Run) -> None:
    with _lock:
        _live[run.id] = {"run": run, "task": None, "stop": False}


def set_task(run_id: str, task) -> None:
    with _lock:
        if run_id in _live:
            _live[run_id]["task"] = task


def get_task(run_id: str):
    with _lock:
        entry = _live.get(run_id)
        return entry["task"] if entry else None


def get_live(run_id: str) -> Optional[Run]:
    with _lock:
        entry = _live.get(run_id)
        return entry["run"] if entry else None


def request_stop(run_id: str) -> bool:
    """Flag a run to stop at its next yield point. Returns True if it was live."""
    with _lock:
        entry = _live.get(run_id)
        if not entry:
            return False
        entry["stop"] = True
        return True


def stop_requested(run_id: str) -> bool:
    with _lock:
        entry = _live.get(run_id)
        return bool(entry and entry["stop"])


def active_run_for(engagement_id: str) -> Optional[Run]:
    """The live run for an engagement whose status is still in-flight, if any."""
    active_states = {"planning", "running", "waiting_approval", "paused"}
    with _lock:
        for entry in _live.values():
            run = entry["run"]
            if run.engagement_id == engagement_id and run.status in active_states:
                return run
    return None


def list_active() -> List[dict]:
    active_states = {"planning", "running", "waiting_approval", "paused"}
    with _lock:
        return [entry["run"].brief() for entry in _live.values()
                if entry["run"].status in active_states]


def retire(run_id: str) -> None:
    """Drop a finished run from the live registry (its snapshot stays on disk)."""
    with _lock:
        _live.pop(run_id, None)


def reset_for_tests() -> None:
    with _lock:
        _live.clear()
