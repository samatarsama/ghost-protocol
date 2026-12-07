#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
store.py - JSONL-backed storage for notifications.

Append-only log at ``reports/notifications.jsonl`` with the same fcntl pattern
as the reports store. Unlike findings, notifications are never deduped: each is
a distinct event. "mark read" and "clear" append new state lines; the
in-memory index keeps the latest version per id.

The ring buffer and SSE fan-out live in bus.py; this module only persists and
indexes.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None


def _default_reports_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "reports")


REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()

LEVELS = ("info", "success", "warn", "critical")
REF_KINDS = ("finding", "job", "engagement", "asset", "scope", "system")


def _path() -> str:
    return os.path.join(REPORTS_DIR, "notifications.jsonl")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id() -> str:
    return "ntf_" + secrets.token_hex(5)


_lock = threading.RLock()
_notifications: Dict[str, dict] = {}
_loaded = False


def _ensure_dir() -> None:
    os.makedirs(REPORTS_DIR, exist_ok=True)


def _append_line(record: dict) -> None:
    _ensure_dir()
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    with open(_path(), "a", encoding="utf-8") as fh:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _scan() -> Dict[str, dict]:
    out: Dict[str, dict] = {}
    path = _path()
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as fh:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_SH)
        try:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                rid = rec.get("id")
                if rid:
                    out[rid] = rec
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return out


def load(force: bool = False) -> None:
    global _loaded, _notifications
    with _lock:
        if _loaded and not force:
            return
        _notifications = _scan()
        _loaded = True


def _require_loaded() -> None:
    if not _loaded:
        load()


def reset_for_tests() -> None:
    global _loaded, _notifications, REPORTS_DIR
    with _lock:
        REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()
        _notifications = {}
        _loaded = False


# --------------------------------------------------------------------------
# Writes
# --------------------------------------------------------------------------

def normalize(n: dict) -> dict:
    """Fill defaults / validate shape for a notification dict. Returns a copy."""
    level = n.get("level", "info")
    if level not in LEVELS:
        level = "info"
    ref = n.get("ref")
    if ref is not None:
        if not isinstance(ref, dict) or ref.get("kind") not in REF_KINDS:
            ref = None
    rec = {
        "id": n.get("id") or new_id(),
        "at": n.get("at") or _now_iso(),
        "level": level,
        "title": str(n.get("title", "")),
        "body": str(n.get("body", "")),
        "source": str(n.get("source", "system")),
        "ref": ref,
        "read": bool(n.get("read", False)),
        "workspace_id": n.get("workspace_id"),
    }
    return rec


def persist(rec: dict) -> dict:
    """Store (or update) one normalized notification record."""
    _require_loaded()
    with _lock:
        _notifications[rec["id"]] = dict(rec)
        _append_line(rec)
        return dict(rec)


def get(ntf_id: str) -> Optional[dict]:
    _require_loaded()
    with _lock:
        rec = _notifications.get(ntf_id)
        return dict(rec) if rec else None


def list_notifications(
    *,
    unread: Optional[bool] = None,
    since: Optional[str] = None,
    workspace_id: Optional[str] = None,
    limit: int = 100,
) -> List[dict]:
    """Reverse-chronological. ``since`` keeps records with at > since."""
    _require_loaded()
    with _lock:
        rows = []
        for rec in _notifications.values():
            if unread is not None and bool(rec.get("read")) == bool(unread):
                # unread=True wants read==False
                continue
            if since is not None and (rec.get("at", "") <= since):
                continue
            if workspace_id is not None and rec.get("workspace_id") != workspace_id:
                continue
            rows.append(dict(rec))
    rows.sort(key=lambda r: r.get("at", ""), reverse=True)
    if limit and limit > 0:
        rows = rows[:limit]
    return rows


def mark_read(ids: Optional[List[str]] = None, *, all_: bool = False) -> int:
    """Mark the given ids (or all) as read. Returns how many changed."""
    _require_loaded()
    changed = 0
    with _lock:
        targets = list(_notifications.keys()) if all_ else list(ids or [])
        for tid in targets:
            rec = _notifications.get(tid)
            if rec is None or rec.get("read"):
                continue
            nr = dict(rec)
            nr["read"] = True
            _notifications[tid] = nr
            _append_line(nr)
            changed += 1
    return changed


def clear_all() -> int:
    """Drop every notification (truncate the log + index). Returns count removed."""
    global _notifications
    _require_loaded()
    with _lock:
        count = len(_notifications)
        _notifications = {}
        _ensure_dir()
        # truncate the file
        open(_path(), "w", encoding="utf-8").close()
    return count


def unread_count(*, workspace_id: Optional[str] = None) -> int:
    _require_loaded()
    with _lock:
        return sum(
            1 for r in _notifications.values()
            if not r.get("read")
            and (workspace_id is None or r.get("workspace_id") == workspace_id)
        )
