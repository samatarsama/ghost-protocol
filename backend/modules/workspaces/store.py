#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
store.py - JSONL-backed storage for workspaces.

Same pattern as modules/reports/store.py: an append-only log at
``reports/workspaces.jsonl``, an in-memory index rebuilt by replaying the log
(last line for an id wins), and an exclusive fcntl lock held while appending.

A soft-delete is just another appended line with ``deleted=true``; the index
keeps it but ``list_workspaces`` hides it by default.

The "current workspace" is global, in-memory process state -- exactly like the
current scope in backend/scope.py. It is NOT persisted: on restart nothing is
active until something calls set_current_workspace (the activate route does).
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

try:  # POSIX file locking. Degrades to a no-op lock elsewhere.
    import fcntl
except ImportError:  # pragma: no cover - Windows / exotic
    fcntl = None


def _default_reports_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "reports")


REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()


def _path() -> str:
    return os.path.join(REPORTS_DIR, "workspaces.jsonl")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_id() -> str:
    """ws_<8 hex> identifier."""
    return "ws_" + secrets.token_hex(4)


# --------------------------------------------------------------------------
# In-memory index + current-workspace state.
# --------------------------------------------------------------------------

_lock = threading.RLock()
_workspaces: Dict[str, dict] = {}
_loaded = False
_current_id: Optional[str] = None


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
    global _loaded, _workspaces
    with _lock:
        if _loaded and not force:
            return
        _workspaces = _scan()
        _loaded = True


def _require_loaded() -> None:
    if not _loaded:
        load()


def reset_for_tests() -> None:
    """Drop in-memory state so the next call re-reads REPORTS_DIR."""
    global _loaded, _workspaces, REPORTS_DIR, _current_id
    with _lock:
        REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()
        _workspaces = {}
        _loaded = False
        _current_id = None


# --------------------------------------------------------------------------
# CRUD
# --------------------------------------------------------------------------

def create_workspace(data: dict) -> dict:
    """Create a workspace from a dict shaped like WorkspaceCreate. Returns record."""
    _require_loaded()
    with _lock:
        rec = {
            "id": new_id(),
            "name": data.get("name", ""),
            "description": data.get("description", ""),
            "color": data.get("color", "#4f8cff"),
            "created_at": _now_iso(),
            "active_scope_ref": data.get("active_scope_ref"),
            "active_engagement_id": data.get("active_engagement_id"),
            "tags": list(data.get("tags", []) or []),
            "deleted": False,
        }
        _workspaces[rec["id"]] = rec
        _append_line(rec)
        return dict(rec)


def get_workspace(ws_id: str, *, include_deleted: bool = False) -> Optional[dict]:
    _require_loaded()
    with _lock:
        rec = _workspaces.get(ws_id)
        if rec is None:
            return None
        if rec.get("deleted") and not include_deleted:
            return None
        return dict(rec)


def list_workspaces(*, include_deleted: bool = False, tag: Optional[str] = None) -> List[dict]:
    _require_loaded()
    with _lock:
        rows = []
        for rec in _workspaces.values():
            if rec.get("deleted") and not include_deleted:
                continue
            if tag is not None and tag not in (rec.get("tags") or []):
                continue
            rows.append(dict(rec))
    # newest first
    rows.sort(key=lambda r: r.get("created_at", ""), reverse=True)
    return rows


def update_workspace(ws_id: str, patch: dict) -> Optional[dict]:
    """Apply a partial update. Returns the new record, or None if unknown."""
    _require_loaded()
    with _lock:
        existing = _workspaces.get(ws_id)
        if existing is None or existing.get("deleted"):
            return None
        rec = dict(existing)
        for key in ("name", "description", "color", "active_scope_ref",
                    "active_engagement_id", "tags"):
            if key in patch and patch[key] is not None:
                rec[key] = patch[key]
        _workspaces[ws_id] = rec
        _append_line(rec)
        return dict(rec)


def delete_workspace(ws_id: str) -> bool:
    """Soft-delete: append a line with deleted=true. Returns True if it existed."""
    _require_loaded()
    with _lock:
        existing = _workspaces.get(ws_id)
        if existing is None or existing.get("deleted"):
            return False
        rec = dict(existing)
        rec["deleted"] = True
        _workspaces[ws_id] = rec
        _append_line(rec)
        global _current_id
        if _current_id == ws_id:
            _current_id = None
        return True


# --------------------------------------------------------------------------
# Current workspace (global in-memory state, like current scope)
# --------------------------------------------------------------------------

def set_current_workspace(ws_id: Optional[str]) -> Optional[dict]:
    """Make ws_id the active workspace. Pass None to deactivate.

    Raises KeyError if the id is unknown / deleted.
    """
    global _current_id
    _require_loaded()
    with _lock:
        if ws_id is None:
            _current_id = None
            return None
        rec = _workspaces.get(ws_id)
        if rec is None or rec.get("deleted"):
            raise KeyError(ws_id)
        _current_id = ws_id
        return dict(rec)


def get_current_workspace() -> Optional[dict]:
    """Return the active workspace record, or None."""
    _require_loaded()
    with _lock:
        if _current_id is None:
            return None
        rec = _workspaces.get(_current_id)
        if rec is None or rec.get("deleted"):
            return None
        return dict(rec)


def current_workspace_id() -> Optional[str]:
    with _lock:
        return _current_id
