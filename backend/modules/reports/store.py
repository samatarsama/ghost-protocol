#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
store.py - JSONL-backed, append-only storage for findings and marks.

No database. Two files hold everything:

    reports/findings.jsonl   every finding ever submitted (append-only log)
    reports/marks.jsonl      mark records + their full note history

Both are append-only logs: we never rewrite a line in place. To update a
record (bump a finding's seen_count, add a note to a mark) we append a new
line with the same id; the in-memory index keeps the latest version, so the
last line for an id wins when we rebuild on startup.

Writes take an exclusive fcntl.flock on the file so two workers appending at
once can't interleave a line. Reads happen out of the in-memory index, which
is rebuilt once on first use by scanning the whole file.

Everything here works with plain dicts. Validation lives in models.py and in
the route layer; the store just persists and indexes.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

try:  # POSIX file locking. Degrades to a no-op lock on platforms without it.
    import fcntl
except ImportError:  # pragma: no cover - Windows / exotic
    fcntl = None


# --------------------------------------------------------------------------
# Paths. Resolved relative to the repo root (three levels up from this file:
#   backend/modules/reports/store.py -> recon_suite/) unless overridden by
# RECON_REPORTS_DIR, which the tests use to point at a scratch directory.
# --------------------------------------------------------------------------

def _default_reports_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "reports")


REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()


def _paths():
    return (
        os.path.join(REPORTS_DIR, "findings.jsonl"),
        os.path.join(REPORTS_DIR, "marks.jsonl"),
    )


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# --------------------------------------------------------------------------
# In-memory index. Guarded by a lock so the FastAPI threadpool is safe.
# --------------------------------------------------------------------------

_lock = threading.RLock()
_findings: Dict[str, dict] = {}
_marks: Dict[str, dict] = {}
_loaded = False


def finding_id(source: str, target: str, title: str, payload: str) -> str:
    """Stable short id: first 12 hex chars of sha256(source|target|title|payload).

    Two submissions that agree on all four collapse to the same finding, which
    is what drives dedup: a repeat bumps seen_count instead of inserting.
    """
    raw = "\x00".join([source or "", target or "", title or "", payload or ""])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def _ensure_dir() -> None:
    os.makedirs(REPORTS_DIR, exist_ok=True)


def _append_line(path: str, record: dict) -> None:
    """Append one JSON record as a line, holding an exclusive lock while we do."""
    _ensure_dir()
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    with open(path, "a", encoding="utf-8") as fh:
        if fcntl is not None:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            fh.write(line + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def _scan(path: str) -> Dict[str, dict]:
    """Replay a JSONL log into {id: latest_record}. Later lines override earlier."""
    out: Dict[str, dict] = {}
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
                    continue  # tolerate a torn final line
                rid = rec.get("id")
                if rid:
                    out[rid] = rec
        finally:
            if fcntl is not None:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    return out


def load(force: bool = False) -> None:
    """Rebuild the in-memory index from disk. Called lazily and on startup."""
    global _loaded, _findings, _marks
    with _lock:
        if _loaded and not force:
            return
        f_path, m_path = _paths()
        _findings = _scan(f_path)
        _marks = _scan(m_path)
        _loaded = True


def _require_loaded() -> None:
    if not _loaded:
        load()


def reset_for_tests() -> None:
    """Drop the in-memory index so the next call re-reads REPORTS_DIR.

    Picks up a RECON_REPORTS_DIR that a test set after import time.
    """
    global _loaded, _findings, _marks, REPORTS_DIR
    with _lock:
        REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()
        _findings = {}
        _marks = {}
        _loaded = False


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

def add_finding(finding: dict) -> str:
    """Add a finding, or bump an existing one. Returns the finding id.

    `finding` is a plain dict shaped like FindingSubmission. A duplicate (same
    source+target+title+payload) bumps seen_count and refreshes last_seen
    rather than inserting a second record.
    """
    _require_loaded()
    with _lock:
        fid = finding_id(
            finding.get("source", ""),
            finding.get("target", ""),
            finding.get("title", ""),
            finding.get("payload", ""),
        )
        now = _now_iso()
        existing = _findings.get(fid)
        if existing:
            rec = dict(existing)
            rec["seen_count"] = int(rec.get("seen_count", 1)) + 1
            rec["last_seen"] = now
            # A repeat may carry fresher evidence; keep the newest non-empty.
            for key in ("evidence", "response_snippet"):
                if finding.get(key):
                    rec[key] = finding[key]
        else:
            detected = finding.get("detected_at") or now
            rec = {
                "id": fid,
                "source": finding.get("source", ""),
                "target": finding.get("target", ""),
                "title": finding.get("title", ""),
                "severity": finding.get("severity", "info"),
                "evidence": finding.get("evidence", ""),
                "payload": finding.get("payload", ""),
                "response_snippet": finding.get("response_snippet", ""),
                "detected_at": detected,
                "first_seen": now,
                "last_seen": now,
                "seen_count": 1,
            }
        _findings[fid] = rec
        _append_line(_paths()[0], rec)
        return fid


def get_finding(fid: str) -> Optional[dict]:
    _require_loaded()
    with _lock:
        rec = _findings.get(fid)
        return dict(rec) if rec else None


def _marked_ids() -> set:
    return {m.get("finding_id") for m in _marks.values()}


def list_findings(
    *,
    target: Optional[str] = None,
    source: Optional[str] = None,
    severity: Optional[str] = None,
    marked: Optional[bool] = None,
) -> List[dict]:
    """Return findings matching every filter given, severity-sorted then newest."""
    _require_loaded()
    with _lock:
        marked_set = _marked_ids() if marked is not None else set()
        rows = []
        for rec in _findings.values():
            if target is not None and rec.get("target") != target:
                continue
            if source is not None and rec.get("source") != source:
                continue
            if severity is not None and rec.get("severity") != severity:
                continue
            if marked is not None:
                is_marked = rec.get("id") in marked_set
                if is_marked != bool(marked):
                    continue
            rows.append(dict(rec))

    from .models import SEVERITY_ORDER

    # Severity ascending (critical first); within a severity, newest first.
    rows.sort(
        key=lambda r: (
            SEVERITY_ORDER.get(r.get("severity", "info"), 99),
            _neg_time(r.get("last_seen", "")),
        )
    )
    return rows


def _neg_time(iso: str):
    """Sort key that puts the most recent timestamp first."""
    return tuple(-ord(c) for c in iso)


# --------------------------------------------------------------------------
# Marks (store-level primitives; higher-level logic is in marking.py)
# --------------------------------------------------------------------------

def put_mark(mark: dict) -> None:
    """Append a mark record and update the index. Caller owns the id/timestamps."""
    _require_loaded()
    with _lock:
        _marks[mark["id"]] = dict(mark)
        _append_line(_paths()[1], mark)


def get_mark(mark_id: str) -> Optional[dict]:
    _require_loaded()
    with _lock:
        rec = _marks.get(mark_id)
        return dict(rec) if rec else None


def all_marks() -> List[dict]:
    _require_loaded()
    with _lock:
        return [dict(m) for m in _marks.values()]


def marks_for_finding(fid: str) -> List[dict]:
    _require_loaded()
    with _lock:
        return [dict(m) for m in _marks.values() if m.get("finding_id") == fid]
