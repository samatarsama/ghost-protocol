"""JSONL stores for the Repeater: saved requests, collections, send history.

Three append-only logs under ``reports/`` (override the directory with
``RECON_REPORTS_DIR``)::

    repeater_requests.jsonl      saved requests (last line for an id wins)
    repeater_collections.jsonl   collections (last line for an id wins)
    repeater_sends.jsonl         send results (append-only, newest at the tail)

``requests`` and ``collections`` are keyed by ``id`` and replayed with
last-line-wins semantics; a delete appends a ``{"id":..., "deleted": true}``
tombstone rather than rewriting the file. Sends are pure append (one send is
never edited). Appends are serialised with ``fcntl.flock`` on a sidecar lock
file plus an in-process lock, matching the audit stores.

No redaction happens here (unlike the audit stores): the whole point of the
Repeater is to let the researcher see and replay the exact bytes, including
their own Authorization headers. These files therefore may contain secrets the
operator typed; they live alongside the other ``reports/`` artefacts.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

try:  # POSIX file locking; degrades to the in-process lock elsewhere.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore


class NotFound(KeyError):
    def __str__(self) -> str:
        return str(self.args[0]) if self.args else "not found"


# ---------------------------------------------------------------------------
# Paths / ids / time
# ---------------------------------------------------------------------------
def _default_reports_dir() -> str:
    here = os.path.dirname(os.path.abspath(__file__))  # backend/modules/repeater
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "reports")


def reports_dir() -> str:
    """Resolved on every call so tests can retarget via RECON_REPORTS_DIR."""
    return os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()


def _path(stem: str) -> str:
    return os.path.join(reports_dir(), stem)


REQUESTS_FILE = "repeater_requests.jsonl"
COLLECTIONS_FILE = "repeater_collections.jsonl"
SENDS_FILE = "repeater_sends.jsonl"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def new_id(prefix: str, nbytes: int = 5) -> str:
    """``req_``/``send_`` use 5 bytes (10 hex); ``col_`` uses 4 bytes (8 hex)."""
    return f"{prefix}_{secrets.token_hex(nbytes)}"


# ---------------------------------------------------------------------------
# Low-level JSONL helpers (one lock per file stem)
# ---------------------------------------------------------------------------
_locks: Dict[str, threading.RLock] = {}
_locks_guard = threading.Lock()


def _lock_for(stem: str) -> threading.RLock:
    with _locks_guard:
        lk = _locks.get(stem)
        if lk is None:
            lk = _locks[stem] = threading.RLock()
        return lk


class _FileLock:
    def __init__(self, stem: str):
        self.stem = stem
        self.directory = reports_dir()
        self.lock_path = os.path.join(self.directory, f".{stem}.lock")
        self._tlock = _lock_for(stem)
        self.fh = None

    def __enter__(self):
        self._tlock.acquire()
        try:
            os.makedirs(self.directory, exist_ok=True)
            if fcntl is not None:
                self.fh = open(self.lock_path, "a+")
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)
        except BaseException:
            self._tlock.release()
            raise
        return self

    def __exit__(self, *exc):
        try:
            if self.fh is not None:
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
                self.fh.close()
        finally:
            self._tlock.release()


def _read_all(stem: str) -> List[dict]:
    """Every record in the file, in write (chronological) order. Corrupt /
    torn lines are skipped."""
    path = _path(stem)
    out: List[dict] = []
    try:
        fh = open(path, "rb")
    except OSError:
        return out
    with fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                out.append(rec)
    return out


def _append(stem: str, obj: dict) -> dict:
    line = (json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str) + "\n").encode("utf-8")
    with _FileLock(stem):
        fd = os.open(_path(stem), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
    return obj


def _replay_keyed(stem: str) -> Dict[str, dict]:
    """Last line per id wins; tombstones (``deleted: true``) drop the id."""
    index: Dict[str, dict] = {}
    for rec in _read_all(stem):
        rid = rec.get("id")
        if not rid:
            continue
        if rec.get("deleted"):
            index.pop(rid, None)
        else:
            index[rid] = rec
    return index


# ---------------------------------------------------------------------------
# Request shape normalisation
# ---------------------------------------------------------------------------
_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
REQUEST_FIELDS = (
    "collection_id", "name", "method", "url", "headers", "body",
    "content_type", "tags", "notes", "last_send_id",
)


def _norm_headers(headers: Any) -> List[List[str]]:
    out: List[List[str]] = []
    if headers is None:
        return out
    if isinstance(headers, dict):
        pairs = list(headers.items())
    else:
        pairs = []
        for p in headers:
            if isinstance(p, (list, tuple)) and len(p) >= 2:
                pairs.append((p[0], p[1]))
            elif isinstance(p, (list, tuple)) and len(p) == 1:
                pairs.append((p[0], ""))
    for k, v in pairs:
        out.append([str(k), "" if v is None else str(v)])
    return out


def _norm_method(method: Any) -> str:
    m = str(method or "GET").strip().upper()
    return m if m in _METHODS else (m or "GET")


def normalize_request(req: dict) -> dict:
    """Return a fully-shaped request dict (without id/timestamps)."""
    req = req or {}
    tags = req.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    body = req.get("body")
    return {
        "collection_id": req.get("collection_id") or None,
        "name": str(req.get("name") or "").strip(),
        "method": _norm_method(req.get("method")),
        "url": str(req.get("url") or "").strip(),
        "headers": _norm_headers(req.get("headers")),
        "body": None if body is None else str(body),
        "content_type": (str(req["content_type"]).strip() or None)
        if req.get("content_type") else None,
        "tags": [str(t) for t in tags],
        "notes": str(req.get("notes") or ""),
        "last_send_id": req.get("last_send_id") or None,
    }


# ---------------------------------------------------------------------------
# Requests
# ---------------------------------------------------------------------------
def add_request(req: dict) -> str:
    """Create or upsert a request. If ``req["id"]`` is present and already
    exists, this merges onto the stored record (an upsert). Returns the id."""
    req = dict(req or {})
    rid = req.get("id")
    existing = get_request(rid) if rid else None
    shaped = normalize_request(req)
    now = now_iso()
    if existing:
        rec = dict(existing)
        rec.update(shaped)
        rec["updated_at"] = now
    else:
        rid = rid or new_id("req", 5)
        rec = shaped
        rec["id"] = rid
        rec["created_at"] = now
        rec["updated_at"] = now
    _append(REQUESTS_FILE, rec)
    return rec["id"]


def update_request(request_id: str, **patch: Any) -> dict:
    """Apply a patch to a saved request (append a new revision). Only the
    editable fields in ``REQUEST_FIELDS`` are honoured. Raises NotFound."""
    existing = get_request(request_id)
    if existing is None:
        raise NotFound(request_id)
    rec = dict(existing)
    for key, value in patch.items():
        if key not in REQUEST_FIELDS:
            continue
        if key == "headers":
            rec[key] = _norm_headers(value)
        elif key == "method":
            rec[key] = _norm_method(value)
        elif key == "tags":
            if isinstance(value, str):
                value = [t.strip() for t in value.split(",") if t.strip()]
            rec[key] = [str(t) for t in (value or [])]
        elif key == "body":
            rec[key] = None if value is None else str(value)
        else:
            rec[key] = value
    rec["updated_at"] = now_iso()
    _append(REQUESTS_FILE, rec)
    return rec


def delete_request(request_id: str) -> bool:
    if get_request(request_id) is None:
        return False
    _append(REQUESTS_FILE, {"id": request_id, "deleted": True, "at": now_iso()})
    return True


def get_request(request_id: Optional[str]) -> Optional[dict]:
    if not request_id:
        return None
    return _replay_keyed(REQUESTS_FILE).get(request_id)


def list_requests(collection_id: Optional[str] = None, tag: Optional[str] = None,
                  q: Optional[str] = None) -> List[dict]:
    """Saved requests, newest-updated first, with optional filters."""
    recs = list(_replay_keyed(REQUESTS_FILE).values())
    if collection_id is not None:
        recs = [r for r in recs if (r.get("collection_id") or None) == (collection_id or None)]
    if tag:
        tl = tag.lower()
        recs = [r for r in recs if any(tl == str(t).lower() for t in (r.get("tags") or []))]
    if q:
        ql = q.lower()

        def _hay(r: dict) -> str:
            return "\n".join([
                str(r.get("name") or ""), str(r.get("url") or ""),
                str(r.get("notes") or ""), " ".join(str(t) for t in (r.get("tags") or [])),
                str(r.get("method") or ""),
            ]).lower()

        recs = [r for r in recs if ql in _hay(r)]
    recs.sort(key=lambda r: str(r.get("updated_at") or r.get("created_at") or ""), reverse=True)
    return recs


# ---------------------------------------------------------------------------
# Sends (append-only)
# ---------------------------------------------------------------------------
def add_send(send_entry: dict) -> str:
    """Append one send result. Also points the parent request's
    ``last_send_id`` at it (when ``request_id`` is set). Returns the send id."""
    rec = dict(send_entry or {})
    rec.setdefault("id", new_id("send", 5))
    rec.setdefault("sent_at", now_iso())
    _append(SENDS_FILE, rec)
    req_id = rec.get("request_id")
    if req_id and get_request(req_id) is not None:
        try:
            update_request(req_id, last_send_id=rec["id"])
        except NotFound:
            pass
    return rec["id"]


def get_send(send_id: str) -> Optional[dict]:
    if not send_id:
        return None
    for rec in reversed(_read_all(SENDS_FILE)):
        if rec.get("id") == send_id:
            return rec
    return None


def list_sends(request_id: Optional[str] = None, limit: int = 100) -> List[dict]:
    """Send history, newest first. Filter by ``request_id`` when given."""
    out: List[dict] = []
    for rec in reversed(_read_all(SENDS_FILE)):
        if request_id is not None and rec.get("request_id") != request_id:
            continue
        out.append(rec)
        if limit and len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# Collections
# ---------------------------------------------------------------------------
def add_collection(col: dict) -> str:
    col = dict(col or {})
    cid = col.get("id") or new_id("col", 4)
    rec = {
        "id": cid,
        "name": str(col.get("name") or "").strip() or "Untitled collection",
        "description": str(col.get("description") or ""),
        "created_at": col.get("created_at") or now_iso(),
    }
    _append(COLLECTIONS_FILE, rec)
    return cid


def list_collections() -> List[dict]:
    recs = list(_replay_keyed(COLLECTIONS_FILE).values())
    recs.sort(key=lambda r: str(r.get("created_at") or ""))
    return recs


def delete_collection(collection_id: str) -> bool:
    """Delete a collection. Its requests are orphaned (left in place, their
    ``collection_id`` dangling) -- never deleted."""
    if collection_id not in _replay_keyed(COLLECTIONS_FILE):
        return False
    _append(COLLECTIONS_FILE, {"id": collection_id, "deleted": True, "at": now_iso()})
    return True


# ---------------------------------------------------------------------------
# Test helper
# ---------------------------------------------------------------------------
def reset_for_tests() -> None:
    """Drop the per-file in-process locks (paths are resolved lazily anyway)."""
    with _locks_guard:
        _locks.clear()
