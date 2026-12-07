"""JSONL stores for the three audit streams (Traffic, Commands, LLM Records).

Layout (default ``<project>/reports/audit/``; override with ``RECON_AUDIT_DIR``,
or indirectly with ``RECON_REPORTS_DIR`` -> ``<that>/audit``)::

    traffic.jsonl        rotated at 50 MB -> traffic-YYYYMMDD-HHMMSS.jsonl
    commands.jsonl       rotated at 20 MB -> commands-YYYYMMDD-HHMMSS.jsonl
    llm_records.jsonl    rotated at 20 MB -> llm_records-YYYYMMDD-HHMMSS.jsonl

Every store offers ``write / tail / search / count / stats / purge``. Appends
are serialised with ``fcntl.flock`` on a sidecar lock file (so rotation, which
renames the data file, never invalidates the lock) plus an in-process lock.

Redaction happens inside ``write`` -- nothing sensitive reaches the disk:

* header-like keys (Authorization, Cookie, Set-Cookie, ...) -> ``<redacted:N bytes>``
* secret-like keys (password, token, api_key, key, ...)      -> ``<redacted>``
* ``key=`` / ``api_key=`` / ``token=`` ... inside any string  -> ``key=<redacted>``
* ``Bearer <token>`` inside any string                       -> ``Bearer <redacted>``
* request bodies and other long strings > 2000 chars are truncated with
  ``… (truncated)``; LLM system/user/response are cut to 500/500/2000.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sys
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

try:  # POSIX only; on other platforms we fall back to the in-process lock.
    import fcntl  # type: ignore
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore

from pydantic import BaseModel

from .models import (
    BODY_MAX, RESPONSE_MAX, SYSTEM_MAX, TRUNC_MARK, USER_MAX,
    CommandRecord, LLMRecord, TrafficRecord, new_id, now_iso, truncate,
)

MB = 1024 * 1024

# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------
SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-csrf-token",
})
SENSITIVE_KEYS = frozenset({
    "key", "api_key", "apikey", "api-key", "token", "access_token", "refresh_token",
    "id_token", "auth_token", "secret", "client_secret", "password", "passwd", "pwd",
})
_SECRET_NAMES = (
    r"api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|"
    r"client[_-]?secret|secret|password|passwd|pwd|token|key"
)
# name=value in query strings / form bodies. The look-behind stops us matching
# the tail of a longer name ("monkey=", "tokens_prompt="); values that are
# already a redaction marker start with "<" and are left alone (idempotent).
_QS_RE = re.compile(r"(?i)(?<![A-Za-z0-9_\-])(" + _SECRET_NAMES + r")=([^&#\s\"'<>]+)")
# "name": "value" inside JSON-ish text (request bodies).
_JSON_RE = re.compile(r'(?i)("(?:' + _SECRET_NAMES + r')"\s*:\s*)"(?!<redacted)[^"]*"')
# Credential after Bearer/Basic: >= 12 token chars with at least one non-letter,
# so prose like "basic authentication" is left alone.
_BEARER_RE = re.compile(
    r"(?i)\b(bearer|basic)\s+(?=[A-Za-z0-9._~+/\-]*[0-9._~+/=\-])[A-Za-z0-9._~+/\-]{12,}=*")
_HEADER_LINE_RE = re.compile(
    r"(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*)(?!<redacted)(.+)$"
)



def redact_text(text: str) -> str:
    """Redact secrets embedded in a free-form string (URL, body, error text)."""
    if not text:
        return text
    if "=" in text:
        text = _QS_RE.sub(lambda m: f"{m.group(1)}=<redacted>", text)
    if '"' in text:
        text = _JSON_RE.sub(lambda m: f'{m.group(1)}"<redacted>"', text)
    if ":" in text:
        text = _HEADER_LINE_RE.sub(
            lambda m: f"{m.group(1)}<redacted:{len(m.group(2).encode('utf-8', 'replace'))} bytes>", text)
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} <redacted>", text)
    return text


def redact_url(url: str) -> str:
    """Redact secrets in a URL: query-string secrets and ``user:pass@`` userinfo."""
    url = re.sub(r"(?i)^([a-z][a-z0-9+.\-]*://)[^/@\s]*:[^/@\s]*@", r"\1<redacted>@", url or "")
    return redact_text(url)


def _marker(value: Any) -> str:
    raw = value if isinstance(value, (bytes, bytearray)) else str(value).encode("utf-8", "replace")
    return f"<redacted:{len(raw)} bytes>"


def redact(obj: Any, *, max_str: int = BODY_MAX, _key: str = "", _depth: int = 0) -> Any:
    """Return a redacted deep copy of a JSON-like structure (see module docstring)."""
    if _depth > 12:
        return "<max depth>"
    if isinstance(obj, BaseModel):
        obj = obj.model_dump()
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            lk = ks.lower()
            already = isinstance(v, str) and v.startswith("<redacted")
            if lk in SENSITIVE_HEADERS and v not in (None, "") and not already:
                out[ks] = _marker(v)
            elif (lk in SENSITIVE_KEYS and v not in (None, "", False, True) and not already
                  and isinstance(v, (str, int, float, bytes))):
                out[ks] = "<redacted>"
            else:
                out[ks] = redact(v, max_str=max_str, _key=lk, _depth=_depth + 1)
        return out
    if isinstance(obj, (list, tuple, set)):
        return [redact(v, max_str=max_str, _key=_key, _depth=_depth + 1) for v in obj]
    if isinstance(obj, (bytes, bytearray)):
        obj = bytes(obj).decode("utf-8", "replace")
    if isinstance(obj, str):
        s = redact_url(obj) if _key in ("url", "target") else redact_text(obj)
        if len(s) > max_str and not s.endswith(TRUNC_MARK):
            s = s[:max_str] + TRUNC_MARK
        return s
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    return redact(str(obj), max_str=max_str, _key=_key, _depth=_depth + 1)


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------
_REL_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdw])\s*$", re.I)
_REL_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def parse_when(value: Any) -> Optional[datetime]:
    """Parse a time filter into an aware UTC datetime.

    Accepts ISO-8601 (``2026-01-02T03:04:05Z``), epoch seconds, or a relative
    age such as ``15m`` / ``1h`` / ``24h`` / ``7d`` (meaning "that long ago").
    Returns None for empty input; raises ValueError for garbage.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), timezone.utc)
    s = str(value).strip()
    if not s or s.lower() in ("all", "none", "null"):
        return None
    m = _REL_RE.match(s)
    if m:
        return datetime.now(timezone.utc) - timedelta(seconds=float(m.group(1)) * _REL_UNITS[m.group(2).lower()])
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return datetime.fromtimestamp(float(s), timezone.utc)
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    # A "+" offset sent un-encoded in a query string arrives as a space.
    s = re.sub(r" (\d\d:\d\d)$", r"+\1", s)
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _record_time(rec: dict) -> Optional[datetime]:
    try:
        return parse_when(rec.get("at"))
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------
def audit_dir() -> str:
    """Resolve the audit directory (evaluated on every call so tests can retarget)."""
    explicit = os.environ.get("RECON_AUDIT_DIR")
    if explicit:
        return explicit
    reports = os.environ.get("RECON_REPORTS_DIR")
    if not reports:
        here = os.path.abspath(__file__)  # backend/modules/audit/stores.py
        proj = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(here))))
        reports = os.path.join(proj, "reports")
    return os.path.join(reports, "audit")


def _env_mb(name: str, default_mb: float) -> int:
    try:
        return int(float(os.environ.get(name, "")) * MB)
    except ValueError:
        return int(default_mb * MB)


# ---------------------------------------------------------------------------
# Base store
# ---------------------------------------------------------------------------
class JsonlStore:
    """Append-only JSONL log with size-based rotation. Subclasses set the knobs."""

    name = "audit"                      # file stem
    stream = "audit"                    # public stream name used by the API
    id_prefix = "rec"
    model: Optional[type] = None
    default_max_bytes = 20 * MB
    max_env = ""                        # env var (in MB) overriding the cap
    text_fields: Tuple[str, ...] = ()   # searched by the free-text `q` filter
    exact_fields: Tuple[str, ...] = ()  # equality filters (comma list = any-of)
    prefix_fields: Tuple[str, ...] = () # prefix filters ("scanners.*")
    field_limits: Dict[str, int] = {}   # per-field truncation applied on write

    def __init__(self, directory: Optional[str] = None, max_bytes: Optional[int] = None):
        self.directory = directory or audit_dir()
        self.max_bytes = int(max_bytes) if max_bytes else (
            _env_mb(self.max_env, self.default_max_bytes / MB) if self.max_env else self.default_max_bytes)
        self.path = os.path.join(self.directory, f"{self.name}.jsonl")
        self._lock_path = os.path.join(self.directory, f".{self.name}.lock")
        self._tlock = threading.RLock()
        self._count_cache: Dict[str, Tuple[int, int, int]] = {}
        self._rot_re = re.compile(
            r"^" + re.escape(self.name) + r"-(\d{8}-\d{6})(?:-(\d+))?\.jsonl$")

    # -- locking -----------------------------------------------------------
    class _Locked:
        def __init__(self, store: "JsonlStore"):
            self.store = store
            self.fh = None

        def __enter__(self):
            self.store._tlock.acquire()
            try:
                os.makedirs(self.store.directory, exist_ok=True)
                if fcntl is not None:
                    self.fh = open(self.store._lock_path, "a+")
                    fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)
            except BaseException:
                self.store._tlock.release()
                raise
            return self

        def __exit__(self, *exc):
            try:
                if self.fh is not None:
                    fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
                    self.fh.close()
            finally:
                self.store._tlock.release()

    def _locked(self) -> "JsonlStore._Locked":
        return JsonlStore._Locked(self)

    # -- files -------------------------------------------------------------
    def rotated_files(self) -> List[str]:
        """Rotated files, oldest first."""
        try:
            names = os.listdir(self.directory)
        except OSError:
            return []
        keyed = []
        for n in names:
            m = self._rot_re.match(n)
            if m:
                keyed.append(((m.group(1), int(m.group(2) or 0)), os.path.join(self.directory, n)))
        return [p for _, p in sorted(keyed)]

    def files(self, newest_first: bool = False) -> List[str]:
        """All data files, oldest first by default (rotations, then the live file)."""
        out = self.rotated_files()
        if os.path.exists(self.path):
            out.append(self.path)
        return list(reversed(out)) if newest_first else out

    def _rotate_locked(self) -> Optional[str]:
        """Rename the live file to a timestamped name. Caller holds the lock."""
        if not os.path.exists(self.path):
            return None
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        dest = os.path.join(self.directory, f"{self.name}-{stamp}.jsonl")
        n = 0
        while os.path.exists(dest):
            n += 1
            dest = os.path.join(self.directory, f"{self.name}-{stamp}-{n}.jsonl")
        os.rename(self.path, dest)
        return dest

    def rotate(self) -> Optional[str]:
        """Force a rotation now; returns the new file name (or None if empty)."""
        with self._locked():
            return self._rotate_locked()

    # -- write -------------------------------------------------------------
    def prepare(self, record: Any) -> dict:
        """Normalise + redact a record into the dict that is written to disk."""
        if isinstance(record, BaseModel):
            data = record.model_dump()
        elif isinstance(record, dict):
            data = dict(record)
        else:
            raise TypeError(f"{type(self).__name__}.write expects a dict or pydantic model")
        data.setdefault("id", new_id(self.id_prefix))
        data.setdefault("at", now_iso())
        for fld, limit in self.field_limits.items():
            if isinstance(data.get(fld), str):
                data[fld] = truncate(data[fld], limit)
        return redact(data)

    def write(self, record: Any) -> dict:
        """Redact and append one record (fcntl-locked); rotates first when the
        append would push the live file past the size cap. Returns the stored dict."""
        data = self.prepare(record)
        line = (json.dumps(data, ensure_ascii=False, separators=(",", ":"), default=str) + "\n").encode("utf-8")
        with self._locked():
            try:
                size = os.path.getsize(self.path)
            except OSError:
                size = 0
            if size > 0 and size + len(line) > self.max_bytes:
                self._rotate_locked()
            fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, line)
            finally:
                os.close(fd)
        return data

    # -- read --------------------------------------------------------------
    @staticmethod
    def _lines_reverse(path: str, chunk: int = 1 << 16) -> Iterator[bytes]:
        try:
            fh = open(path, "rb")
        except OSError:
            return
        with fh:
            fh.seek(0, os.SEEK_END)
            pos = fh.tell()
            buf = b""
            while pos > 0:
                n = min(chunk, pos)
                pos -= n
                fh.seek(pos)
                parts = (fh.read(n) + buf).split(b"\n")
                buf = parts[0]
                for line in reversed(parts[1:]):
                    if line.strip():
                        yield line
            if buf.strip():
                yield buf

    @staticmethod
    def _lines_forward(path: str) -> Iterator[bytes]:
        try:
            fh = open(path, "rb")
        except OSError:
            return
        with fh:
            for line in fh:
                if line.strip():
                    yield line

    def iter_records(self, newest_first: bool = True) -> Iterator[dict]:
        """Yield every record across the live file and all rotations."""
        reader = self._lines_reverse if newest_first else self._lines_forward
        for path in self.files(newest_first=newest_first):
            for line in reader(path):
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue  # torn / corrupt line
                if isinstance(rec, dict):
                    yield rec

    def tail(self, n: int = 100) -> List[dict]:
        """Last ``n`` records in chronological order (oldest of the N first)."""
        out: List[dict] = []
        if n <= 0:
            return out
        for rec in self.iter_records(newest_first=True):
            out.append(rec)
            if len(out) >= n:
                break
        out.reverse()
        return out

    def get(self, record_id: str) -> Optional[dict]:
        for rec in self.iter_records(newest_first=True):
            if rec.get("id") == record_id:
                return rec
        return None

    # -- filters -----------------------------------------------------------
    def _compile(self, query: Optional[dict]) -> dict:
        q = {k: v for k, v in (query or {}).items() if v not in (None, "", [])}
        compiled: dict = {"since": parse_when(q.get("since")), "until": parse_when(q.get("until"))}
        text = q.get("q") or q.get("text")
        compiled["text"] = str(text).lower() if text else None
        compiled["exact"] = {}
        for f in self.exact_fields:
            if f in q:
                vals = q[f] if isinstance(q[f], (list, tuple, set)) else str(q[f]).split(",")
                compiled["exact"][f] = {str(v).strip().lower() for v in vals if str(v).strip()}
        compiled["prefix"] = {}
        for f in self.prefix_fields:
            if f in q:
                vals = q[f] if isinstance(q[f], (list, tuple, set)) else str(q[f]).split(",")
                compiled["prefix"][f] = [str(v).strip().rstrip("*").lower() for v in vals if str(v).strip()]
        compiled["raw"] = q
        return compiled

    def _match_extra(self, rec: dict, compiled: dict) -> bool:
        return True

    def _match(self, rec: dict, c: dict) -> bool:
        if c["since"] or c["until"]:
            at = _record_time(rec)
            if at is None:
                return False
            if c["since"] and at < c["since"]:
                return False
            if c["until"] and at > c["until"]:
                return False
        for f, allowed in c["exact"].items():
            if str(rec.get(f, "") if rec.get(f) is not None else "").lower() not in allowed:
                return False
        for f, prefixes in c["prefix"].items():
            val = str(rec.get(f) or "").lower()
            if not any(val.startswith(p) for p in prefixes):
                return False
        if c["text"]:
            hay = []
            for f in self.text_fields:
                v = rec.get(f)
                if v is None:
                    continue
                hay.append(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str))
            if c["text"] not in "\n".join(hay).lower():
                return False
        return self._match_extra(rec, c)

    def search(self, query: Optional[dict] = None, limit: int = 100, offset: int = 0,
               newest_first: bool = True) -> List[dict]:
        """Scan all files and return matching records (newest first by default).

        Common filters: ``since`` / ``until`` (ISO, epoch, or relative ``1h``),
        ``q`` (case-insensitive substring over the stream's text fields), plus
        the stream's equality fields (comma list = any-of). Extra keys inside
        ``query`` named ``limit`` / ``offset`` are honoured too.
        """
        query = dict(query or {})
        limit = int(query.pop("limit", limit) or limit)
        offset = int(query.pop("offset", offset) or 0)
        c = self._compile(query)
        out: List[dict] = []
        skipped = 0
        for rec in self.iter_records(newest_first=newest_first):
            if not self._match(rec, c):
                continue
            if skipped < offset:
                skipped += 1
                continue
            out.append(rec)
            if limit > 0 and len(out) >= limit:
                break
        return out

    def iter_search(self, query: Optional[dict] = None, newest_first: bool = False) -> Iterator[dict]:
        """Lazy variant of ``search`` with no limit (used by export)."""
        c = self._compile(query)
        for rec in self.iter_records(newest_first=newest_first):
            if self._match(rec, c):
                yield rec

    # -- count -------------------------------------------------------------
    def _count_file(self, path: str) -> int:
        try:
            st = os.stat(path)
        except OSError:
            return 0
        cached = self._count_cache.get(path)
        if cached and cached[0] == st.st_size and cached[1] == st.st_mtime_ns:
            return cached[2]
        n = 0
        last = b"\n"
        with open(path, "rb") as fh:
            while True:
                block = fh.read(1 << 20)
                if not block:
                    break
                n += block.count(b"\n")
                last = block[-1:]
        if last != b"\n":
            n += 1
        self._count_cache[path] = (st.st_size, st.st_mtime_ns, n)
        return n

    def count(self) -> int:
        """Total records in the live file plus every rotation."""
        return sum(self._count_file(p) for p in self.files())

    def size_bytes(self) -> int:
        total = 0
        for p in self.files():
            try:
                total += os.path.getsize(p)
            except OSError:
                pass
        return total

    def info(self) -> dict:
        return {
            "stream": self.stream,
            "path": self.path,
            "records": self.count(),
            "bytes": self.size_bytes(),
            "rotations": len(self.rotated_files()),
            "rotate_at_bytes": self.max_bytes,
        }

    # -- purge -------------------------------------------------------------
    def purge(self, older_than_days: float) -> dict:
        """Delete records whose ``at`` is older than N days. Records without a
        parseable timestamp are kept. Rotated files left empty are removed."""
        if older_than_days is None or float(older_than_days) < 0:
            raise ValueError("older_than_days must be >= 0")
        cutoff = datetime.now(timezone.utc) - timedelta(days=float(older_than_days))
        removed = kept = files_removed = 0
        with self._locked():
            for path in self.files():
                keep_lines: List[bytes] = []
                dropped = 0
                for line in self._lines_forward(path):
                    try:
                        rec = json.loads(line)
                        at = _record_time(rec) if isinstance(rec, dict) else None
                    except ValueError:
                        at = None
                    if at is not None and at < cutoff:
                        dropped += 1
                    else:
                        keep_lines.append(line if line.endswith(b"\n") else line + b"\n")
                removed += dropped
                kept += len(keep_lines)
                if not dropped:
                    continue
                if not keep_lines and path != self.path:
                    os.remove(path)
                    files_removed += 1
                    continue
                tmp = path + ".purge.tmp"
                with open(tmp, "wb") as fh:
                    fh.writelines(keep_lines)
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
            self._count_cache.clear()
        return {"stream": self.stream, "removed": removed, "kept": kept,
                "files_removed": files_removed, "cutoff": cutoff.isoformat()}

    def stats(self, query: Optional[dict] = None) -> dict:  # overridden
        return self.info()

    # -- export ------------------------------------------------------------
    def columns(self) -> List[str]:
        return list(self.model.model_fields.keys()) if self.model is not None else []


# ---------------------------------------------------------------------------
# Concrete stores
# ---------------------------------------------------------------------------
def _status_class(code: Any) -> str:
    if not isinstance(code, int):
        return "error"
    return f"{code // 100}xx" if 100 <= code <= 599 else "other"


def _parse_status_filter(spec: Any) -> List[Tuple[Optional[int], Optional[int]]]:
    """``"2xx"`` / ``"404"`` / ``"200-299"`` / ``"error"`` (comma list) -> ranges.
    ``(None, None)`` means "no status code" (failed request)."""
    ranges: List[Tuple[Optional[int], Optional[int]]] = []
    for part in str(spec).split(","):
        p = part.strip().lower()
        if not p:
            continue
        if p in ("error", "err", "none", "failed"):
            ranges.append((None, None))
        elif re.fullmatch(r"[1-5]xx", p):
            base = int(p[0]) * 100
            ranges.append((base, base + 99))
        elif re.fullmatch(r"\d{3}", p):
            ranges.append((int(p), int(p)))
        elif re.fullmatch(r"\d{3}\s*-\s*\d{3}", p):
            lo, hi = (int(x) for x in p.split("-"))
            ranges.append((lo, hi))
        else:
            raise ValueError(f"bad status filter {part!r} (use 2xx, 404, 200-299 or error)")
    return ranges


class TrafficStore(JsonlStore):
    name = "traffic"
    stream = "traffic"
    id_prefix = "traf"
    model = TrafficRecord
    default_max_bytes = 50 * MB
    max_env = "RECON_AUDIT_TRAFFIC_MAX_MB"
    text_fields = ("url", "req_body", "error")
    exact_fields = ("source", "method", "scope_verdict")
    field_limits = {"req_body": BODY_MAX, "error": 1000}

    def _compile(self, query: Optional[dict]) -> dict:
        c = super()._compile(query)
        raw = c["raw"]
        ranges = _parse_status_filter(raw["status"]) if "status" in raw else []
        lo, hi = raw.get("status_min"), raw.get("status_max")
        if lo is not None or hi is not None:
            ranges.append((int(lo) if lo is not None else 0, int(hi) if hi is not None else 999))
        c["status_ranges"] = ranges
        return c

    def _match_extra(self, rec: dict, c: dict) -> bool:
        ranges = c.get("status_ranges")
        if not ranges:
            return True
        code = rec.get("status_code")
        for lo, hi in ranges:
            if lo is None:
                if code is None:
                    return True
            elif isinstance(code, int) and lo <= code <= hi:
                return True
        return False

    def stats(self, query: Optional[dict] = None) -> dict:
        by_source: Counter = Counter()
        by_status: Counter = Counter()
        by_verdict: Counter = Counter()
        hour_ago = datetime.now(timezone.utc) - timedelta(hours=1)
        last_hour = last_hour_bytes = total = errors = 0
        for rec in self.iter_search(query, newest_first=True):
            total += 1
            by_source[str(rec.get("source") or "other")] += 1
            by_status[_status_class(rec.get("status_code"))] += 1
            by_verdict[str(rec.get("scope_verdict") or "no_scope_check")] += 1
            if rec.get("error"):
                errors += 1
            at = _record_time(rec)
            if at is not None and at >= hour_ago:
                last_hour += 1
                last_hour_bytes += int(rec.get("resp_bytes") or 0)
        return {
            "total": total,
            "by_source": dict(by_source.most_common()),
            "by_status_class": dict(sorted(by_status.items())),
            "by_scope_verdict": dict(by_verdict.most_common()),
            "errors": errors,
            "last_hour": {
                "requests": last_hour,
                "requests_per_min": round(last_hour / 60.0, 2),
                "resp_bytes": last_hour_bytes,
            },
            "store": self.info(),
        }


class CommandStore(JsonlStore):
    name = "commands"
    stream = "commands"
    id_prefix = "cmd"
    model = CommandRecord
    default_max_bytes = 20 * MB
    max_env = "RECON_AUDIT_COMMANDS_MAX_MB"
    text_fields = ("action", "target", "result_summary", "params")
    exact_fields = ("actor", "source", "status", "workspace_id")
    prefix_fields = ("action",)
    field_limits = {"result_summary": 500, "target": 500}

    def stats(self, query: Optional[dict] = None) -> dict:
        by_action: Counter = Counter()
        by_status: Counter = Counter()
        by_actor: Counter = Counter()
        total = 0
        for rec in self.iter_search(query, newest_first=True):
            total += 1
            by_action[str(rec.get("action") or "?")] += 1
            by_status[str(rec.get("status") or "ok")] += 1
            by_actor[str(rec.get("actor") or "user")] += 1
        return {
            "total": total,
            "by_action": dict(by_action.most_common()),
            "by_status": dict(by_status.most_common()),
            "by_actor": dict(by_actor.most_common()),
            "store": self.info(),
        }


class LLMRecordStore(JsonlStore):
    name = "llm_records"
    stream = "llm"
    id_prefix = "llm"
    model = LLMRecord
    default_max_bytes = 20 * MB
    max_env = "RECON_AUDIT_LLM_MAX_MB"
    text_fields = ("system", "user", "response", "error")
    exact_fields = ("source", "backend", "model")
    field_limits = {"system": SYSTEM_MAX, "user": USER_MAX, "response": RESPONSE_MAX, "error": 1000}

    def stats(self, query: Optional[dict] = None) -> dict:
        by_backend: Counter = Counter()
        by_source: Counter = Counter()
        by_model: Dict[str, Dict[str, int]] = {}
        total = errors = dur_sum = 0
        tok_p = tok_c = tok_known = 0
        for rec in self.iter_search(query, newest_first=True):
            total += 1
            by_backend[str(rec.get("backend") or "none")] += 1
            by_source[str(rec.get("source") or "other")] += 1
            if rec.get("error"):
                errors += 1
            dur_sum += int(rec.get("duration_ms") or 0)
            m = by_model.setdefault(str(rec.get("model") or ""), {
                "calls": 0, "tokens_prompt": 0, "tokens_completion": 0, "calls_with_tokens": 0})
            m["calls"] += 1
            tp, tc = rec.get("tokens_prompt"), rec.get("tokens_completion")
            if isinstance(tp, int) or isinstance(tc, int):
                tok_known += 1
                m["calls_with_tokens"] += 1
                tok_p += int(tp or 0)
                tok_c += int(tc or 0)
                m["tokens_prompt"] += int(tp or 0)
                m["tokens_completion"] += int(tc or 0)
        return {
            "total": total,
            "by_backend": dict(by_backend.most_common()),
            "by_source": dict(by_source.most_common()),
            "by_model": by_model,
            "errors": errors,
            "tokens": {"prompt": tok_p, "completion": tok_c, "total": tok_p + tok_c,
                       "calls_with_tokens": tok_known},
            "avg_duration_ms": round(dur_sum / total, 1) if total else 0,
            "store": self.info(),
        }


# ---------------------------------------------------------------------------
# Process-wide singletons (re-resolved if the audit dir changes, e.g. in tests)
# ---------------------------------------------------------------------------
_instances: Dict[Tuple[str, str], JsonlStore] = {}
_inst_lock = threading.Lock()
_CLASSES = {"traffic": TrafficStore, "commands": CommandStore, "llm": LLMRecordStore}
STREAMS = tuple(_CLASSES)


def get_store(stream: str) -> JsonlStore:
    """Return the shared store for ``traffic`` | ``commands`` | ``llm``."""
    key = {"llm_records": "llm", "command": "commands"}.get(stream, stream)
    if key not in _CLASSES:
        raise KeyError(f"unknown audit stream {stream!r} (expected one of {', '.join(STREAMS)})")
    directory = audit_dir()
    with _inst_lock:
        inst = _instances.get((key, directory))
        if inst is None:
            inst = _instances[(key, directory)] = _CLASSES[key](directory)
        return inst


def traffic_store() -> TrafficStore:
    return get_store("traffic")  # type: ignore[return-value]


def command_store() -> CommandStore:
    return get_store("commands")  # type: ignore[return-value]


def llm_store() -> LLMRecordStore:
    return get_store("llm")  # type: ignore[return-value]


def reset_for_tests() -> None:
    with _inst_lock:
        _instances.clear()


def safe_write(stream: str, record: Any) -> Optional[dict]:
    """Write that never raises: audit failures are logged to stderr and swallowed
    so instrumentation can never break the operation being audited."""
    try:
        return get_store(stream).write(record)
    except Exception as exc:  # noqa: BLE001
        print(f"[audit] failed to write {stream} record: {exc!r}", file=sys.stderr)
        return None


# ---------------------------------------------------------------------------
# Export helpers
# ---------------------------------------------------------------------------
def _csv_cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, default=str)
    s = str(value)
    # Neutralise spreadsheet formula injection (payload URLs often start with "=").
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return s


def export_lines(store: JsonlStore, fmt: str, query: Optional[dict] = None) -> Iterable[str]:
    """Yield an export of ``store`` (chronological) as JSONL or CSV text chunks."""
    records = store.iter_search(query, newest_first=False)
    if fmt == "jsonl":
        for rec in records:
            yield json.dumps(rec, ensure_ascii=False, default=str) + "\n"
        return
    if fmt != "csv":
        raise ValueError("format must be jsonl or csv")
    cols = store.columns()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(cols)
    yield buf.getvalue()
    for rec in records:
        buf.seek(0)
        buf.truncate(0)
        writer.writerow([_csv_cell(rec.get(c)) for c in cols])
        yield buf.getvalue()
