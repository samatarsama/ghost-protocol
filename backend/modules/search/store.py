"""SQLite + FTS5 store for the read-only search index.

One database file holds pages, links, snapshots, per-page metadata and the
analytical observations an AI agent files against indexed pages. The DB lives
at ``$RECON_SEARCH_DB`` or ``<project>/reports/search.db``.

FTS5 ships with the stdlib ``sqlite3`` on every mainstream build. If it is ever
missing, the store notices at start-up (``Store.fts_enabled`` is False) and
``search()`` falls back to ``LIKE`` matching: same results shape, no ranking.

All text in here was fetched from remote sites: it is UNTRUSTED DATA.
"""
from __future__ import annotations

import difflib
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

PREVIEW_CHARS = 500
SNAPSHOT_TEXT_CHARS = 200_000     # text kept per snapshot for diffing
CATEGORIES = ("documentation", "api", "login", "form", "static", "media", "other")
DOCUMENT_TYPE_HINTS = (
    "pdf", "msword", "ms-excel", "ms-powerpoint", "officedocument",
    "opendocument", "rtf",
)
DOCUMENT_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods",
    ".odp", ".rtf", ".csv",
)

OBSERVATION_CATEGORIES = (
    "api_docs", "technical_docs", "application_overview", "changed_content",
    "other_observations",
)
OBSERVATION_STATUSES = ("pending_review", "confirmed", "dismissed")
SEVERITIES = ("info", "low", "medium", "high", "critical")

SCHEMA = """
CREATE TABLE IF NOT EXISTS pages (
  id INTEGER PRIMARY KEY,
  url TEXT UNIQUE NOT NULL,
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  status_code INTEGER,
  title TEXT,
  content_type TEXT,
  content_hash TEXT,
  body_size INTEGER,
  text_content TEXT,
  content_preview TEXT,
  category TEXT,
  authentication_required BOOLEAN,
  source TEXT,
  discovered_at TEXT,
  indexed_at TEXT,
  last_seen_at TEXT,
  internal_links INTEGER,
  external_links INTEGER,
  headers_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_pages_host ON pages(host);
CREATE INDEX IF NOT EXISTS idx_pages_category ON pages(category);
CREATE TABLE IF NOT EXISTS links (
  src_url TEXT NOT NULL,
  dst_url TEXT NOT NULL,
  rel TEXT,
  anchor_text TEXT,
  PRIMARY KEY (src_url, dst_url)
);
CREATE INDEX IF NOT EXISTS idx_links_dst ON links(dst_url);
CREATE TABLE IF NOT EXISTS snapshots (
  id INTEGER PRIMARY KEY,
  url TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  captured_at TEXT NOT NULL,
  size INTEGER,
  title TEXT,
  text_content TEXT
);
CREATE INDEX IF NOT EXISTS idx_snapshots_url ON snapshots(url);
CREATE TABLE IF NOT EXISTS metadata (
  url TEXT NOT NULL,
  key TEXT NOT NULL,
  value TEXT,
  PRIMARY KEY (url, key)
);
CREATE TABLE IF NOT EXISTS observations (
  id INTEGER PRIMARY KEY,
  url TEXT NOT NULL,
  host TEXT NOT NULL,
  observation TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  category TEXT NOT NULL DEFAULT 'other_observations',
  status TEXT NOT NULL DEFAULT 'pending_review',
  source TEXT NOT NULL DEFAULT 'ai_recon',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_observations_host ON observations(host);
CREATE TABLE IF NOT EXISTS crawl_runs (
  id INTEGER PRIMARY KEY,
  host TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT,
  status TEXT NOT NULL,
  pages_indexed INTEGER DEFAULT 0
);
"""

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS pages_fts USING fts5(
  url, title, text_content, content='pages', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS pages_ai AFTER INSERT ON pages BEGIN
  INSERT INTO pages_fts(rowid, url, title, text_content)
  VALUES (new.id, new.url, new.title, new.text_content);
END;
CREATE TRIGGER IF NOT EXISTS pages_ad AFTER DELETE ON pages BEGIN
  INSERT INTO pages_fts(pages_fts, rowid, url, title, text_content)
  VALUES ('delete', old.id, old.url, old.title, old.text_content);
END;
CREATE TRIGGER IF NOT EXISTS pages_au AFTER UPDATE OF url, title, text_content ON pages BEGIN
  INSERT INTO pages_fts(pages_fts, rowid, url, title, text_content)
  VALUES ('delete', old.id, old.url, old.title, old.text_content);
  INSERT INTO pages_fts(rowid, url, title, text_content)
  VALUES (new.id, new.url, new.title, new.text_content);
END;
"""

_PAGE_COLS = (
    "id, url, host, path, status_code, title, content_type, content_hash, "
    "body_size, content_preview, category, authentication_required, source, "
    "discovered_at, indexed_at, last_seen_at, internal_links, external_links"
)


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_db_path() -> str:
    env = os.environ.get("RECON_SEARCH_DB")
    if env:
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.abspath(os.path.join(here, "..", "..", ".."))
    return os.path.join(root, "reports", "search.db")


def page_record(row: Any, *, full: bool = False) -> dict:
    """Shape a DB row into the public page record (the one shape used everywhere)."""
    d = dict(row)
    rec = {
        "id": "page_%05d" % d["id"],
        "url": d["url"],
        "host": d["host"],
        "status_code": d.get("status_code"),
        "title": d.get("title") or "",
        "content_type": d.get("content_type") or "",
        "category": d.get("category") or "other",
        "authentication_required": bool(d.get("authentication_required")),
        "source": d.get("source") or "",
        "content_preview": d.get("content_preview") or "",
        "content_hash": d.get("content_hash") or "",
        "internal_links": d.get("internal_links") or 0,
        "external_links": d.get("external_links") or 0,
        "body_size": d.get("body_size") or 0,
        "indexed_at": d.get("indexed_at"),
        "last_seen_at": d.get("last_seen_at"),
        # optional fields
        "path": d.get("path") or "/",
        "discovered_at": d.get("discovered_at"),
        "untrusted_content": True,
    }
    for extra in ("score", "snippet"):
        if d.get(extra) is not None:
            rec[extra] = d[extra]
    if full:
        rec["text_content"] = d.get("text_content") or ""
        try:
            rec["headers"] = json.loads(d.get("headers_json") or "{}")
        except ValueError:
            rec["headers"] = {}
    return rec


def fts_query(query: str, *, any_term: bool = False) -> str:
    """Turn free text into a safe FTS5 MATCH expression.

    Every token is double-quoted, so FTS5 operators typed by a user (or coming
    from an LLM) can never produce a syntax error or an unintended query. A
    trailing ``*`` on a token is kept as a prefix match.
    """
    tokens = re.findall(r"[\w][\w\-.']*\*?", query or "", re.UNICODE)
    parts = []
    for tok in tokens[:32]:
        prefix = tok.endswith("*")
        tok = tok.rstrip("*").replace('"', "")
        if not tok:
            continue
        parts.append('"%s"%s' % (tok, "*" if prefix else ""))
    return (" OR " if any_term else " ").join(parts)


class Store:
    """SQLite-backed page store. Use as a context manager."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or default_db_path()
        if self.db_path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.db_path, timeout=30, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.DatabaseError:
            pass
        self.conn.executescript(SCHEMA)
        try:
            self.conn.executescript(FTS_SCHEMA)
            self.fts_enabled = True
        except sqlite3.OperationalError:
            self.fts_enabled = False      # LIKE fallback in search()
        self.conn.commit()

    def __enter__(self) -> "Store":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.commit()
            finally:
                self.conn.close()

    # ------------------------------------------------------------------
    # Pages
    # ------------------------------------------------------------------
    def upsert_page(self, page: dict) -> bool:
        """Insert or refresh a page. Returns True when the content hash is new
        or changed (the caller then records a snapshot), False when the content
        is unchanged (only ``last_seen_at`` and the response facts are bumped).
        """
        now = page.get("last_seen_at") or now_iso()
        text = page.get("text_content") or ""
        preview = page.get("content_preview")
        if preview is None:
            preview = text[:PREVIEW_CHARS]
        headers = page.get("headers_json")
        if headers is None:
            headers = json.dumps(page.get("headers") or {}, sort_keys=True)
        with self._lock:
            row = self.conn.execute(
                "SELECT id, content_hash FROM pages WHERE url = ?", (page["url"],)
            ).fetchone()
            if row is not None and row["content_hash"] == page.get("content_hash"):
                self.conn.execute(
                    "UPDATE pages SET last_seen_at = ?, status_code = ?, headers_json = ?, "
                    "authentication_required = ? WHERE id = ?",
                    (now, page.get("status_code"), headers,
                     1 if page.get("authentication_required") else 0, row["id"]),
                )
                self.conn.commit()
                return False
            values = (
                page["host"], page.get("path") or "/", page.get("status_code"),
                page.get("title") or "", page.get("content_type") or "",
                page.get("content_hash"), page.get("body_size") or 0, text, preview,
                page.get("category") or "other",
                1 if page.get("authentication_required") else 0,
                page.get("indexed_at") or now, now,
                page.get("internal_links") or 0, page.get("external_links") or 0, headers,
            )
            if row is None:
                self.conn.execute(
                    "INSERT INTO pages (host, path, status_code, title, content_type, "
                    "content_hash, body_size, text_content, content_preview, category, "
                    "authentication_required, indexed_at, last_seen_at, internal_links, "
                    "external_links, headers_json, url, source, discovered_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    values + (page["url"], page.get("source") or "link",
                              page.get("discovered_at") or now),
                )
            else:
                # source / discovered_at describe the first sighting: keep them.
                self.conn.execute(
                    "UPDATE pages SET host=?, path=?, status_code=?, title=?, content_type=?, "
                    "content_hash=?, body_size=?, text_content=?, content_preview=?, category=?, "
                    "authentication_required=?, indexed_at=?, last_seen_at=?, internal_links=?, "
                    "external_links=?, headers_json=? WHERE id=?",
                    values + (row["id"],),
                )
            self.conn.commit()
            return True

    def get_page(self, url: str) -> Optional[dict]:
        with self._lock:
            row = self.conn.execute("SELECT * FROM pages WHERE url = ?", (url,)).fetchone()
        return page_record(row, full=True) if row else None

    def get_page_by_id(self, page_id: Any) -> Optional[dict]:
        try:
            num = int(str(page_id).replace("page_", ""))
        except ValueError:
            return None
        with self._lock:
            row = self.conn.execute("SELECT * FROM pages WHERE id = ?", (num,)).fetchone()
        return page_record(row, full=True) if row else None

    def search(self, query: str, *, host: Optional[str] = None,
               category: Optional[str] = None, limit: int = 50,
               any_term: bool = False) -> List[dict]:
        """Full-text search (FTS5 MATCH, bm25-ranked; title and URL weighted up)."""
        limit = max(1, min(int(limit or 50), 500))
        filters, params = self._filters(host=host, category=category, alias="p")
        with self._lock:
            if self.fts_enabled:
                match = fts_query(query, any_term=any_term)
                if not match:
                    return []
                cols = ", ".join("p." + c.strip() for c in _PAGE_COLS.split(","))
                sql = (
                    f"SELECT {cols}, -bm25(pages_fts, 2.0, 5.0, 1.0) AS score, "
                    "snippet(pages_fts, 2, '[', ']', ' ... ', 24) AS snippet "
                    "FROM pages_fts JOIN pages p ON p.id = pages_fts.rowid "
                    "WHERE pages_fts MATCH ?" + filters +
                    " ORDER BY bm25(pages_fts, 2.0, 5.0, 1.0) LIMIT ?"
                )
                rows = self.conn.execute(sql, [match] + params + [limit]).fetchall()
            else:
                terms = re.findall(r"\w+", query or "")[:32]
                if not terms:
                    return []
                clause = (" OR " if any_term else " AND ").join(
                    ["(p.title LIKE ? OR p.text_content LIKE ? OR p.url LIKE ?)"] * len(terms))
                like_params: List[Any] = []
                for t in terms:
                    like_params += ["%" + t + "%"] * 3
                sql = (f"SELECT {_PAGE_COLS} FROM pages p WHERE ({clause})" + filters +
                       " ORDER BY p.last_seen_at DESC LIMIT ?")
                rows = self.conn.execute(sql, like_params + params + [limit]).fetchall()
        return [page_record(r) for r in rows]

    @staticmethod
    def _filters(*, host=None, category=None, alias="") -> tuple:
        pre = alias + "." if alias else ""
        sql, params = "", []
        if host:
            sql += f" AND {pre}host = ?"
            params.append(host.lower())
        if category:
            sql += f" AND {pre}category = ?"
            params.append(category)
        return sql, params

    def list_pages(self, *, host: Optional[str] = None, category: Optional[str] = None,
                   limit: int = 100, offset: int = 0) -> List[dict]:
        filters, params = self._filters(host=host, category=category)
        with self._lock:
            rows = self.conn.execute(
                f"SELECT {_PAGE_COLS} FROM pages WHERE 1=1{filters} ORDER BY id LIMIT ? OFFSET ?",
                params + [max(1, min(int(limit), 1000)), max(0, int(offset))],
            ).fetchall()
        return [page_record(r) for r in rows]

    def query_pages(self, where: str = "", params: Optional[list] = None,
                    limit: int = 50) -> List[dict]:
        """Run a parameterised WHERE over pages. ``where`` is built by this
        package's own code only; values always travel in ``params``."""
        sql = f"SELECT {_PAGE_COLS} FROM pages"
        if where:
            sql += " WHERE " + where
        sql += " ORDER BY last_seen_at DESC, id LIMIT ?"
        with self._lock:
            rows = self.conn.execute(sql, list(params or []) + [max(1, min(int(limit), 1000))]).fetchall()
        return [page_record(r) for r in rows]

    def list_documents(self, *, host: Optional[str] = None, limit: int = 200) -> List[dict]:
        clauses = ["content_type LIKE ?"] * len(DOCUMENT_TYPE_HINTS)
        params: List[Any] = ["%" + h + "%" for h in DOCUMENT_TYPE_HINTS]
        clauses += ["lower(path) LIKE ?"] * len(DOCUMENT_EXTENSIONS)
        params += ["%" + e for e in DOCUMENT_EXTENSIONS]
        where = "(" + " OR ".join(clauses) + ")"
        if host:
            where += " AND host = ?"
            params.append(host.lower())
        return self.query_pages(where, params, limit)

    def count_documents(self, *, host: Optional[str] = None) -> int:
        return len(self.list_documents(host=host, limit=1000))

    def all_hosts(self) -> List[str]:
        with self._lock:
            rows = self.conn.execute("SELECT DISTINCT host FROM pages ORDER BY host").fetchall()
        return [r["host"] for r in rows]

    def host_counts(self) -> List[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT host, COUNT(*) AS pages, MAX(last_seen_at) AS last_seen_at "
                "FROM pages GROUP BY host ORDER BY host").fetchall()
        return [dict(r) for r in rows]

    def all_categories(self, *, host: Optional[str] = None) -> Dict[str, int]:
        filters, params = self._filters(host=host)
        with self._lock:
            rows = self.conn.execute(
                f"SELECT category, COUNT(*) AS n FROM pages WHERE 1=1{filters} GROUP BY category",
                params).fetchall()
        return {(r["category"] or "other"): r["n"] for r in rows}

    def count_pages(self, *, host: Optional[str] = None, analyzed_only: bool = False) -> int:
        filters, params = self._filters(host=host)
        if analyzed_only:
            filters += " AND content_hash IS NOT NULL AND content_hash != ''"
        with self._lock:
            row = self.conn.execute(f"SELECT COUNT(*) FROM pages WHERE 1=1{filters}", params).fetchone()
        return int(row[0])

    def last_seen(self, host: str) -> Optional[str]:
        with self._lock:
            row = self.conn.execute(
                "SELECT MAX(last_seen_at) FROM pages WHERE host = ?", (host.lower(),)).fetchone()
        return row[0]

    # ------------------------------------------------------------------
    # Links
    # ------------------------------------------------------------------
    def add_link(self, src: str, dst: str, rel: str, anchor: str = "") -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO links (src_url, dst_url, rel, anchor_text) VALUES (?,?,?,?) "
                "ON CONFLICT(src_url, dst_url) DO UPDATE SET rel = excluded.rel, "
                "anchor_text = CASE WHEN excluded.anchor_text != '' THEN excluded.anchor_text "
                "ELSE links.anchor_text END",
                (src, dst, rel, anchor or ""),
            )

    def replace_links(self, src: str, links: List[tuple]) -> None:
        """Atomically swap the outbound link set of ``src`` (dst, rel, anchor)."""
        with self._lock:
            self.conn.execute("DELETE FROM links WHERE src_url = ?", (src,))
            for dst, rel, anchor in links:
                self.add_link(src, dst, rel, anchor)
            self.conn.commit()

    def get_links(self, url: str, direction: str = "out") -> List[dict]:
        if direction not in ("out", "in"):
            raise ValueError("direction must be 'out' or 'in'")
        col = "src_url" if direction == "out" else "dst_url"
        with self._lock:
            rows = self.conn.execute(
                f"SELECT src_url, dst_url, rel, anchor_text FROM links WHERE {col} = ? "
                "ORDER BY rel, dst_url, src_url", (url,)).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Snapshots
    # ------------------------------------------------------------------
    def add_snapshot(self, url: str, hash: str, size: int, title: str,  # noqa: A002
                     text: Optional[str] = None, captured_at: Optional[str] = None) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO snapshots (url, content_hash, captured_at, size, title, text_content) "
                "VALUES (?,?,?,?,?,?)",
                (url, hash, captured_at or now_iso(), size, title or "",
                 (text or "")[:SNAPSHOT_TEXT_CHARS]),
            )
            self.conn.commit()
            return int(cur.lastrowid)

    def list_snapshots(self, url: str) -> List[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, url, content_hash, captured_at, size, title FROM snapshots "
                "WHERE url = ? ORDER BY id", (url,)).fetchall()
        return [dict(r) for r in rows]

    def get_snapshot(self, url: str, hash: str, *, with_text: bool = False) -> Optional[dict]:  # noqa: A002
        cols = "id, url, content_hash, captured_at, size, title" + (", text_content" if with_text else "")
        with self._lock:
            row = self.conn.execute(
                f"SELECT {cols} FROM snapshots WHERE url = ? AND content_hash = ? "
                "ORDER BY id DESC LIMIT 1", (url, hash)).fetchone()
            if row is None and not hash.startswith("sha256:"):
                # accept a bare hex digest or an unambiguous prefix
                rows = self.conn.execute(
                    f"SELECT {cols} FROM snapshots WHERE url = ? AND content_hash LIKE ? "
                    "ORDER BY id DESC", (url, "sha256:" + hash.replace("%", "") + "%")).fetchall()
                if len({r["content_hash"] for r in rows}) == 1:
                    row = rows[0]
        return dict(row) if row else None

    def compare_snapshots(self, url: str, hash_a: str, hash_b: str) -> dict:
        """Size / title / timestamp delta plus a character-level diff summary."""
        a = self.get_snapshot(url, hash_a, with_text=True)
        b = self.get_snapshot(url, hash_b, with_text=True)
        if a is None or b is None:
            missing = [h for h, s in ((hash_a, a), (hash_b, b)) if s is None]
            raise KeyError("no snapshot of %s with hash %s" % (url, ", ".join(missing)))
        text_a, text_b = a.pop("text_content") or "", b.pop("text_content") or ""
        words_a, words_b = text_a.split(), text_b.split()
        added = removed = 0
        sm = difflib.SequenceMatcher(None, words_a, words_b, autojunk=False) \
            if len(words_a) * len(words_b) <= 25_000_000 else None
        if sm is not None:
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag in ("replace", "delete"):
                    removed += len(" ".join(words_a[i1:i2]))
                if tag in ("replace", "insert"):
                    added += len(" ".join(words_b[j1:j2]))
        else:  # very large texts: fall back to the net length change
            delta = len(text_b) - len(text_a)
            added, removed = max(delta, 0), max(-delta, 0)
        try:
            fmt = "%Y-%m-%dT%H:%M:%SZ"
            seconds = int((datetime.strptime(b["captured_at"], fmt)
                           - datetime.strptime(a["captured_at"], fmt)).total_seconds())
        except (TypeError, ValueError):
            seconds = None
        return {
            "url": url,
            "a": a,
            "b": b,
            "identical": a["content_hash"] == b["content_hash"],
            "size_delta": (b.get("size") or 0) - (a.get("size") or 0),
            "title_changed": (a.get("title") or "") != (b.get("title") or ""),
            "seconds_between": seconds,
            "chars_added": added,
            "chars_removed": removed,
            "summary": "+%d chars, -%d chars" % (added, removed),
        }

    def snapshot_text(self, url: str, hash: str) -> Optional[str]:  # noqa: A002
        snap = self.get_snapshot(url, hash, with_text=True)
        return None if snap is None else (snap.get("text_content") or "")

    def changed_since(self, timestamp: str, *, host: Optional[str] = None,
                      limit: int = 500) -> List[dict]:
        """URLs whose content changed (a 2nd or later snapshot) after ``timestamp``."""
        sql = (
            "SELECT s.url, COUNT(*) AS new_snapshots, MAX(s.captured_at) AS last_change, "
            "(SELECT COUNT(*) FROM snapshots t WHERE t.url = s.url) AS total_snapshots "
            "FROM snapshots s WHERE s.captured_at > ? "
            "AND EXISTS (SELECT 1 FROM snapshots o WHERE o.url = s.url AND o.id < s.id) "
        )
        params: List[Any] = [timestamp]
        if host:
            sql += "AND s.url IN (SELECT url FROM pages WHERE host = ?) "
            params.append(host.lower())
        sql += "GROUP BY s.url ORDER BY last_change DESC LIMIT ?"
        with self._lock:
            rows = self.conn.execute(sql, params + [limit]).fetchall()
        return [dict(r) for r in rows]

    def count_changed_pages(self, host: str) -> int:
        with self._lock:
            row = self.conn.execute(
                "SELECT COUNT(*) FROM (SELECT s.url FROM snapshots s JOIN pages p ON p.url = s.url "
                "WHERE p.host = ? GROUP BY s.url HAVING COUNT(DISTINCT s.content_hash) > 1)",
                (host.lower(),)).fetchone()
        return int(row[0])

    # ------------------------------------------------------------------
    # Metadata
    # ------------------------------------------------------------------
    def set_metadata(self, url: str, items: Dict[str, Any]) -> None:
        with self._lock:
            self.conn.execute("DELETE FROM metadata WHERE url = ?", (url,))
            for key, value in items.items():
                if not isinstance(value, str):
                    value = json.dumps(value, ensure_ascii=False)
                self.conn.execute(
                    "INSERT OR REPLACE INTO metadata (url, key, value) VALUES (?,?,?)",
                    (url, str(key)[:120], value[:4000]))
            self.conn.commit()

    def get_metadata(self, url: str) -> Dict[str, str]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT key, value FROM metadata WHERE url = ? ORDER BY key", (url,)).fetchall()
        return {r["key"]: r["value"] for r in rows}

    # ------------------------------------------------------------------
    # Analytical observations (AI recon output; NOT active-scan findings)
    # ------------------------------------------------------------------
    def add_observation(self, *, url: str, host: str, observation: str,
                        severity: str = "info", category: str = "other_observations",
                        status: str = "pending_review") -> dict:
        if severity not in SEVERITIES:
            severity = "info"
        if category not in OBSERVATION_CATEGORIES:
            category = "other_observations"
        if status not in OBSERVATION_STATUSES:
            status = "pending_review"
        now = now_iso()
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO observations (url, host, observation, severity, category, status, "
                "source, created_at, updated_at) VALUES (?,?,?,?,?,?,'ai_recon',?,?)",
                (url, host.lower(), observation, severity, category, status, now, now))
            self.conn.commit()
            return self.get_observation(cur.lastrowid)  # type: ignore[return-value]

    @staticmethod
    def _obs(row: Any) -> dict:
        d = dict(row)
        d["id"] = "obs_%05d" % d["id"]
        return d

    def get_observation(self, obs_id: Any) -> Optional[dict]:
        try:
            num = int(str(obs_id).replace("obs_", ""))
        except ValueError:
            return None
        with self._lock:
            row = self.conn.execute("SELECT * FROM observations WHERE id = ?", (num,)).fetchone()
        return self._obs(row) if row else None

    def update_observation_status(self, obs_id: Any, status: str) -> Optional[dict]:
        if status not in OBSERVATION_STATUSES:
            raise ValueError("status must be one of: " + ", ".join(OBSERVATION_STATUSES))
        current = self.get_observation(obs_id)
        if current is None:
            return None
        with self._lock:
            self.conn.execute("UPDATE observations SET status = ?, updated_at = ? WHERE id = ?",
                              (status, now_iso(), int(current["id"].replace("obs_", ""))))
            self.conn.commit()
        return self.get_observation(obs_id)

    def list_observations(self, *, host: Optional[str] = None, status: Optional[str] = None,
                          limit: int = 500) -> List[dict]:
        sql, params = "SELECT * FROM observations WHERE 1=1", []
        if host:
            sql += " AND host = ?"
            params.append(host.lower())
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY id DESC LIMIT ?"
        with self._lock:
            rows = self.conn.execute(sql, params + [max(1, min(int(limit), 5000))]).fetchall()
        return [self._obs(r) for r in rows]

    def observation_stats(self, host: str) -> dict:
        with self._lock:
            rows = self.conn.execute(
                "SELECT category, status, COUNT(*) AS n FROM observations WHERE host = ? "
                "GROUP BY category, status", (host.lower(),)).fetchall()
        by_cat = {c: 0 for c in OBSERVATION_CATEGORIES}
        pending = total = 0
        for r in rows:
            by_cat[r["category"] if r["category"] in by_cat else "other_observations"] += r["n"]
            total += r["n"]
            if r["status"] == "pending_review":
                pending += r["n"]
        return {"total": total, "pending": pending, "by_category": by_cat}

    # ------------------------------------------------------------------
    # Crawl runs (lets the overview say when a host was last crawled)
    # ------------------------------------------------------------------
    def start_crawl_run(self, host: str) -> int:
        with self._lock:
            cur = self.conn.execute(
                "INSERT INTO crawl_runs (host, started_at, status) VALUES (?,?, 'running')",
                (host.lower(), now_iso()))
            self.conn.commit()
            return int(cur.lastrowid)

    def finish_crawl_run(self, run_id: int, status: str, pages_indexed: int) -> None:
        with self._lock:
            self.conn.execute(
                "UPDATE crawl_runs SET finished_at = ?, status = ?, pages_indexed = ? WHERE id = ?",
                (now_iso(), status, pages_indexed, run_id))
            self.conn.commit()

    def last_crawl_run(self, host: str) -> Optional[dict]:
        with self._lock:
            row = self.conn.execute(
                "SELECT * FROM crawl_runs WHERE host = ? ORDER BY id DESC LIMIT 1",
                (host.lower(),)).fetchone()
        return dict(row) if row else None
