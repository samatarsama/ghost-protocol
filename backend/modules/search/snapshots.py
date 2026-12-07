"""Content-hash versioning: compare two snapshots of a URL, list what changed.

A snapshot is written only when a page's content hash changes, so the snapshot
list of a URL is its change history. Snapshot text is UNTRUSTED DATA.
"""
from __future__ import annotations

import difflib
import re
from typing import List, Optional

from .search import _open
from .store import Store

MAX_PHRASES = 20
PHRASE_CHARS = 240


def _sentences(text: str) -> List[str]:
    parts = re.split(r"(?<=[.!?])\s+|\s{2,}", text or "")
    return [p.strip() for p in parts if p and p.strip()]


def compare(url: str, hash_a: str, hash_b: str, *, store: Optional[Store] = None) -> dict:
    """Diff two snapshots of ``url``.

    Returns the store's size/title/timestamp delta and ``"+N chars, -M chars"``
    summary, plus ``added_phrases`` / ``removed_phrases`` (sentence-level, capped)
    and both snapshot records under ``a`` and ``b``. Raises KeyError if either
    hash has no snapshot for that URL.
    """
    with _open(store) as s:
        result = s.compare_snapshots(url, hash_a, hash_b)
        text_a = s.snapshot_text(url, result["a"]["content_hash"]) or ""
        text_b = s.snapshot_text(url, result["b"]["content_hash"]) or ""
    sent_a, sent_b = _sentences(text_a), _sentences(text_b)
    added: List[str] = []
    removed: List[str] = []
    if len(sent_a) * len(sent_b) <= 4_000_000:
        sm = difflib.SequenceMatcher(None, sent_a, sent_b, autojunk=False)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag in ("replace", "delete"):
                removed.extend(sent_a[i1:i2])
            if tag in ("replace", "insert"):
                added.extend(sent_b[j1:j2])
    else:
        set_a, set_b = set(sent_a), set(sent_b)
        added = [x for x in sent_b if x not in set_a]
        removed = [x for x in sent_a if x not in set_b]
    result["added_phrases"] = [p[:PHRASE_CHARS] for p in added[:MAX_PHRASES]]
    result["removed_phrases"] = [p[:PHRASE_CHARS] for p in removed[:MAX_PHRASES]]
    result["phrases_truncated"] = len(added) > MAX_PHRASES or len(removed) > MAX_PHRASES
    result["size_change"] = result["size_delta"]
    result["untrusted_content"] = True
    return result


def list_changed_since(timestamp: str, *, host: Optional[str] = None,
                       store: Optional[Store] = None) -> List[dict]:
    """Pages whose content changed after ``timestamp`` (ISO 8601, UTC, ``Z``).

    A page counts once it has a second or later snapshot captured after the
    timestamp; first-time indexing is discovery, not change. Each entry is the
    page record plus ``new_snapshots``, ``total_snapshots`` and ``last_change``.
    """
    with _open(store) as s:
        out = []
        for row in s.changed_since(timestamp, host=host):
            page = s.get_page(row["url"])
            if page is None:
                continue
            page.pop("text_content", None)
            page.pop("headers", None)
            page.update(new_snapshots=row["new_snapshots"],
                        total_snapshots=row["total_snapshots"],
                        last_change=row["last_change"])
            out.append(page)
    return out
