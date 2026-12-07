"""Repeater: a Burp-Repeater-style HTTP inspection / replay panel.

Build an HTTP request by hand, send it (scope-enforced), inspect the full
response, save it, replay it, tweak and re-send. Also imports/exports curl,
pulls requests back out of the audit Traffic log, and diffs two requests or
two responses.

Public surface::

    from modules.repeater import store, sender, curl_io
    from modules.repeater import diff_pair

Every send flows through the audit httpx auto-hook (global Traffic log) *and*
is recorded in this module's own per-request send history (``repeater_sends``).
That dual-recording is intentional: audit = global traffic, repeater =
per-request chronology.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Tuple

from . import curl_io, sender, store  # noqa: F401  (re-exported)

__all__ = ["store", "sender", "curl_io", "diff_pair", "normalize_headers"]


# ---------------------------------------------------------------------------
# Header normalisation (shared by diff + callers)
# ---------------------------------------------------------------------------
def normalize_headers(headers: Any) -> List[List[str]]:
    """Coerce headers (dict or list of pairs) into a list of ``[key, value]``."""
    out: List[List[str]] = []
    if headers is None:
        return out
    if isinstance(headers, dict):
        items = headers.items()
    else:
        items = []
        for pair in headers:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                items.append((pair[0], pair[1]))
            elif isinstance(pair, (list, tuple)) and len(pair) == 1:
                items.append((pair[0], ""))
    for k, v in items:
        out.append([str(k), str(v)])
    return out


# ---------------------------------------------------------------------------
# Diff: two requests or two responses
# ---------------------------------------------------------------------------
def _is_response(entry: Dict[str, Any]) -> bool:
    return "status_code" in entry or "body_text" in entry


def _body_of(entry: Dict[str, Any]) -> str:
    if _is_response(entry):
        return str(entry.get("body_text") or "")
    body = entry.get("body")
    return "" if body is None else str(body)


def _header_map(entry: Dict[str, Any]) -> List[Tuple[str, str]]:
    return [(k, v) for k, v in normalize_headers(entry.get("headers"))]


def _diff_headers(a: List[Tuple[str, str]], b: List[Tuple[str, str]]) -> Dict[str, Any]:
    """Header diff keyed case-insensitively. Duplicate names collapse to the
    last value seen (good enough for a human side-by-side)."""
    da = {k.lower(): (k, v) for k, v in a}
    db = {k.lower(): (k, v) for k, v in b}
    added, removed, changed = [], [], []
    for lk, (k, v) in db.items():
        if lk not in da:
            added.append([k, v])
        elif da[lk][1] != v:
            changed.append([k, da[lk][1], v])  # [name, a_value, b_value]
    for lk, (k, v) in da.items():
        if lk not in db:
            removed.append([k, v])
    return {
        "added": sorted(added),
        "removed": sorted(removed),
        "changed": sorted(changed),
    }


def _line_diff(a_text: str, b_text: str) -> Dict[str, Any]:
    """Minimal line diff: lines only in A (removed) / only in B (added), plus
    whether the bodies are identical. Uses difflib for ordering."""
    import difflib

    a_lines = a_text.splitlines()
    b_lines = b_text.splitlines()
    added, removed = [], []
    sm = difflib.SequenceMatcher(a=a_lines, b=b_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("replace", "delete"):
            removed.extend(a_lines[i1:i2])
        if tag in ("replace", "insert"):
            added.extend(b_lines[j1:j2])
    return {
        "identical": a_text == b_text,
        "added": added,
        "removed": removed,
        "a_lines": len(a_lines),
        "b_lines": len(b_lines),
    }


def diff_pair(a: Dict[str, Any], b: Dict[str, Any]) -> Dict[str, Any]:
    """Side-by-side diff of two request dicts or two response dicts.

    Returns ``{"kind", "headers": {...}, "body": {...}, "fields": {...}}``.
    ``kind`` is ``"response"`` when either side looks like a response, else
    ``"request"``.
    """
    a = a or {}
    b = b or {}
    kind = "response" if (_is_response(a) or _is_response(b)) else "request"
    headers = _diff_headers(_header_map(a), _header_map(b))
    body = _line_diff(_body_of(a), _body_of(b))
    if kind == "response":
        fields = {
            "status_code": [a.get("status_code"), b.get("status_code")],
            "elapsed_ms": [a.get("elapsed_ms"), b.get("elapsed_ms")],
            "content_type": [a.get("content_type"), b.get("content_type")],
            "body_size": [a.get("body_size"), b.get("body_size")],
        }
    else:
        fields = {
            "method": [a.get("method"), b.get("method")],
            "url": [a.get("url"), b.get("url")],
        }
    return {"kind": kind, "headers": headers, "body": body, "fields": fields}
