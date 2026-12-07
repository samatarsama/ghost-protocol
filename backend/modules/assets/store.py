#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
store.py - JSONL-backed storage for assets, plus the cross-module import sweep.

Same append-only JSONL + in-memory index + fcntl pattern as the reports store.
File: ``reports/assets.jsonl``.

Dedup key is (kind, value, workspace_id). A second add of the same triple does
not insert: it bumps ``last_seen_at`` and merges metadata/tags into the
existing record. The stable id is derived from that triple, so the dedup
survives a reload.

``import_from_sources`` sweeps the other modules' persisted data and
materializes assets. It is idempotent via the dedup above, so it can be run
repeatedly (the "Sweep now" button).
"""

from __future__ import annotations

import hashlib
import json
import os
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


def _path() -> str:
    return os.path.join(REPORTS_DIR, "assets.jsonl")


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def asset_id(kind: str, value: str, workspace_id: Optional[str]) -> str:
    """Stable id: ast_ + first 10 hex of sha256(kind|value|workspace_id)."""
    raw = "\x00".join([kind or "", value or "", workspace_id or ""])
    return "ast_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


_lock = threading.RLock()
_assets: Dict[str, dict] = {}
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
    global _loaded, _assets
    with _lock:
        if _loaded and not force:
            return
        _assets = _scan()
        _loaded = True


def _require_loaded() -> None:
    if not _loaded:
        load()


def reset_for_tests() -> None:
    global _loaded, _assets, REPORTS_DIR
    with _lock:
        REPORTS_DIR = os.environ.get("RECON_REPORTS_DIR") or _default_reports_dir()
        _assets = {}
        _loaded = False


# --------------------------------------------------------------------------
# CRUD
# --------------------------------------------------------------------------

def _merge_metadata(old: dict, new: dict) -> dict:
    merged = dict(old or {})
    for k, v in (new or {}).items():
        if v is not None:
            merged[k] = v
    return merged


def add_asset(asset: dict) -> str:
    """Add an asset, or bump+merge an existing one. Returns the asset id.

    Dedup by (kind, value, workspace_id). A duplicate refreshes last_seen_at,
    unions tags, and merges metadata (new values win) rather than inserting.
    """
    _require_loaded()
    with _lock:
        kind = asset.get("kind", "")
        value = asset.get("value", "")
        workspace_id = asset.get("workspace_id")
        aid = asset_id(kind, value, workspace_id)
        now = _now_iso()
        existing = _assets.get(aid)
        if existing:
            rec = dict(existing)
            rec["last_seen_at"] = now
            # union tags
            tags = list(dict.fromkeys(list(rec.get("tags", [])) + list(asset.get("tags", []) or [])))
            rec["tags"] = tags
            rec["metadata"] = _merge_metadata(rec.get("metadata", {}), asset.get("metadata", {}))
            # fill in a parent/notes/confidence if the new record carries one and old didn't
            if asset.get("parent_id") and not rec.get("parent_id"):
                rec["parent_id"] = asset["parent_id"]
            if asset.get("notes") and not rec.get("notes"):
                rec["notes"] = asset["notes"]
            if asset.get("confidence") and asset["confidence"] != rec.get("confidence"):
                # keep the higher confidence
                order = {"low": 0, "medium": 1, "high": 2}
                if order.get(asset["confidence"], 1) > order.get(rec.get("confidence", "medium"), 1):
                    rec["confidence"] = asset["confidence"]
        else:
            rec = {
                "id": aid,
                "kind": kind,
                "value": value,
                "parent_id": asset.get("parent_id"),
                "source": asset.get("source", "manual"),
                "discovered_at": asset.get("discovered_at") or now,
                "last_seen_at": now,
                "workspace_id": workspace_id,
                "tags": list(asset.get("tags", []) or []),
                "metadata": dict(asset.get("metadata", {}) or {}),
                "confidence": asset.get("confidence", "medium"),
                "notes": asset.get("notes", ""),
            }
        _assets[aid] = rec
        _append_line(rec)
        return aid


def get(asset_id_: str) -> Optional[dict]:
    _require_loaded()
    with _lock:
        rec = _assets.get(asset_id_)
        return dict(rec) if rec else None


def list_assets(
    *,
    kind: Optional[str] = None,
    source: Optional[str] = None,
    workspace_id: Optional[str] = None,
    tag: Optional[str] = None,
    query: Optional[str] = None,
    limit: int = 100,
) -> List[dict]:
    """Return assets matching every filter given, newest-seen first."""
    _require_loaded()
    q = (query or "").lower().strip()
    with _lock:
        rows = []
        for rec in _assets.values():
            if kind is not None and rec.get("kind") != kind:
                continue
            if source is not None and rec.get("source") != source:
                continue
            if workspace_id is not None and rec.get("workspace_id") != workspace_id:
                continue
            if tag is not None and tag not in (rec.get("tags") or []):
                continue
            if q:
                hay = (str(rec.get("value", "")) + " " + str(rec.get("notes", ""))).lower()
                if q not in hay:
                    continue
            rows.append(dict(rec))
    rows.sort(key=lambda r: r.get("last_seen_at", ""), reverse=True)
    if limit and limit > 0:
        rows = rows[:limit]
    return rows


def update(asset_id_: str, **patch) -> Optional[dict]:
    """Update tags/notes/confidence/metadata. Returns the record or None."""
    _require_loaded()
    with _lock:
        existing = _assets.get(asset_id_)
        if existing is None:
            return None
        rec = dict(existing)
        if patch.get("tags") is not None:
            rec["tags"] = list(patch["tags"])
        if patch.get("notes") is not None:
            rec["notes"] = patch["notes"]
        if patch.get("confidence") is not None:
            rec["confidence"] = patch["confidence"]
        if patch.get("metadata") is not None:
            rec["metadata"] = dict(patch["metadata"])
        rec["last_seen_at"] = _now_iso()
        _assets[asset_id_] = rec
        _append_line(rec)
        return dict(rec)


# --------------------------------------------------------------------------
# Relationship graph + stats
# --------------------------------------------------------------------------

def graph(root: Optional[str] = None) -> dict:
    """Build a nodes/edges graph from parent_id chains.

    If ``root`` is given, only the subtree rooted at that asset id is returned
    (the root and everything reachable through parent_id links down the tree).
    """
    _require_loaded()
    with _lock:
        all_assets = {aid: dict(r) for aid, r in _assets.items()}

    # children index
    children: Dict[str, List[str]] = {}
    for aid, rec in all_assets.items():
        pid = rec.get("parent_id")
        if pid:
            children.setdefault(pid, []).append(aid)

    if root:
        keep: set = set()
        stack = [root]
        while stack:
            cur = stack.pop()
            if cur in keep or cur not in all_assets:
                continue
            keep.add(cur)
            stack.extend(children.get(cur, []))
        selected = {aid: all_assets[aid] for aid in keep}
    else:
        selected = all_assets

    nodes = []
    edges = []
    for aid, rec in selected.items():
        nodes.append({
            "id": aid,
            "kind": rec.get("kind"),
            "value": rec.get("value"),
            "source": rec.get("source"),
            "confidence": rec.get("confidence"),
        })
        pid = rec.get("parent_id")
        if pid and pid in selected:
            edges.append({"from": pid, "to": aid})
    return {"root": root, "nodes": nodes, "edges": edges}


def stats() -> dict:
    """Counts by kind and by source."""
    _require_loaded()
    by_kind: Dict[str, int] = {}
    by_source: Dict[str, int] = {}
    with _lock:
        total = len(_assets)
        for rec in _assets.values():
            by_kind[rec.get("kind", "?")] = by_kind.get(rec.get("kind", "?"), 0) + 1
            by_source[rec.get("source", "?")] = by_source.get(rec.get("source", "?"), 0) + 1
    return {"total": total, "by_kind": by_kind, "by_source": by_source}


# --------------------------------------------------------------------------
# Cross-module import sweep
# --------------------------------------------------------------------------

# How findings-source strings map onto asset sources. Findings produced by the
# scanners/owasp/versions carry a URL target; subdork/shodan carry host/ip.
_FINDING_SOURCE_TO_ASSET_SOURCE = {
    "subdork": "subdork",
    "shodan": "shodan",
    "owasp": "owasp",
    "versions": "versions",
    "ai_recon": "ai_recon",
}


def _classify_target(target: str) -> str:
    """Best-effort asset kind for a finding/observation target string."""
    import ipaddress
    import re

    t = (target or "").strip()
    if not t:
        return "domain"
    if t.startswith("http://") or t.startswith("https://"):
        return "url"
    # host:port
    m = re.match(r"^[^/\s]+:(\d+)$", t)
    if m:
        return "port_service"
    try:
        ipaddress.ip_address(t)
        return "ip"
    except ValueError:
        pass
    # a dotted name with a subdomain label -> subdomain, else domain
    labels = t.split(".")
    if len(labels) >= 3:
        return "subdomain"
    return "domain"


def _read_jsonl(path: str) -> List[dict]:
    out: List[dict] = []
    if not os.path.exists(path):
        return out
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def import_from_sources(*, workspace_id: Optional[str] = None) -> dict:
    """Sweep the other modules' persisted data and materialize assets.

    Reads (each is optional; missing sources are skipped so this is testable
    with any subset present):

      * reports/findings.jsonl        -> one asset per finding target
      * the search store's pages      -> url + host(subdomain) assets
      * reports/subdork_results.jsonl -> subdomain assets (if the recon
                                         orchestrator dropped a file)

    Idempotent: every materialize goes through ``add_asset`` which dedups.
    Returns a summary of how many of each kind/source were swept.
    """
    _require_loaded()
    summary = {"findings": 0, "pages": 0, "subdomains": 0, "created_or_bumped": 0}

    def _emit(rec: dict) -> None:
        if workspace_id is not None and not rec.get("workspace_id"):
            rec["workspace_id"] = workspace_id
        add_asset(rec)
        summary["created_or_bumped"] += 1

    # 1) findings.jsonl -------------------------------------------------
    findings = _read_jsonl(os.path.join(REPORTS_DIR, "findings.jsonl"))
    for f in findings:
        target = f.get("target") or ""
        if not target:
            continue
        fsource = f.get("source", "")
        asset_source = _FINDING_SOURCE_TO_ASSET_SOURCE.get(fsource)
        if asset_source is None:
            # scanners (sqli/xss/port/...) target a URL; treat as crawler-class
            asset_source = "owasp" if fsource == "owasp" else "manual"
            if fsource in ("sqli", "xss", "port", "prompt_injection", "fuzzer"):
                asset_source = "manual"
        kind = _classify_target(target)
        _emit({
            "kind": kind,
            "value": target,
            "source": asset_source if asset_source in
                      ("subdork", "shodan", "crawler", "owasp", "versions", "ai_recon", "manual")
                      else "manual",
            "confidence": "medium",
            "metadata": {"via": "finding", "finding_source": fsource,
                         "severity": f.get("severity", "info")},
        })
        summary["findings"] += 1

    # 2) search store pages --------------------------------------------
    try:
        from modules.search.store import Store  # type: ignore

        with Store() as st:
            pages = st.list_pages(limit=1000)
        host_ids: Dict[str, str] = {}
        for p in pages:
            host = p.get("host")
            if host:
                # materialize the host as a subdomain/domain asset (parent)
                hkind = _classify_target(host)
                hid = add_asset({
                    "kind": hkind,
                    "value": host,
                    "source": "crawler",
                    "confidence": "high",
                    "metadata": {"via": "search_page"},
                    "workspace_id": workspace_id,
                })
                host_ids[host] = hid
                summary["created_or_bumped"] += 1
            url = p.get("url")
            if url:
                add_asset({
                    "kind": "url",
                    "value": url,
                    "parent_id": host_ids.get(host),
                    "source": "crawler",
                    "confidence": "high",
                    "metadata": {"via": "search_page", "status_code": p.get("status_code"),
                                 "title": p.get("title", "")},
                    "workspace_id": workspace_id,
                })
                summary["pages"] += 1
                summary["created_or_bumped"] += 1
    except Exception:
        # search module not present / db unavailable -- skip silently (testable)
        pass

    # 3) subdork results file (optional) -------------------------------
    subs = _read_jsonl(os.path.join(REPORTS_DIR, "subdork_results.jsonl"))
    for row in subs:
        host = row.get("host") or row.get("subdomain") or row.get("value")
        if not host:
            continue
        _emit({
            "kind": _classify_target(host),
            "value": host,
            "source": "subdork",
            "confidence": "medium",
            "metadata": {"via": "subdork", "sources": row.get("sources", [])},
        })
        summary["subdomains"] += 1

    return summary
