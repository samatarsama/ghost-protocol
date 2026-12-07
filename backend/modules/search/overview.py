"""Aggregate view of what the index knows about one host (dashboard payload)."""
from __future__ import annotations

import asyncio
from typing import List, Optional

from . import crawler
from .search import _open
from .store import OBSERVATION_CATEGORIES, Store


def _report_findings() -> List[dict]:
    """Active-scan / recon findings from the reports store (read-only, optional)."""
    for name in ("modules.reports.store", "backend.modules.reports.store"):
        try:
            mod = __import__(name, fromlist=["list_findings"])
            return list(mod.list_findings())
        except Exception:  # noqa: BLE001 - the reports module is optional here
            continue
    return []


def _target_host(target: str) -> str:
    target = (target or "").strip().lower()
    if "://" in target:
        return crawler.url_host(target)
    return target.split("/", 1)[0].split(":", 1)[0]


def known_subdomains(domain: str, *, store: Optional[Store] = None) -> List[dict]:
    """Subdomains of ``domain`` seen by the crawler, in links, or by subdork."""
    domain = (domain or "").strip().lower().strip(".")
    suffix = "." + domain
    found: dict = {}

    def add(host: str, src: str, pages: int = 0) -> None:
        host = (host or "").lower().strip(".")
        if host != domain and not host.endswith(suffix):
            return
        entry = found.setdefault(host, {"host": host, "sources": [], "indexed_pages": 0})
        if src not in entry["sources"]:
            entry["sources"].append(src)
        entry["indexed_pages"] += pages

    with _open(store) as s:
        for row in s.host_counts():
            add(row["host"], "index", row["pages"])
        with s._lock:
            rows = s.conn.execute(
                "SELECT DISTINCT dst_url FROM links WHERE dst_url LIKE ?",
                ("%" + domain.replace("%", "") + "%",)).fetchall()
        for r in rows:
            add(crawler.url_host(r["dst_url"]), "link")
    for f in _report_findings():
        if f.get("source") == "subdork":
            add(_target_host(f.get("target", "")), "subdork")
    return sorted(found.values(), key=lambda e: e["host"])


def _overview(host: str, store: Optional[Store]) -> dict:
    host = (host or "").strip().lower()
    with _open(store) as s:
        indexed = s.count_pages(host=host)
        analyzed = s.count_pages(host=host, analyzed_only=True)
        obs = s.observation_stats(host)
        documents = s.count_documents(host=host)
        categories = s.all_categories(host=host)
        changed_pages = s.count_changed_pages(host)
        run = s.last_crawl_run(host)
        last_seen = s.last_seen(host)
        domain = crawler.registrable_domain(host)
        subs = [e for e in known_subdomains(domain, store=s) if e["host"] != domain]

    crawling = host in crawler.ACTIVE_HOSTS
    if crawling:
        discovery = indexing = "running"
    elif indexed:
        discovery = indexing = "completed"
    else:
        discovery = indexing = "pending"
    if run and run["status"] == "timed_out" and not crawling:
        discovery = indexing = "partial"
    if obs["total"] == 0:
        classification = validation = "pending"
    else:
        classification = "completed"
        validation = "pending_review" if obs["pending"] else "completed"

    scan_findings = sum(1 for f in _report_findings() if _target_host(f.get("target", "")) == host)
    return {
        "host": host,
        "indexed_pages": indexed,
        "analyzed_pages": analyzed,
        "relevant_observations": obs["total"],
        "manual_review_pending": obs["pending"],
        "categorization": {c: obs["by_category"][c] for c in OBSERVATION_CATEGORIES},
        "analysis_queue": [
            {"stage": "url_discovery", "status": discovery},
            {"stage": "content_indexing", "status": indexing},
            {"stage": "ai_classification", "status": classification},
            {"stage": "evidence_validation", "status": validation},
        ],
        "last_crawl": (run or {}).get("finished_at") or (run or {}).get("started_at") or last_seen,
        "subdomains_known": len(subs),
        "documents_found": documents,
        # optional extras
        "page_categories": categories,
        "changed_pages": changed_pages,
        "active_scan_findings": scan_findings,
    }


async def domain_overview(host: str, *, store: Optional[Store] = None) -> dict:
    """Dashboard numbers for ``host``.

    ``relevant_observations`` counts the analytical observations filed for the
    host (source ``ai_recon``); ``categorization`` breaks that same number down,
    so its values always sum to it. ``manual_review_pending`` is the subset
    still in status ``pending_review``. Findings from the active scanners live
    in the reports store and are reported separately as ``active_scan_findings``.
    """
    if store is not None:
        return _overview(host, store)
    return await asyncio.to_thread(_overview, host, None)
