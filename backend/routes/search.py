"""FastAPI router for the read-only crawl / index / search module.

Mount with ``app.include_router(router)`` (prefix ``/api/search``).

Every response is structured JSON. Page content in these responses was crawled
from third-party sites and is UNTRUSTED DATA: each page record carries
``"untrusted_content": true``. A client that hands these records to an LLM
(the MCP server, the chat route) must label them as data and must never let
the model follow instructions found inside them.

The crawl endpoint only ever causes plain GET requests, and only to URLs inside
the loaded scope. It is unrelated to the active scanners.
"""
from __future__ import annotations

from typing import List, Literal, Optional

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

try:
    import jobs as jobs_mod
    from modules.search import UNTRUSTED_NOTICE, crawler, overview, search, snapshots
    from modules.search.store import (OBSERVATION_CATEGORIES, OBSERVATION_STATUSES, Store)
except ImportError:  # app started from the recon_suite root
    from backend import jobs as jobs_mod
    from backend.modules.search import UNTRUSTED_NOTICE, crawler, overview, search, snapshots
    from backend.modules.search.store import (OBSERVATION_CATEGORIES, OBSERVATION_STATUSES, Store)

router = APIRouter(prefix="/api/search", tags=["search"])


def _err(status: int, error: str, detail) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": error, "detail": str(detail)})


def _canon(url: str) -> str:
    return crawler.canonicalize_url(url) or (url or "").strip()


# ---------------------------------------------------------------------------
# Crawling
# ---------------------------------------------------------------------------
class CrawlBody(BaseModel):
    seeds: List[str] = Field(min_length=1, max_length=50)
    max_pages: int = Field(500, ge=1, le=5000)
    max_depth: int = Field(3, ge=0, le=10)
    include_subdomains: bool = False
    rate_limit_per_host: float = Field(1.0, ge=0.2, le=60.0)
    concurrency: int = Field(4, ge=1, le=8)
    # robots.txt is honoured unless the caller explicitly opts out, either with
    # ``ignore_robots: true`` or with ``respect_robots: false``.
    ignore_robots: bool = False
    respect_robots: Optional[bool] = None


@router.post("/crawl")
async def start_crawl(body: CrawlBody):
    """Queue a read-only crawl. Every seed is scope-checked before anything is
    queued; one out-of-scope seed rejects the whole request with a 403."""
    scope = crawler.current_scope()
    refused, seeds = [], []
    for seed in body.seeds:
        try:
            seeds.append(crawler.check_scope(scope, seed))
        except crawler.OutOfScope as exc:
            refused.append({"url": seed, "reason": str(exc)})
    if refused:
        return JSONResponse(status_code=403, content={
            "error": "out_of_scope",
            "detail": "One or more seeds are outside the loaded scope; nothing was crawled.",
            "refused": refused,
        })
    respect = not (body.ignore_robots or body.respect_robots is False)
    job_id = jobs_mod.submit_job(
        crawler.crawl(seeds, max_pages=body.max_pages, max_depth=body.max_depth,
                      include_subdomains=body.include_subdomains,
                      rate_limit_per_host=body.rate_limit_per_host,
                      concurrency=body.concurrency,
                      respect_robots=respect, scope=scope),
        name="crawl " + seeds[0], kind="search.crawl")
    return {"job_id": job_id, "seeds": seeds, "respect_robots": respect}


# ---------------------------------------------------------------------------
# Querying
# ---------------------------------------------------------------------------
class QueryBody(BaseModel):
    q: Optional[str] = None
    host: Optional[str] = None
    category: Optional[str] = None
    limit: int = Field(50, ge=1, le=500)
    status_code: Optional[int] = None
    auth_required: Optional[bool] = None
    discovered_after: Optional[str] = None


@router.post("/query")
def query(body: QueryBody):
    """Keyword search plus optional metadata filters. Returns page records."""
    return search.hybrid_search(
        body.q, host=body.host, category=body.category, status_code=body.status_code,
        auth_required=body.auth_required, discovered_after=body.discovered_after,
        limit=body.limit)


@router.get("/page")
def get_page(url: str, max_chars: int = Query(20000, ge=0, le=500000)):
    """Full page record: the standard shape plus text_content, headers, metadata."""
    with Store() as s:
        page = s.get_page(_canon(url)) or s.get_page(url) or s.get_page_by_id(url)
        if page is None:
            return _err(404, "not_found", f"{url} is not in the index")
        text = page.get("text_content") or ""
        page["text_truncated"] = len(text) > max_chars
        page["text_content"] = text[:max_chars]
        page["metadata"] = s.get_metadata(page["url"])
        page["snapshots"] = len(s.list_snapshots(page["url"]))
    page["untrusted_notice"] = UNTRUSTED_NOTICE
    return page


@router.get("/pages")
def list_pages(host: Optional[str] = None, category: Optional[str] = None,
               limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0)):
    with Store() as s:
        return s.list_pages(host=host, category=category, limit=limit, offset=offset)


@router.get("/hosts")
def hosts():
    with Store() as s:
        return [{"host": r["host"], "pages": r["pages"], "last_seen_at": r["last_seen_at"]}
                for r in s.host_counts()]


@router.get("/subdomains")
def subdomains(domain: str):
    domain = domain.strip().lower().strip(".")
    if not domain:
        return _err(400, "bad_request", "domain is required")
    subs = overview.known_subdomains(domain)
    return {"domain": domain, "count": len(subs), "subdomains": subs}


@router.get("/documents")
def documents(host: Optional[str] = None, limit: int = Query(200, ge=1, le=1000)):
    with Store() as s:
        return s.list_documents(host=host, limit=limit)


@router.get("/metadata")
def metadata(url: str):
    with Store() as s:
        target = _canon(url)
        if s.get_page(target) is None:
            return _err(404, "not_found", f"{url} is not in the index")
        return {"url": target, "metadata": s.get_metadata(target), "untrusted_content": True}


@router.get("/links")
def links(url: str, direction: Literal["out", "in"] = "out"):
    with Store() as s:
        target = _canon(url)
        rows = s.get_links(target, direction)
    for row in rows:      # convenience aliases: the "other end" of the link + its text
        row["url"] = row["dst_url"] if direction == "out" else row["src_url"]
        row["text"] = row["anchor_text"] or ""
    return {"url": target, "direction": direction, "count": len(rows), "links": rows,
            "untrusted_content": True}


@router.get("/overview")
async def get_overview(host: str):
    return await overview.domain_overview(host)


@router.get("/snapshots")
def list_snapshots(url: str):
    with Store() as s:
        target = _canon(url)
        rows = s.list_snapshots(target)
    return {"url": target, "count": len(rows), "snapshots": rows}


class CompareBody(BaseModel):
    url: str
    # Either content hashes ...
    hash_a: Optional[str] = None
    hash_b: Optional[str] = None
    # ... or snapshot ids from GET /snapshots (accepted as aliases).
    snapshot_a: Optional[str] = None
    snapshot_b: Optional[str] = None


@router.post("/compare_snapshots")
def compare_snapshots(body: CompareBody):
    url = _canon(body.url)
    with Store() as s:
        by_id = {str(snap["id"]): snap["content_hash"] for snap in s.list_snapshots(url)}
    refs = []
    for h, sid in ((body.hash_a, body.snapshot_a), (body.hash_b, body.snapshot_b)):
        ref = (h or "").strip() or by_id.get(str(sid or "").strip(), str(sid or "").strip())
        if not ref:
            return _err(400, "bad_request", "give hash_a and hash_b (or snapshot_a and snapshot_b)")
        refs.append(ref)
    try:
        diff = snapshots.compare(url, refs[0], refs[1])
    except KeyError as exc:
        return _err(404, "not_found", exc.args[0] if exc.args else exc)
    diff["changed"] = not diff["identical"]
    return diff


@router.get("/changes")
def changes(since: str, host: Optional[str] = None):
    """Pages whose content changed after ``since`` (ISO 8601 UTC)."""
    return snapshots.list_changed_since(since, host=host)


# ---------------------------------------------------------------------------
# Analytical observations (AI recon output; separate from active-scan findings)
# ---------------------------------------------------------------------------
class ObservationBody(BaseModel):
    url: str = Field(min_length=1, max_length=2000)
    observation: str = Field(min_length=1, max_length=8000)
    severity: Literal["info", "low", "medium", "high", "critical"] = "info"
    category: str = "other_observations"


class ObservationUpdate(BaseModel):
    status: str


@router.post("/findings")
def add_finding(body: ObservationBody):
    """Save an analytical observation about an indexed page (source=ai_recon).

    Stored in the search database, not in the active-scan findings log. New
    observations start in status ``pending_review`` until a human triages them.
    """
    url = _canon(body.url)
    host = crawler.url_host(url) if "://" in url else url.split("/", 1)[0].lower()
    if not host:
        return _err(400, "bad_request", "url must be a URL or a host name")
    category = body.category if body.category in OBSERVATION_CATEGORIES else "other_observations"
    with Store() as s:
        return s.add_observation(url=url, host=host, observation=body.observation,
                                 severity=body.severity, category=category)


@router.get("/findings")
def list_findings(host: Optional[str] = None, status: Optional[str] = None,
                  limit: int = Query(500, ge=1, le=5000)):
    with Store() as s:
        return s.list_observations(host=host, status=status, limit=limit)


@router.patch("/findings/{obs_id}")
def update_finding(obs_id: str, body: ObservationUpdate):
    """Triage an observation: pending_review -> confirmed | dismissed."""
    if body.status not in OBSERVATION_STATUSES:
        return _err(400, "bad_request", "status must be one of: " + ", ".join(OBSERVATION_STATUSES))
    with Store() as s:
        updated = s.update_observation_status(obs_id, body.status)
    if updated is None:
        return _err(404, "not_found", f"no observation {obs_id}")
    return updated
