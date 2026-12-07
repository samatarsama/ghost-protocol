"""Audit endpoints: read, summarise, export and purge the three audit streams.

Prefix ``/api/audit``. Streams: ``traffic`` | ``commands`` | ``llm``.

    GET    /api/audit                      stream overview (counts, sizes)
    GET    /api/audit/traffic              ?source=&since=&until=&limit=&offset=&status=&q=&method=&verdict=
    GET    /api/audit/commands             ?action=&actor=&source=&status=&since=&until=&limit=&offset=&q=
    GET    /api/audit/llm                  ?source=&backend=&model=&since=&until=&limit=&offset=&q=
    GET    /api/audit/{stream}/stats       ?since=&until=
    GET    /api/audit/export               ?stream=&format=jsonl|csv&since=&until=
    DELETE /api/audit/{stream}             ?older_than_days=N&confirm=DELETE

List endpoints return newest-first ``{"records": [...], "count": n, "total": N}``.
``since`` / ``until`` accept ISO-8601, epoch seconds, or a relative age
(``15m``, ``1h``, ``24h``, ``7d``).

Mounting this router also (a) installs the LLM record hook (import side effect
of ``modules.audit``) and (b) enables process-wide httpx auto-instrumentation
unless ``RECON_AUDIT_AUTOHOOK=0``.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import StreamingResponse

from modules import audit
from modules.audit import audit_command, http_hook, stores
from modules.audit.models import LLM_SOURCES, SCOPE_VERDICTS, TRAFFIC_SOURCES

router = APIRouter(prefix="/api/audit", tags=["audit"])

PURGE_CONFIRM = "DELETE"
MAX_LIMIT = 5000

if os.environ.get("RECON_AUDIT_AUTOHOOK", "1") not in ("0", "false", "False", ""):
    http_hook.install_global()


def _store(stream: str) -> stores.JsonlStore:
    try:
        return stores.get_store(stream)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0]))


def _listing(stream: str, query: dict, limit: int, offset: int) -> dict:
    store = _store(stream)
    try:
        records = store.search(query, limit=limit, offset=offset)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"bad filter: {exc}")
    return {"stream": store.stream, "records": records, "count": len(records),
            "total": store.count(), "limit": limit, "offset": offset}


def _stats(stream: str, since: Optional[str], until: Optional[str]) -> dict:
    try:
        return _store(stream).stats({"since": since, "until": until})
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"bad filter: {exc}")


@router.get("")
def overview() -> dict:
    """Per-stream record counts / sizes, plus instrumentation status."""
    return {
        "streams": {s: stores.get_store(s).info() for s in stores.STREAMS},
        "dir": stores.audit_dir(),
        "http_autohook": http_hook.global_installed(),
        "llm_hook": audit.LLM_HOOK_INSTALLED,
        "known": {"traffic_sources": list(TRAFFIC_SOURCES), "llm_sources": list(LLM_SOURCES),
                  "scope_verdicts": list(SCOPE_VERDICTS)},
    }


# --- export is declared before the /{stream} routes so it is never shadowed ---
@router.get("/export")
@audit_command("audit.export", target="stream", summary=lambda r: "export started")
def export(
    stream: str = Query(..., description="traffic | commands | llm"),
    format: str = Query("jsonl", pattern="^(jsonl|csv)$"),
    since: Optional[str] = None,
    until: Optional[str] = None,
):
    store = _store(stream)
    query = {"since": since, "until": until}
    try:
        store._compile(query)  # validate filters before the stream starts
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"bad filter: {exc}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    filename = f"audit-{store.stream}-{stamp}.{format}"
    media = "application/x-ndjson" if format == "jsonl" else "text/csv; charset=utf-8"
    return StreamingResponse(
        stores.export_lines(store, format, query),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/traffic")
def list_traffic(
    source: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    status: Optional[str] = Query(None, description="2xx | 404 | 200-299 | error (comma list)"),
    q: Optional[str] = Query(None, description="substring of url / request body / error"),
    method: Optional[str] = None,
    verdict: Optional[str] = Query(None, description="scope_verdict filter"),
    limit: int = Query(100, ge=1, le=MAX_LIMIT),
    offset: int = Query(0, ge=0),
) -> dict:
    return _listing("traffic", {"source": source, "since": since, "until": until, "status": status,
                                "q": q, "method": method, "scope_verdict": verdict}, limit, offset)


@router.get("/commands")
def list_commands(
    action: Optional[str] = Query(None, description="action prefix, e.g. scanners.* or scope."),
    actor: Optional[str] = None,
    source: Optional[str] = None,
    status: Optional[str] = Query(None, description="ok | error | denied"),
    since: Optional[str] = None,
    until: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(100, ge=1, le=MAX_LIMIT),
    offset: int = Query(0, ge=0),
) -> dict:
    return _listing("commands", {"action": action, "actor": actor, "source": source, "status": status,
                                 "since": since, "until": until, "q": q}, limit, offset)


@router.get("/llm")
def list_llm(
    source: Optional[str] = None,
    backend: Optional[str] = None,
    model: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(100, ge=1, le=MAX_LIMIT),
    offset: int = Query(0, ge=0),
) -> dict:
    return _listing("llm", {"source": source, "backend": backend, "model": model,
                            "since": since, "until": until, "q": q}, limit, offset)


@router.get("/traffic/stats")
def traffic_stats(since: Optional[str] = None, until: Optional[str] = None) -> dict:
    """Counts by source and status class, plus last-hour throughput."""
    return _stats("traffic", since, until)


@router.get("/commands/stats")
def commands_stats(since: Optional[str] = None, until: Optional[str] = None) -> dict:
    """Counts by action, status and actor."""
    return _stats("commands", since, until)


@router.get("/llm/stats")
def llm_stats(since: Optional[str] = None, until: Optional[str] = None) -> dict:
    """Counts by backend/source, token sums (where known), average duration."""
    return _stats("llm", since, until)


@router.delete("/{stream}")
@audit_command("audit.purge", target="stream",
               summary=lambda r: f"removed {r['removed']} record(s), kept {r['kept']}")
def purge(
    stream: str,
    older_than_days: float = Query(..., ge=0, description="delete records older than N days"),
    confirm: str = Query("", description=f"must be {PURGE_CONFIRM!r}"),
) -> dict:
    store = _store(stream)
    if confirm != PURGE_CONFIRM:
        raise HTTPException(
            status_code=400,
            detail=f"purge requires confirm={PURGE_CONFIRM} (nothing was deleted)",
        )
    result = store.purge(older_than_days)
    result["ok"] = True
    return result
