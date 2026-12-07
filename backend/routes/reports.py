#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routes/reports.py - FastAPI router for the reports & marking subsystem.

app.py mounts this with:

    from routes.reports import router as reports_router
    app.include_router(reports_router)

Every route is a thin wrapper: validate the body with a pydantic model, call
into modules.reports, shape the response. All storage logic lives in the
modules; nothing here touches disk directly.
"""

from __future__ import annotations

import os
import sys
from typing import Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

# Allow "from modules.reports ..." whether app.py runs from backend/ or not.
_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.reports import export, marking, store  # noqa: E402
from modules.reports.models import (  # noqa: E402
    FindingSubmission,
    ImportRequest,
    MarkCreate,
    MarkUpdate,
)

try:  # audit is optional, degrade to a no-op decorator if it isn't present
    from modules.audit import audit_command  # type: ignore
except Exception:  # noqa: BLE001
    def audit_command(*_a, **_k):  # type: ignore
        def _wrap(fn):
            return fn
        return _wrap

router = APIRouter(prefix="/api/reports", tags=["reports"])

# Map the frontend's scanner-tab source names to the stored Source literal.
_SOURCE_ALIASES = {
    "portscan": "port",
    "promptinject": "prompt_injection",
    "prompt-injection": "prompt_injection",
    "subdomains": "subdork",
}
_VALID_SOURCES = {"shodan", "subdork", "sqli", "xss", "port", "prompt_injection", "fuzzer",
                  "owasp", "versions", "ai_recon", "modkit"}


class MarkBody(BaseModel):
    """Accepts BOTH shapes for POST /api/reports/mark:

      - backend-native: ``{finding_id, reason, priority, plan}``
      - frontend:       ``{target, kind, note, source, severity, title}``

    When ``finding_id`` is absent but ``target`` + ``title`` (+ ``source``)
    are present, the finding is first materialized in the store, then marked.
    """

    model_config = {"extra": "ignore"}

    # backend-native
    finding_id: Optional[str] = None
    reason: str = ""
    priority: str = "medium"
    plan: str = ""
    # frontend
    target: Optional[str] = None
    kind: Optional[str] = None
    note: Optional[str] = None
    source: Optional[str] = None
    severity: Optional[str] = None
    title: Optional[str] = None


def _finding_payload(fid: str) -> dict:
    """A finding joined with any marks on it (used by the single-finding route)."""
    f = store.get_finding(fid)
    if f is None:
        raise HTTPException(status_code=404, detail=f"finding {fid} not found")
    f = dict(f)
    f["marks"] = store.marks_for_finding(fid)
    return f


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

@router.get("")
def get_reports(
    target: Optional[str] = None,
    source: Optional[str] = None,
    severity: Optional[str] = None,
    marked: Optional[bool] = None,
):
    """List findings, filtered. Severity-sorted (critical first)."""
    return store.list_findings(
        target=target, source=source, severity=severity, marked=marked
    )


@router.get("/stats")
def get_stats():
    """Counts that power the Dashboard tab."""
    findings = store.list_findings()
    marks = store.all_marks()

    by_severity: dict = {}
    by_source: dict = {}
    targets = set()
    latest = ""
    for f in findings:
        by_severity[f.get("severity", "info")] = by_severity.get(f.get("severity", "info"), 0) + 1
        by_source[f.get("source", "?")] = by_source.get(f.get("source", "?"), 0) + 1
        targets.add(f.get("target", ""))
        ts = f.get("last_seen", "") or f.get("detected_at", "")
        if ts > latest:
            latest = ts

    marked_by_status: dict = {}
    for m in marks:
        marked_by_status[m.get("status", "open")] = marked_by_status.get(m.get("status", "open"), 0) + 1

    return {
        "total_findings": len(findings),
        "by_severity": by_severity,
        "by_source": by_source,
        "marked_total": len(marks),
        "marked_by_status": marked_by_status,
        "unique_targets": len(targets),
        "latest_finding": latest or None,
    }


@router.get("/marks")
def get_marks(status: Optional[str] = None):
    """List all marks (joined with findings), optionally filtered by status."""
    return marking.list_marks(status=status)


@router.get("/export")
def get_export(
    format: str = Query("json", pattern="^(json|html|markdown)$"),
    include_unmarked: bool = True,
):
    """Export the report as json | html | markdown.

    include_unmarked=false limits findings to the marked ones (the marks
    section is always included). Defined before the /{finding_id} route so the
    literal path isn't swallowed by the path parameter.
    """
    marks = marking.list_marks()
    if include_unmarked:
        findings = store.list_findings()
    else:
        marked_ids = {m["finding_id"] for m in marks}
        findings = [f for f in store.list_findings() if f["id"] in marked_ids]

    if format == "json":
        return Response(
            content=export.export_json(findings, marks),
            media_type="application/json",
        )
    if format == "markdown":
        return Response(
            content=export.export_markdown(findings, marks),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="recon_report.md"'},
        )
    # html
    return Response(
        content=export.export_html(findings, marks),
        media_type="text/html; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="recon_report.html"'},
    )


@router.get("/{finding_id}")
def get_finding(finding_id: str):
    """A single finding, including any marks on it."""
    return _finding_payload(finding_id)


@router.post("/finding")
def post_finding(submission: FindingSubmission):
    """Push a finding in. Returns the id and the stored record (deduped)."""
    fid = store.add_finding(submission.model_dump())
    return {"id": fid, "finding": store.get_finding(fid)}


# --------------------------------------------------------------------------
# Marking
# --------------------------------------------------------------------------

@router.post("/mark")
@audit_command("reports.mark")
def post_mark(body: MarkBody):
    """Mark a finding for deeper testing (accepts both body shapes)."""
    finding_id = body.finding_id
    priority = body.priority if body.priority in ("low", "medium", "high", "urgent") else "medium"

    # Frontend shape: no finding_id, but a target+title to materialize first.
    if not finding_id:
        if not (body.target and body.title):
            raise HTTPException(
                status_code=400,
                detail="provide 'finding_id', or 'target'+'title' to create and mark a finding",
            )
        raw_source = (body.source or body.kind or "fuzzer").lower()
        source = _SOURCE_ALIASES.get(raw_source, raw_source)
        if source not in _VALID_SOURCES:
            source = "fuzzer"
        severity = (body.severity or "info").lower()
        if severity not in ("info", "low", "medium", "high", "critical"):
            severity = "info"
        finding_id = store.add_finding({
            "source": source,
            "target": body.target,
            "title": body.title,
            "severity": severity,
            "evidence": body.note or "",
        })

    reason = body.reason or body.note or ""
    try:
        rec = marking.mark(
            finding_id,
            reason=reason,
            priority=priority,
            plan=body.plan,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    # Include id at top level (frontend reads {id}).
    out = dict(rec) if isinstance(rec, dict) else {"mark": rec}
    out.setdefault("id", out.get("id") or (rec.get("id") if isinstance(rec, dict) else None))
    out["finding_id"] = finding_id
    return out


@router.patch("/mark/{mark_id}")
def patch_mark(mark_id: str, body: MarkUpdate):
    """Add a note, change status, and/or replace the plan on a mark."""
    try:
        rec = marking.update_mark(
            mark_id, note=body.note, status=body.status, plan=body.plan
        )
    except ValueError as e:
        detail = str(e)
        code = 404 if detail.startswith("unknown mark") else 400
        raise HTTPException(status_code=code, detail=detail)
    return rec


# --------------------------------------------------------------------------
# Import
# --------------------------------------------------------------------------

@router.post("/import")
def post_import(body: ImportRequest):
    """Import a pending_findings.jsonl file: read each line, submit it.

    Produced by the recon orchestrator when this API wasn't reachable. Bad
    lines are counted and skipped rather than aborting the whole import.
    """
    path = body.path
    if not os.path.isfile(path):
        raise HTTPException(status_code=404, detail=f"file not found: {path}")

    imported = 0
    skipped = 0
    ids = []
    import json as _json

    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                raw = _json.loads(line)
                submission = FindingSubmission(**raw)
            except Exception:
                skipped += 1
                continue
            ids.append(store.add_finding(submission.model_dump()))
            imported += 1

    return JSONResponse({"imported": imported, "skipped": skipped, "ids": ids})


# --------------------------------------------------------------------------
# AI Deep Dive (analysis-only; see modules/reports/ai_deep_dive.py)
#
# These handlers import the deep-dive module LAZILY so the whole reports router
# still loads even if ai_deep_dive has an import error. The LLM produces
# ANALYSIS ONLY: /ai_analyze and /ai_recommendations never mark, scan or mutate
# state. /ai_apply is the explicit, human-confirmed path that creates marks from
# candidates the operator has reviewed (it reuses the existing marking logic).
# --------------------------------------------------------------------------

class AIAnalyzeBody(BaseModel):
    model_config = {"extra": "ignore"}
    finding_ids: list[str] = []
    focus: str = ""
    max_findings: int = 30


class AIApplyCandidate(BaseModel):
    model_config = {"extra": "ignore"}
    finding_id: str
    priority: str = "medium"
    plan: str = ""
    reason: str = ""


class AIApplyBody(BaseModel):
    model_config = {"extra": "ignore"}
    mark_candidates: list[AIApplyCandidate] = []


@router.post("/ai_analyze")
@audit_command("reports.ai_deep_dive")
async def post_ai_analyze(body: AIAnalyzeBody):
    """Run the AI Deep Dive over selected findings. Analysis only, nothing is
    marked, scanned or changed. 503 when no LLM backend is available."""
    if not body.finding_ids:
        raise HTTPException(status_code=400, detail="provide 'finding_ids'")
    try:
        from modules.reports import ai_deep_dive  # lazy import
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"deep dive module unavailable: {exc}")

    result = await ai_deep_dive.analyze_findings(
        body.finding_ids, focus=body.focus or "",
        max_findings=body.max_findings or 30,
    )
    if result.get("error") == "llm_unavailable":
        raise HTTPException(
            status_code=503,
            detail=result.get("message")
            or "No LLM backend configured. Set OPENAI_API_KEY or LLM_BACKEND, "
               "or LLM_DRY_RUN=1 for testing.",
        )
    if result.get("error") == "no_findings":
        raise HTTPException(status_code=404, detail=result.get("message"))
    if result.get("error"):
        # bad_json or anything else: surface as 502 (upstream model failure).
        raise HTTPException(status_code=502, detail=result.get("message") or result["error"])
    return result


@router.get("/ai_recommendations")
async def get_ai_recommendations(host: Optional[str] = None, workspace_id: Optional[str] = None):
    """A compact "what should I look at next?" recommendation set. Analysis only.
    Returns a sensible fallback (no LLM call) when there are no findings."""
    try:
        from modules.reports import ai_deep_dive  # lazy import
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"deep dive module unavailable: {exc}")

    result = await ai_deep_dive.suggest_next_investigation(host=host, workspace_id=workspace_id)
    if result.get("error") == "llm_unavailable":
        raise HTTPException(status_code=503, detail=result.get("message") or "LLM backend unavailable")
    if result.get("error"):
        raise HTTPException(status_code=502, detail=result.get("message") or result["error"])
    return result


@router.post("/ai_apply")
@audit_command("reports.ai_apply")
def post_ai_apply(body: AIApplyBody):
    """Create marks from AI mark-candidates the operator has REVIEWED.

    This is the explicit one-click apply path. It does no analysis and no
    scanning, it only calls the existing marking logic, so it is scope-safe
    and identical to the operator marking each finding by hand."""
    if not body.mark_candidates:
        raise HTTPException(status_code=400, detail="provide 'mark_candidates'")
    created = []
    errors = []
    for cand in body.mark_candidates:
        priority = cand.priority if cand.priority in ("low", "medium", "high", "urgent") else "medium"
        reason = cand.reason or "AI Deep Dive suggestion (operator-approved)"
        try:
            rec = marking.mark(
                cand.finding_id, reason=reason, priority=priority, plan=cand.plan or "",
            )
            created.append(rec)
        except ValueError as e:
            errors.append({"finding_id": cand.finding_id, "error": str(e)})
    return {"created": created, "errors": errors, "created_count": len(created)}


# --------------------------------------------------------------------------
# Route ordering fix (append-only; existing handlers are not modified).
#
# The literal GET /ai_recommendations above is declared AFTER the pre-existing
# catch-all GET /{finding_id}, so Starlette, which matches in registration
# order, would let /{finding_id} swallow it (as it would any new literal GET).
# A stable sort that pushes the single path-parameter route to the end makes
# every literal path (export, stats, marks, ai_recommendations) match first,
# without touching the handlers themselves.
# --------------------------------------------------------------------------
router.routes.sort(key=lambda r: 1 if "{finding_id}" in getattr(r, "path", "") else 0)
