#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""routes/ai_runner.py -- FastAPI router for the AI Engagement Runner.

Two routers are exposed and both are mounted by app.py:

* ``router``            -- prefix ``/api/ai_runner`` : run control + monitoring.
* ``engagement_router`` -- prefix ``/api/engagements`` : the per-engagement verbs
  (``/{id}/ai_compose``, ``/{id}/run_ai``, ``/{id}/stop_ai``). They live here,
  beside the runner they drive, rather than in routes/engagements.py (owned by
  another agent). FastAPI applies a router's prefix to every route, so the two
  prefixes need two router objects; app.py includes both.

Routes are thin: validate the body, call modules.ai_runner, shape the response.
All safety logic (whitelist, scope, budgets, approval, one-run-per-engagement)
lives in the module, not here.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Optional

from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import StreamingResponse

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

import scope as scope_mod  # noqa: E402

from modules.ai_runner import planner, runner, store  # noqa: E402
from modules.ai_runner.models import (  # noqa: E402
    ApproveBody, ComposeBody, RunConfig, StartBody,
)
from modules.ai_runner.planner import PlannerError  # noqa: E402

try:
    from modules.engagements import store as eng_store  # type: ignore  # noqa: E402
except Exception:  # noqa: BLE001
    eng_store = None  # type: ignore

try:
    from modules.audit import audit_command  # type: ignore  # noqa: E402
except Exception:  # noqa: BLE001
    def audit_command(*_a, **_k):  # type: ignore
        def _wrap(fn):
            return fn
        return _wrap

router = APIRouter(prefix="/api/ai_runner", tags=["ai_runner"])
engagement_router = APIRouter(prefix="/api/engagements", tags=["ai_runner"])


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _require_engagement(eid: str) -> dict:
    if eng_store is None:
        raise HTTPException(status_code=503, detail="engagements module not loaded")
    rec = eng_store.get(eid)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"engagement {eid} not found")
    return rec


def _prior_findings_count() -> int:
    try:
        from modules.reports import store as rstore  # type: ignore
        rows = rstore.list_findings() if hasattr(rstore, "list_findings") else []
        return len(rows or [])
    except Exception:  # noqa: BLE001
        return 0


def _config_from(body: StartBody, engagement_id: str) -> RunConfig:
    return RunConfig(
        engagement_id=engagement_id,
        mode=body.mode,
        max_minutes=body.max_minutes if body.max_minutes is not None else 30,
        max_llm_calls=body.max_llm_calls if body.max_llm_calls is not None else 40,
        max_tool_calls=body.max_tool_calls if body.max_tool_calls is not None else 60,
        pause_on_critical=body.pause_on_critical,
    )


# ---------------------------------------------------------------------------
# Engagement-scoped verbs
# ---------------------------------------------------------------------------
@engagement_router.post("/{engagement_id}/ai_compose")
@audit_command("ai_runner.compose", source="ai_runner", actor="user")
async def ai_compose(engagement_id: str, body: ComposeBody):
    """Compose a draft engagement (goals etc.) from a free-text description.

    ``dry_run=true`` (default) returns the composed draft without saving. With
    ``dry_run=false`` the composed goals are added to engagement ``{id}`` and its
    description/category are updated.
    """
    rec = _require_engagement(engagement_id)
    scope = scope_mod.get_current_scope()
    scope_dict = scope.to_dict() if scope is not None else None
    try:
        draft = await planner.compose_engagement_plan(
            body.description, scope_dict, _prior_findings_count())
    except PlannerError as exc:
        raise HTTPException(status_code=502, detail=f"compose failed: {exc}")
    except Exception as exc:  # noqa: BLE001 - LLM backend errors
        raise HTTPException(status_code=502, detail=f"LLM unavailable: {exc}")

    if body.dry_run:
        return {"dry_run": True, "engagement_id": engagement_id, "draft": draft}

    # Persist: update top-level fields, append composed goals.
    try:
        eng_store.update(engagement_id, description=draft["description"] or rec.get("description", ""),
                         category=draft["category"])
        for g in draft["goals"]:
            eng_store.add_goal(engagement_id, g)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=422, detail=f"could not save draft: {exc}")
    return {"dry_run": False, "engagement_id": engagement_id,
            "draft": draft, "engagement": eng_store.get(engagement_id)}


@engagement_router.post("/{engagement_id}/run_ai")
@audit_command("ai_runner.start", source="ai_runner", actor="user")
async def run_ai(engagement_id: str, body: StartBody,
                 x_workspace_id: Optional[str] = Header(default=None)):
    """Start an autonomous run over this engagement. Returns ``{run_id}``.

    409 if a run is already active for this engagement; 400 if the engagement has
    no goals or no scope is loaded.
    """
    _require_engagement(engagement_id)
    cfg = _config_from(body, engagement_id)
    try:
        run_id = await runner.start_run(engagement_id, cfg, workspace_id=x_workspace_id)
    except runner.ActiveRunExists as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except runner.RunStartError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"run_id": run_id, "engagement_id": engagement_id, "mode": cfg.mode}


@engagement_router.post("/{engagement_id}/stop_ai")
@audit_command("ai_runner.stop", source="ai_runner", actor="user")
async def stop_ai(engagement_id: str):
    """Stop whatever run is active for this engagement."""
    run = store.active_run_for(engagement_id)
    if run is None:
        raise HTTPException(status_code=404, detail="no active run for this engagement")
    return await runner.stop_run(run.id)


# ---------------------------------------------------------------------------
# Run control + monitoring
# ---------------------------------------------------------------------------
@router.post("/runs")
@audit_command("ai_runner.start", source="ai_runner", actor="user")
async def start(body: StartBody, engagement_id: str = Query(...),
                x_workspace_id: Optional[str] = Header(default=None)):
    """Start a run for ``engagement_id`` (same as the engagement run_ai verb)."""
    _require_engagement(engagement_id)
    cfg = _config_from(body, engagement_id)
    try:
        run_id = await runner.start_run(engagement_id, cfg, workspace_id=x_workspace_id)
    except runner.ActiveRunExists as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except runner.RunStartError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"run_id": run_id, "engagement_id": engagement_id, "mode": cfg.mode}


@router.get("/runs")
def list_runs(engagement_id: Optional[str] = None, status: Optional[str] = None):
    """List runs (newest first), optionally filtered by engagement and status."""
    return {"runs": store.list_runs(engagement_id=engagement_id, status=status)}


@router.get("/active")
def active():
    """Every currently in-flight run across all engagements."""
    return {"active": store.list_active()}


@router.get("/runs/{run_id}")
def run_detail(run_id: str):
    """Full detail of one run, including every proposed/executed step."""
    snap = store.load(run_id)
    if snap is None:
        raise HTTPException(status_code=404, detail=f"no such run {run_id}")
    return snap


@router.post("/runs/{run_id}/approve")
@audit_command(lambda p: "ai_runner.approve" if p.get("approved", True)
               else "ai_runner.reject", source="ai_runner", actor="user")
async def approve(run_id: str, body: ApproveBody):
    """Approve (run it) or reject the step a run is waiting on, then resume."""
    try:
        return await runner.approve_run(run_id, body.approved, body.note)
    except runner.RunStartError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/runs/{run_id}/resume")
@audit_command("ai_runner.resume", source="ai_runner", actor="user")
async def resume(run_id: str):
    """Resume a run paused by a critical finding."""
    try:
        return await runner.resume_run(run_id)
    except runner.RunStartError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@router.post("/runs/{run_id}/stop")
@audit_command("ai_runner.stop", source="ai_runner", actor="user")
async def stop(run_id: str):
    """Immediately stop a run; partial state is preserved with status=stopped."""
    try:
        return await runner.stop_run(run_id)
    except runner.RunStartError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@router.get("/runs/{run_id}/stream")
async def stream(run_id: str):
    """Server-sent events: live run state until it reaches a terminal status."""
    if store.load(run_id) is None:
        raise HTTPException(status_code=404, detail=f"no such run {run_id}")
    terminal = {"completed", "stopped", "failed"}

    async def _gen():
        last = None
        for _ in range(3600):  # ~1h hard ceiling on a single stream
            snap = store.load(run_id)
            if snap is None:
                break
            payload = {
                "id": snap.get("id"), "status": snap.get("status"),
                "budget_used": snap.get("budget_used"),
                "steps": len(snap.get("steps") or []),
                "stop_reason": snap.get("stop_reason"),
                "pending_approval": snap.get("pending_approval"),
                "last_step": (snap.get("steps") or [])[-1] if snap.get("steps") else None,
            }
            blob = json.dumps(payload, default=str)
            if blob != last:
                yield f"data: {blob}\n\n"
                last = blob
            if snap.get("status") in terminal:
                yield f"event: done\ndata: {blob}\n\n"
                break
            await asyncio.sleep(1.0)

    return StreamingResponse(_gen(), media_type="text/event-stream")
