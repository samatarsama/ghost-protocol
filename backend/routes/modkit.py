#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""routes/modkit.py -- FastAPI router for the detection module framework.

Exposes ``/api/modkit/*``. The suite is a **detection-only** framework: the
registry refuses any module declared with a forbidden kind (exploit, payload,
post_exploitation, credential_bruteforce, weaponized), so those modules can
never be listed or run here. For weaponization use Metasploit in your own
terminal, outside this suite.

app.py mounts extra routers defensively, so this auto-mounts once app.py imports
``routes.modkit`` (see README_modkit.md for the one mount snippet).
"""
from __future__ import annotations

import os
import sys
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.modkit import registry, runner  # noqa: E402

try:
    from modules.audit import audit_command  # type: ignore  # noqa: E402
except Exception:  # noqa: BLE001
    def audit_command(*_a, **_k):  # type: ignore
        def _wrap(fn):
            return fn
        return _wrap


router = APIRouter(prefix="/api/modkit", tags=["modkit"])


def _err(status: int, error: str, detail: Any) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": error, "detail": str(detail)})


class RunBody(BaseModel):
    model_config = {"extra": "ignore"}

    module_id: str
    options: Dict[str, Any] = {}
    push_to_reports: bool = True


class BatchBody(BaseModel):
    model_config = {"extra": "ignore"}

    module_ids: List[str]
    options: Dict[str, Any] = {}
    push_to_reports: bool = True


@router.get("/modules")
def list_modules(kind: Optional[str] = None, q: Optional[str] = None) -> dict:
    """List META of all registered modules (optionally filtered)."""
    registry.ensure_discovered()
    metas = registry.list_modules(kind=kind, q=q)
    return {"modules": [m.to_dict() for m in metas], "count": len(metas)}


@router.get("/modules/{module_id:path}")
def get_module(module_id: str):
    """Detail for one module, including its options schema."""
    registry.ensure_discovered()
    try:
        cls = registry.get_module(module_id)
    except KeyError as exc:
        return _err(404, "not_found", exc)
    return cls.META.to_dict()


@router.post("/run")
@audit_command("modkit.run", source="modkit")
async def run(body: RunBody):
    """Run one module and return the ModuleResult envelope."""
    registry.ensure_discovered()
    result = await runner.run_module(
        body.module_id, body.options, push_to_reports=body.push_to_reports
    )
    status = (result.get("result") or {}).get("status")
    if status == "error":
        # Still 200: the envelope carries the structured error for the UI.
        return result
    return result


@router.post("/batch_run")
@audit_command("modkit.batch_run", source="modkit")
async def batch_run(body: BatchBody):
    """Run several modules against the same target (quick audit)."""
    registry.ensure_discovered()
    results = await runner.run_module_batch(body.module_ids, body.options)
    return {"results": results, "count": len(results)}


@router.get("/runs")
def runs(module_id: Optional[str] = None, limit: int = 50) -> dict:
    """History of runs (most recent first)."""
    return {"runs": runner.list_runs(module_id=module_id, limit=limit)}


@router.get("/runs/{run_id}")
def run_detail(run_id: str):
    rec = runner.get_run(run_id)
    if rec is None:
        return _err(404, "not_found", f"no run {run_id!r}")
    return rec
