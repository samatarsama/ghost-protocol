#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""routes/owasp.py - FastAPI router for the OWASP Top 10 hunter.

Exposes ``POST /api/owasp/scan``. app.py mounts extra routers defensively, so
this auto-mounts once app.py imports ``routes.owasp`` (see README_owasp.md for
the one mount snippet the coordinator must add to app.py).

The route validates scope up front (returning 403 on violation so the client
gets an immediate answer), then submits the long scan as a background job and
returns ``{"job_id": ...}`` matching the scanners route contract.
"""

from __future__ import annotations

import os
import sys
from typing import List, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

# Allow "import scope"/"import jobs"/"from modules..." regardless of CWD.
_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

import jobs as jobs_mod  # noqa: E402
import scope as scope_mod  # noqa: E402

from modules.owasp.orchestrator import run_owasp_scan, ALL_CATEGORIES  # noqa: E402

router = APIRouter(prefix="/api/owasp", tags=["owasp"])


class OwaspScanBody(BaseModel):
    model_config = {"extra": "ignore"}

    url: str
    categories: Optional[List[str]] = None
    timeout: int = 30
    a09_note: bool = True


def _err(status: int, error: str, detail) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": error, "detail": str(detail)})


@router.get("/categories")
def categories() -> dict:
    """The OWASP 2021 category catalog (id -> title) the frontend renders."""
    from modules.owasp.checks import CATEGORY_TITLES
    return {"categories": [{"id": c, "title": CATEGORY_TITLES[c]} for c in ALL_CATEGORIES]}


@router.post("/scan")
async def scan(body: OwaspScanBody):
    """Validate scope, then submit the OWASP scan as a background job."""
    try:
        scope_mod.require_in_scope(scope_mod.get_current_scope(), url=body.url)
    except scope_mod.ScopeViolation as exc:
        return _err(403, "out_of_scope", exc)

    job_id = jobs_mod.submit_job(
        run_owasp_scan(
            body.url,
            categories=body.categories,
            timeout=int(body.timeout or 30),
            a09_note=bool(body.a09_note),
        ),
        name=f"owasp {body.url}",
        kind="owasp.scan",
    )
    return {"job_id": job_id}
