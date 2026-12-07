#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routes/skills_api.py - read-only FastAPI router for the suite's skills manifest.

Named skills_api (not skills) to avoid colliding with any future skill module.

app.py mounts this with (see README_platform.md):

    from routes.skills_api import router as skills_router
    app.include_router(skills_router)
"""

from __future__ import annotations

import os
import sys

from fastapi import APIRouter, HTTPException

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.skills_manifest import registry  # noqa: E402

router = APIRouter(prefix="/api/skills", tags=["skills"])


@router.get("")
def list_skills():
    """List every capability the suite exposes, plus the set of kinds."""
    return {"skills": registry.list_skills(), "kinds": registry.kinds()}


@router.get("/by_kind/{kind}")
def by_kind(kind: str):
    """Capabilities of one kind (scanner, recon, reporting, platform, ...)."""
    return {"kind": kind, "skills": registry.list_skills(kind=kind)}


@router.get("/{skill_id}")
def get_skill(skill_id: str):
    """Detail for a single capability."""
    rec = registry.get_skill(skill_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"skill {skill_id} not found")
    return rec
