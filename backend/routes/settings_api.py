#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routes/settings_api.py - read-only FastAPI router for the suite's settings.

Named settings_api for symmetry with skills_api. Settings are env vars and are
READ-ONLY over the API: changing one needs a process restart.

app.py mounts this with (see README_platform.md):

    from routes.settings_api import router as settings_router
    app.include_router(settings_router)
"""

from __future__ import annotations

import os
import sys

from fastapi import APIRouter, HTTPException

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.settings import registry  # noqa: E402

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("")
def get_settings():
    """All settings grouped by category. Read-only (restart to change env vars)."""
    return {
        "categories": list(registry.CATEGORIES),
        "grouped": registry.grouped(),
        "read_only": True,
        "note": "Settings are environment variables; changing one requires a restart.",
    }


@router.get("/{key}")
def get_setting(key: str):
    """A single setting by env-var key."""
    rec = registry.get_setting(key)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"setting {key} not found")
    return rec
