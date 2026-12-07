#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routes/assets.py - FastAPI router for the unified assets inventory.

app.py mounts this with (see README_platform.md):

    from routes.assets import router as assets_router
    app.include_router(assets_router)

Thin wrappers over modules.assets.store. The /import route runs the
cross-module sweep; /graph and /stats power the Assets tab's tree + counts.
"""

from __future__ import annotations

import os
import sys
from typing import Optional

from fastapi import APIRouter, HTTPException, Query

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.assets import store  # noqa: E402
from modules.assets.models import AssetCreate, AssetUpdate  # noqa: E402

router = APIRouter(prefix="/api/assets", tags=["assets"])


def _active_workspace_id() -> Optional[str]:
    try:
        from modules.workspaces import store as ws_store  # type: ignore
        return ws_store.current_workspace_id()
    except Exception:
        return None


@router.get("")
def list_assets(
    kind: Optional[str] = None,
    source: Optional[str] = None,
    workspace_id: Optional[str] = None,
    tag: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = Query(100, ge=1, le=100000),
):
    """List assets, filtered by kind/source/workspace/tag/free-text."""
    return store.list_assets(
        kind=kind, source=source, workspace_id=workspace_id,
        tag=tag, query=q, limit=limit,
    )


@router.get("/stats")
def asset_stats():
    """Counts by kind and by source."""
    return store.stats()


@router.get("/graph")
def asset_graph(root: Optional[str] = None):
    """Relationship graph (nodes/edges) from parent_id chains."""
    return store.graph(root=root)


@router.post("/import")
def import_assets(workspace_id: Optional[str] = None):
    """Sweep the other modules' persisted data into assets (idempotent).

    If no workspace_id is given, the currently active workspace (if any) is
    used to tag the swept assets.
    """
    ws = workspace_id or _active_workspace_id()
    summary = store.import_from_sources(workspace_id=ws)
    return {"workspace_id": ws, "summary": summary}


@router.get("/{asset_id}")
def get_asset(asset_id: str):
    """A single asset."""
    rec = store.get(asset_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"asset {asset_id} not found")
    return rec


@router.post("")
def create_asset(body: AssetCreate):
    """Manually add an asset. Returns the id and the stored (deduped) record."""
    data = body.model_dump()
    if not data.get("workspace_id"):
        data["workspace_id"] = _active_workspace_id()
    aid = store.add_asset(data)
    return {"id": aid, "asset": store.get(aid)}


@router.patch("/{asset_id}")
def update_asset(asset_id: str, body: AssetUpdate):
    """Update tags / notes / confidence / metadata."""
    rec = store.update(asset_id, **body.model_dump(exclude_unset=True))
    if rec is None:
        raise HTTPException(status_code=404, detail=f"asset {asset_id} not found")
    return rec
