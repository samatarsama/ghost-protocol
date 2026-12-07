#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routes/workspaces.py - FastAPI router for workspaces.

app.py mounts this with (add the block documented in README_platform.md):

    from routes.workspaces import router as workspaces_router
    app.include_router(workspaces_router)

Every workspace response carries an ``X-Workspace-Id`` header naming the
currently active workspace (or "none"). Routes are thin wrappers over
modules.workspaces.store.
"""

from __future__ import annotations

import os
import sys
from typing import Optional

from fastapi import APIRouter, HTTPException, Response

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.workspaces import store  # noqa: E402
from modules.workspaces.models import WorkspaceCreate, WorkspaceUpdate  # noqa: E402

router = APIRouter(prefix="/api/workspaces", tags=["workspaces"])


def _stamp(response: Response) -> None:
    """Add X-Workspace-Id to a response (active workspace id, or 'none')."""
    response.headers["X-Workspace-Id"] = store.current_workspace_id() or "none"


def _counts(ws_id: str) -> dict:
    """Best-effort counts for a workspace (findings, assets, engagements).

    Each source is optional: a module that isn't loaded contributes 0 rather
    than erroring, so this works whether or not the sibling agents landed.
    """
    counts = {"findings": 0, "assets": 0, "engagements": 0}
    # assets scoped to this workspace
    try:
        from modules.assets import store as assets_store  # type: ignore
        counts["assets"] = len(assets_store.list_assets(workspace_id=ws_id, limit=100000))
    except Exception:
        pass
    # findings: the reports store isn't workspace-aware, so report the total
    try:
        from modules.reports import store as reports_store  # type: ignore
        counts["findings"] = len(reports_store.list_findings())
    except Exception:
        pass
    # engagements (owned by another agent) -- count ones bound to this workspace
    try:
        from modules.engagements import store as eng_store  # type: ignore
        rows = eng_store.list_engagements()  # type: ignore[attr-defined]
        counts["engagements"] = sum(
            1 for e in rows if e.get("workspace_id") == ws_id
        )
    except Exception:
        pass
    return counts


@router.get("")
def list_workspaces(response: Response, include_deleted: bool = False,
                    tag: Optional[str] = None):
    """List workspaces (soft-deleted hidden unless include_deleted=true)."""
    _stamp(response)
    return store.list_workspaces(include_deleted=include_deleted, tag=tag)


@router.get("/current")
def get_current(response: Response):
    """Return the currently active workspace, or null."""
    _stamp(response)
    return store.get_current_workspace()


@router.post("")
def create_workspace(body: WorkspaceCreate, response: Response):
    """Create a workspace."""
    _stamp(response)
    rec = store.create_workspace(body.model_dump())
    return rec


@router.get("/{ws_id}")
def get_workspace(ws_id: str, response: Response):
    """Workspace detail with best-effort member counts."""
    _stamp(response)
    rec = store.get_workspace(ws_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"workspace {ws_id} not found")
    rec["counts"] = _counts(ws_id)
    return rec


@router.patch("/{ws_id}")
def update_workspace(ws_id: str, body: WorkspaceUpdate, response: Response):
    """Update fields on a workspace."""
    _stamp(response)
    rec = store.update_workspace(ws_id, body.model_dump(exclude_unset=True))
    if rec is None:
        raise HTTPException(status_code=404, detail=f"workspace {ws_id} not found")
    return rec


@router.post("/{ws_id}/activate")
def activate_workspace(ws_id: str, response: Response):
    """Make this the current workspace and load its active_scope_ref, if set."""
    try:
        rec = store.set_current_workspace(ws_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"workspace {ws_id} not found")
    _stamp(response)
    loaded_scope = None
    scope_ref = rec.get("active_scope_ref") if rec else None
    if scope_ref:
        # Load the workspace's scope via the scope module, mirroring startup.
        try:
            import scope as scope_mod  # type: ignore
            if os.path.exists(scope_ref):
                sc = scope_mod.load_scope(scope_ref)
                scope_mod.set_current_scope(sc)
                loaded_scope = {"owner": sc.owner, "path": scope_ref}
        except Exception as exc:  # noqa: BLE001
            loaded_scope = {"error": str(exc), "path": scope_ref}
    return {"activated": rec, "scope_loaded": loaded_scope}


@router.post("/deactivate")
def deactivate_workspace(response: Response):
    """Clear the current workspace (no workspace active)."""
    store.set_current_workspace(None)
    _stamp(response)
    return {"activated": None}


@router.delete("/{ws_id}")
def delete_workspace(ws_id: str, response: Response):
    """Soft-delete a workspace (hidden from the default list)."""
    _stamp(response)
    ok = store.delete_workspace(ws_id)
    if not ok:
        raise HTTPException(status_code=404, detail=f"workspace {ws_id} not found")
    return {"deleted": ws_id}
