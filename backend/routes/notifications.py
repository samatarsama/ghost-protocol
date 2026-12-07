#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routes/notifications.py - FastAPI router for notifications (incl. SSE stream).

app.py mounts this with (see README_platform.md):

    from routes.notifications import router as notifications_router
    app.include_router(notifications_router)

The /stream route is Server-Sent Events: on connect it replays the ring buffer
then yields every freshly published notification. A periodic ``: keepalive``
comment keeps proxies from dropping an idle connection.
"""

from __future__ import annotations

import json
import os
import queue
import sys
import time
from typing import List, Optional

from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.notifications import bus, store  # noqa: E402

router = APIRouter(prefix="/api/notifications", tags=["notifications"])


class NotificationCreate(BaseModel):
    """Body for POST /api/notifications (manual / MCP-driven nudge)."""

    model_config = {"extra": "ignore"}

    level: str = "info"
    title: str = ""
    body: str = ""
    source: str = "manual"
    ref: Optional[dict] = None
    workspace_id: Optional[str] = None


class MarkReadBody(BaseModel):
    model_config = {"extra": "ignore"}

    ids: Optional[List[str]] = None
    all: bool = False


@router.get("")
def list_notifications(
    unread: Optional[bool] = None,
    limit: int = Query(100, ge=1, le=1000),
    since: Optional[str] = None,
    workspace_id: Optional[str] = None,
):
    """List notifications, reverse-chronological. unread=true -> only unread."""
    items = store.list_notifications(
        unread=unread, since=since, workspace_id=workspace_id, limit=limit,
    )
    return {"notifications": items, "unread_count": store.unread_count(workspace_id=workspace_id)}


@router.get("/stream")
async def stream(request: Request):
    """SSE stream: replay the ring buffer, then live events."""
    q, unsub = bus.subscribe()

    def _event(rec: dict) -> str:
        return "data: " + json.dumps(rec, ensure_ascii=False) + "\n\n"

    async def _gen():
        try:
            # initial snapshot from the ring buffer
            for rec in bus.recent(50):
                yield _event(rec)
            yield ": connected\n\n"
            last_keepalive = time.time()
            while True:
                if await request.is_disconnected():
                    break
                try:
                    rec = q.get(timeout=1.0)
                    yield _event(rec)
                except queue.Empty:
                    now = time.time()
                    if now - last_keepalive >= 15:
                        last_keepalive = now
                        yield ": keepalive\n\n"
        finally:
            unsub()

    return StreamingResponse(
        _gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.post("")
def create_notification(body: NotificationCreate):
    """Publish a manual notification (useful for Codex via MCP)."""
    rec = bus.publish(body.model_dump())
    return rec


@router.post("/mark_read")
def mark_read(body: MarkReadBody):
    """Mark the given ids (or all) as read."""
    changed = store.mark_read(body.ids, all_=body.all)
    return {"changed": changed, "unread_count": store.unread_count()}


@router.delete("")
def clear(confirm: str = Query("")):
    """Clear all notifications. Requires ?confirm=yes."""
    if confirm != "yes":
        return {"cleared": 0, "detail": "pass ?confirm=yes to clear all notifications"}
    removed = store.clear_all()
    return {"cleared": removed}
