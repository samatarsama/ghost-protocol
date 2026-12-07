#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
notifications - an event bus + persistent store for user nudges.

Things the user should be nudged about (a high/critical finding, a finished
scan, a scope bypass toggle, an engagement status change) are published onto an
in-process bus. The bus persists each event, keeps a ring buffer of the last
200, and fans out to connected SSE clients.

Public surface:

    bus     publish, recent, subscribe, finding_added, job_completed,
            scope_bypass_changed, engagement_status_changed
    store   persist, list_notifications, mark_read, clear_all, unread_count

Other modules fire a nudge with:

    from modules.notifications.bus import publish
    publish({"level": "critical", "title": "...", "source": "...",
             "ref": {"kind": "finding", "id": "..."}})

The FastAPI router (including the SSE stream) lives in
backend/routes/notifications.py.
"""

from . import bus, store

__all__ = ["bus", "store"]
