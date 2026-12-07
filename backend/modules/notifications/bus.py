#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bus.py - in-process event bus for notifications.

``publish(notification_dict)`` does three things:

  1. Normalizes + persists the record via store.py.
  2. Appends it to an in-memory ring buffer (the last 200 events).
  3. Fans it out to every connected SSE client.

Other modules nudge the user by importing this one:

    from modules.notifications.bus import publish
    publish({"level": "critical", "title": "SQLi confirmed",
             "source": "sqli", "ref": {"kind": "finding", "id": fid}})

The SSE side is deliberately dependency-free: each subscriber is a
``queue.Queue`` the route layer drains. ``subscribe()`` returns a queue and an
unsubscribe callable; the route pushes an initial snapshot then yields what the
queue delivers. Convenience helpers (``finding_added``, ``job_completed``,
``scope_bypass_changed``, ``engagement_status_changed``) build well-shaped
records for the documented triggers -- modules call these rather than hand-roll
the dict.
"""

from __future__ import annotations

import queue
import threading
from collections import deque
from typing import Callable, Deque, Dict, List, Optional, Tuple

from . import store

_RING_MAX = 200

_lock = threading.RLock()
_ring: Deque[dict] = deque(maxlen=_RING_MAX)
_subscribers: List["queue.Queue"] = []


def publish(notification: dict) -> dict:
    """Persist, buffer and fan out one notification. Returns the stored record."""
    rec = store.normalize(notification)
    store.persist(rec)
    with _lock:
        _ring.append(rec)
        subs = list(_subscribers)
    for q in subs:
        try:
            q.put_nowait(rec)
        except Exception:
            # a full / dead subscriber queue must not block the publisher
            pass
    return rec


def recent(limit: int = 50) -> List[dict]:
    """Return the last ``limit`` events from the ring buffer (newest last)."""
    with _lock:
        items = list(_ring)
    return items[-limit:] if limit and limit > 0 else items


def subscribe() -> Tuple["queue.Queue", Callable[[], None]]:
    """Register an SSE client. Returns (queue, unsubscribe)."""
    q: "queue.Queue" = queue.Queue(maxsize=1000)
    with _lock:
        _subscribers.append(q)

    def _unsub() -> None:
        with _lock:
            try:
                _subscribers.remove(q)
            except ValueError:
                pass

    return q, _unsub


def subscriber_count() -> int:
    with _lock:
        return len(_subscribers)


def reset_for_tests() -> None:
    with _lock:
        _ring.clear()
        _subscribers.clear()


# --------------------------------------------------------------------------
# Convenience builders for the documented triggers.
# These do NOT auto-fire; modules call them where the event happens.
# --------------------------------------------------------------------------

def finding_added(finding: dict, *, workspace_id: Optional[str] = None) -> Optional[dict]:
    """Publish when a high/critical finding is added. No-op for lower severities."""
    sev = (finding.get("severity") or "info").lower()
    if sev not in ("high", "critical"):
        return None
    level = "critical" if sev == "critical" else "warn"
    return publish({
        "level": level,
        "title": f"{sev.upper()} finding: {finding.get('title', 'finding')}",
        "body": f"{finding.get('source', '?')} on {finding.get('target', '?')}",
        "source": finding.get("source", "system"),
        "ref": {"kind": "finding", "id": finding.get("id", "")},
        "workspace_id": workspace_id,
    })


def job_completed(job: dict, *, workspace_id: Optional[str] = None) -> dict:
    """Publish a summary when a scanner job completes."""
    status = (job.get("status") or "done").lower()
    level = "success" if status in ("done", "complete", "completed", "finished") else "warn"
    return publish({
        "level": level,
        "title": f"Job {status}: {job.get('kind', job.get('name', 'job'))}",
        "body": job.get("summary") or job.get("error") or "",
        "source": job.get("kind", "jobs"),
        "ref": {"kind": "job", "id": str(job.get("id", ""))},
        "workspace_id": workspace_id,
    })


def scope_bypass_changed(enabled: bool, *, reason: str = "",
                         workspace_id: Optional[str] = None) -> dict:
    """Publish when scope enforcement is bypassed or re-enabled."""
    return publish({
        "level": "warn" if enabled else "info",
        "title": "Scope bypass ENABLED" if enabled else "Scope re-enabled",
        "body": (f"All targets allowed. Reason: {reason}" if enabled
                 else "Scope enforcement is active again."),
        "source": "scope",
        "ref": {"kind": "scope", "id": "bypass"},
        "workspace_id": workspace_id,
    })


def engagement_status_changed(engagement: dict, *,
                              workspace_id: Optional[str] = None) -> dict:
    """Publish when an engagement changes status."""
    return publish({
        "level": "info",
        "title": f"Engagement {engagement.get('status', '?')}: {engagement.get('name', 'engagement')}",
        "body": engagement.get("note", ""),
        "source": "engagements",
        "ref": {"kind": "engagement", "id": str(engagement.get("id", ""))},
        "workspace_id": workspace_id,
    })
