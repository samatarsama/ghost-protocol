#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
progress.py - compute an engagement's progress from its goals, jobs, findings.

Rules, per goal:

  * ticked (``done``)                         -> fraction 1.0
  * has ``required_count`` (a count goal)     -> min(count / required_count, 1.0)
        kind == "finding_count"   count = attached findings
        kind in ("recon", "scan") count = attached jobs
        anything else             count = attached jobs + findings
    A count goal that reaches its target counts as done without being ticked.
  * otherwise                                 -> 0.0 (attachments are evidence,
                                                 not completion)

The engagement fraction is the mean of the goal fractions, so a half-filled
count goal contributes half a goal. ``done``/``total`` are whole goals, which
is what the "3/5" label shows.

"activity" is how many distinct linked jobs + findings were touched in the
last 24 hours - attached within the window, or (when the record can be
resolved) started/finished/last seen within it. It is what the list sorts
active engagements by.

This module is pure: it does no I/O itself. Callers pass ``jobs`` and
``findings`` lookups ({id: record}) if they have resolved the linked records;
without them only the attach timestamps are used.
"""

from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from typing import Dict, Iterable, List, Mapping, Optional

from .models import parse_date

ACTIVITY_WINDOW = timedelta(hours=24)


def _to_dt(value) -> Optional[datetime]:
    """Coerce an epoch number or ISO string to an aware UTC datetime."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _latest(values: Iterable) -> Optional[datetime]:
    stamps = [d for d in (_to_dt(v) for v in values) if d is not None]
    return max(stamps) if stamps else None


def goal_count(goal: Mapping) -> int:
    """How many linked records count toward a count goal."""
    jobs = len(goal.get("linked_job_ids") or [])
    findings = len(goal.get("linked_finding_ids") or [])
    kind = goal.get("kind", "manual")
    if kind == "finding_count":
        return findings
    if kind in ("recon", "scan"):
        return jobs
    return jobs + findings


def goal_progress(goal: Mapping) -> dict:
    """Progress of a single goal: {id, done, fraction, count, required_count}."""
    required = goal.get("required_count")
    count = goal_count(goal)
    if goal.get("done"):
        fraction = 1.0
    elif required:
        fraction = min(count / float(required), 1.0)
    else:
        fraction = 0.0
    return {
        "id": goal.get("id"),
        "done": fraction >= 1.0,
        "fraction": round(fraction, 4),
        "count": count,
        "required_count": required,
    }


def _touch_times(
    engagement: Mapping,
    jobs: Optional[Mapping[str, Mapping]],
    findings: Optional[Mapping[str, Mapping]],
) -> Dict[str, datetime]:
    """Latest known touch time for every linked job/finding, keyed 'job:<id>' etc."""
    out: Dict[str, datetime] = {}
    for goal in engagement.get("goals") or []:
        stamps = goal.get("linked_at") or {}
        for prefix, ids, lookup, fields in (
            ("job", goal.get("linked_job_ids") or [], jobs, ("started_at", "finished_at")),
            ("finding", goal.get("linked_finding_ids") or [], findings,
             ("last_seen", "first_seen", "detected_at")),
        ):
            for rid in ids:
                candidates: List = [stamps.get(rid)]
                rec = lookup.get(rid) if lookup else None
                if rec:
                    candidates.extend(rec.get(f) for f in fields)
                latest = _latest(candidates)
                key = f"{prefix}:{rid}"
                if latest and (key not in out or latest > out[key]):
                    out[key] = latest
    return out


def is_overdue(engagement: Mapping, today: Optional[date] = None) -> bool:
    """True when end_date has passed and the engagement is still live."""
    if engagement.get("status") in ("completed", "archived"):
        return False
    end = engagement.get("end_date")
    if not end:
        return False
    try:
        end_day = parse_date(end)
    except ValueError:
        return False
    return end_day < (today or datetime.now(timezone.utc).date())


def compute_progress(
    engagement: Mapping,
    *,
    jobs: Optional[Mapping[str, Mapping]] = None,
    findings: Optional[Mapping[str, Mapping]] = None,
    now: Optional[datetime] = None,
) -> dict:
    """Return the progress summary for an engagement.

    {fraction: 0..1, percent: 0..100, done: N, total: M, label: "N/M",
     by_goal: [{id, done, fraction, count, required_count}],
     activity: <linked jobs+findings touched in the last 24h>,
     last_activity: <ISO time of the newest touch or of the last edit>,
     overdue: bool}
    """
    now = now or datetime.now(timezone.utc)
    by_goal = [goal_progress(g) for g in engagement.get("goals") or []]
    total = len(by_goal)
    done = sum(1 for g in by_goal if g["done"])
    fraction = (sum(g["fraction"] for g in by_goal) / total) if total else 0.0

    touches = _touch_times(engagement, jobs, findings)
    cutoff = now - ACTIVITY_WINDOW
    activity = sum(1 for t in touches.values() if t >= cutoff)
    last = _latest(list(touches.values()) + [engagement.get("updated_at")])

    return {
        "fraction": round(fraction, 4),
        "percent": int(round(fraction * 100)),
        "done": done,
        "total": total,
        "label": f"{done}/{total}",
        "by_goal": by_goal,
        "activity": activity,
        "last_activity": last.strftime("%Y-%m-%dT%H:%M:%SZ") if last else None,
        "overdue": is_overdue(engagement, now.date()),
    }
