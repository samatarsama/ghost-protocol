#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
routes/engagements.py - FastAPI router for the engagements ("Tasks") subsystem.

app.py mounts this with:

    from routes.engagements import router as engagements_router
    app.include_router(engagements_router)

Routes are thin: validate with a pydantic model, call modules.engagements,
shape the response. The only things this layer adds are

  * the workspace contract - an optional ``X-Workspace-Id`` header that
    stamps new engagements and filters lists (see _workspace / _load), and
  * resolution of linked job / finding ids to the real records held by
    backend/jobs.py and modules/reports, both imported defensively so this
    router still works if either is absent.
"""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Dict, List, Optional, Tuple

from fastapi import APIRouter, Depends, Header, HTTPException, Query

# Allow "from modules.engagements ..." whether app.py runs from backend/ or not.
_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from modules.engagements import progress as progress_mod  # noqa: E402
from modules.engagements import store  # noqa: E402
from modules.engagements.models import (  # noqa: E402
    AttachBody,
    Category,
    EngagementCreate,
    EngagementUpdate,
    GoalCreate,
    GoalUpdate,
    Status,
    StatusBody,
    CATEGORIES,
    STATUSES,
)

try:  # job registry (core, but keep the router importable without it)
    import jobs as jobs_mod  # type: ignore
except ImportError:  # pragma: no cover
    jobs_mod = None

try:  # findings store (owned by the reports module)
    from modules.reports import store as findings_store  # type: ignore
except ImportError:  # pragma: no cover
    findings_store = None

router = APIRouter(prefix="/api/engagements", tags=["engagements"])

_PROJ = os.path.dirname(_BACKEND)


# --------------------------------------------------------------------------
# Workspace contract
# --------------------------------------------------------------------------

_WS_RE = re.compile(r"^[A-Za-z0-9._:\-]{1,128}$")


def _clean_workspace(value: Optional[str]) -> Optional[str]:
    value = (value or "").strip()
    if not value or value.lower() == "none":   # "none" = workspace router's "nothing active"
        return None
    if not _WS_RE.match(value):
        raise HTTPException(status_code=400, detail="invalid workspace id")
    return value


def _workspace(x_workspace_id: Optional[str] = Header(default=None)) -> Optional[str]:
    """The caller's active workspace from ``X-Workspace-Id``, or None."""
    return _clean_workspace(x_workspace_id)


def _load(eid: str, ws: Optional[str]) -> dict:
    """Fetch an engagement or 404. An engagement that belongs to a different
    workspace than the caller's header is reported as not found; engagements
    with no workspace are reachable from anywhere."""
    rec = store.get(eid)
    if rec is None or (ws and rec.get("workspace_id") and rec["workspace_id"] != ws):
        raise HTTPException(status_code=404, detail=f"engagement {eid} not found")
    return rec


def _guard(fn, *args, **kwargs):
    """Run a store call, mapping its exceptions to HTTP errors."""
    try:
        return fn(*args, **kwargs)
    except store.NotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except store.InvalidTransition as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# --------------------------------------------------------------------------
# Resolving linked jobs / findings to real records
# --------------------------------------------------------------------------

_job_log_cache: Tuple[Optional[Tuple[int, int]], Dict[str, dict]] = (None, {})


def _job_log() -> Dict[str, dict]:
    """Finished jobs from reports/jobs.jsonl, minus their (possibly huge) results.

    The live registry in jobs.py is in-memory only, so after a restart this
    log is the only place a linked job can still be resolved from.
    """
    global _job_log_cache
    path = getattr(jobs_mod, "JOBS_LOG", None) if jobs_mod else None
    if not path:
        return {}
    try:
        st = os.stat(path)
    except OSError:
        return {}
    sig = (st.st_size, st.st_mtime_ns)
    if _job_log_cache[0] == sig:
        return _job_log_cache[1]
    index: Dict[str, dict] = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and rec.get("id"):
                    index[rec["id"]] = {k: rec.get(k) for k in
                                        ("id", "name", "kind", "status", "started_at", "finished_at")}
    except OSError:
        return {}
    _job_log_cache = (sig, index)
    return index


def _resolve_job(job_id: str) -> Optional[dict]:
    if jobs_mod is None:
        return None
    job = jobs_mod.get_job(job_id)
    if job is not None:
        return job.summary()
    return _job_log().get(job_id)


def _resolve_finding(finding_id: str) -> Optional[dict]:
    if findings_store is None:
        return None
    try:
        return findings_store.get_finding(finding_id)
    except Exception:  # noqa: BLE001 - another module's store must not break ours
        return None


def _lookups(engagement: dict) -> Tuple[Dict[str, dict], Dict[str, dict]]:
    """({job_id: record}, {finding_id: record}) for everything that resolves."""
    jobs: Dict[str, dict] = {}
    findings: Dict[str, dict] = {}
    for goal in engagement.get("goals") or []:
        for jid in goal.get("linked_job_ids") or []:
            if jid not in jobs:
                rec = _resolve_job(jid)
                if rec:
                    jobs[jid] = rec
        for fid in goal.get("linked_finding_ids") or []:
            if fid not in findings:
                rec = _resolve_finding(fid)
                if rec:
                    findings[fid] = rec
    return jobs, findings


def _with_progress(engagement: dict) -> dict:
    jobs, findings = _lookups(engagement)
    out = dict(engagement)
    out["progress"] = progress_mod.compute_progress(engagement, jobs=jobs, findings=findings)
    return out


def _detail(engagement: dict) -> dict:
    """Engagement + progress + linked jobs/findings resolved to real records."""
    jobs, findings = _lookups(engagement)
    out = dict(engagement)
    out["progress"] = progress_mod.compute_progress(engagement, jobs=jobs, findings=findings)

    linked_jobs: Dict[str, dict] = {}
    linked_findings: Dict[str, dict] = {}
    for goal in engagement.get("goals") or []:
        stamps = goal.get("linked_at") or {}
        for ids, lookup, bucket in (
            (goal.get("linked_job_ids") or [], jobs, linked_jobs),
            (goal.get("linked_finding_ids") or [], findings, linked_findings),
        ):
            for rid in ids:
                entry = bucket.get(rid)
                if entry is None:
                    rec = lookup.get(rid)
                    entry = dict(rec) if rec else {"id": rid}
                    entry["resolved"] = rec is not None
                    entry["goal_ids"] = []
                    entry["linked_at"] = stamps.get(rid)
                    bucket[rid] = entry
                entry["goal_ids"].append(goal.get("id"))
    out["linked_jobs"] = [*linked_jobs.values()]
    out["linked_findings"] = [*linked_findings.values()]
    out["scope"] = _scope_info(engagement.get("scope_ref"))
    return out


# --------------------------------------------------------------------------
# Scope files
# --------------------------------------------------------------------------

def _scope_dir() -> str:
    """Directory scope files are served from. scope_ref never escapes it."""
    explicit = os.environ.get("RECON_SCOPE_DIR")
    if explicit:
        return os.path.abspath(explicit)
    current = os.environ.get("RECON_SCOPE_PATH")
    if current:
        return os.path.dirname(os.path.abspath(current))
    return os.path.join(_PROJ, "scope")


def _resolve_scope_ref(ref: Optional[str]) -> str:
    """Turn a scope_ref into a real path inside the scope dir, or raise ValueError.

    Relative refs resolve against the scope dir ("nrk.json", "scope/nrk.json"
    and an absolute path into the dir all work). Anything that lands outside
    the dir after symlink resolution, or is not a .json file, is refused -
    this endpoint must not become a way to read arbitrary files.
    """
    ref = (ref or "").strip()
    if not ref:
        raise ValueError("engagement has no scope_ref")
    base = os.path.realpath(_scope_dir())
    if os.path.isabs(ref):
        candidates = [ref]
    else:
        candidates = [os.path.join(base, ref)]
        if ref.replace("\\", "/").startswith("scope/"):
            candidates.append(os.path.join(base, ref.replace("\\", "/")[len("scope/"):]))
    for cand in candidates:
        real = os.path.realpath(cand)
        if os.path.commonpath([base, real]) == base and real != base and os.path.isfile(real):
            if not real.lower().endswith(".json"):
                raise ValueError("scope_ref must point to a .json file")
            return real
    real = os.path.realpath(candidates[0])
    if os.path.commonpath([base, real]) != base:
        raise ValueError("scope_ref must be inside the scope directory")
    raise FileNotFoundError(f"scope file not found: {ref}")


def _scope_info(ref: Optional[str]) -> Optional[dict]:
    if not ref:
        return None
    try:
        path = _resolve_scope_ref(ref)
    except FileNotFoundError:
        return {"ref": ref, "exists": False, "error": "file not found"}
    except ValueError as exc:
        return {"ref": ref, "exists": False, "error": str(exc)}
    return {"ref": ref, "exists": True, "name": os.path.basename(path)}


def _read_scope_file(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or not any(
        isinstance(data.get(k), list) for k in ("hosts", "ports", "url_prefixes")
    ):
        # Loading a file with none of these would silently install an empty
        # (deny-everything) scope, which looks like a bug to the operator.
        raise ValueError("not a scope file: expected hosts / ports / url_prefixes lists")
    return data


# --------------------------------------------------------------------------
# Collection routes
# --------------------------------------------------------------------------

@router.post("", status_code=201)
def create_engagement(body: EngagementCreate, ws: Optional[str] = Depends(_workspace)):
    """Create an engagement (starts as a draft). Goals may be supplied inline."""
    data = body.model_dump()
    data["workspace_id"] = _clean_workspace(body.workspace_id) or ws
    eid = _guard(store.add_engagement, data)
    return _detail(store.get(eid))


@router.get("")
def list_engagements(
    status: Optional[Status] = None,
    category: Optional[Category] = None,
    workspace_id: Optional[str] = None,
    archived: bool = False,
    ws: Optional[str] = Depends(_workspace),
):
    """List engagements with computed progress, most active first.

    Archived engagements are hidden unless ``archived=true`` (which returns
    only archived ones). ``workspace_id`` overrides the X-Workspace-Id header.
    """
    rows = store.list(
        status=status,
        category=category,
        workspace_id=_clean_workspace(workspace_id) or ws,
        archived=archived,
    )
    out = [_with_progress(r) for r in rows]
    out.sort(key=lambda r: (r["progress"]["activity"], r["progress"]["last_activity"] or ""),
             reverse=True)
    return out


@router.get("/stats")
def get_stats(ws: Optional[str] = Depends(_workspace)):
    """Counts by status and category, the running engagements, and overdue ones."""
    rows = store.list(workspace_id=ws) + store.list(workspace_id=ws, archived=True)
    by_status = {s: 0 for s in STATUSES}
    by_category = {c: 0 for c in CATEGORIES}
    active: List[dict] = []
    overdue: List[dict] = []
    for rec in rows:
        by_status[rec.get("status", "draft")] = by_status.get(rec.get("status", "draft"), 0) + 1
        if rec.get("status") == "archived":
            continue  # archived work stays out of the category and active counts
        by_category[rec.get("category", "general")] = by_category.get(rec.get("category", "general"), 0) + 1
        prog = _with_progress(rec)["progress"]
        brief = {
            "id": rec["id"], "name": rec.get("name"), "category": rec.get("category"),
            "status": rec.get("status"), "end_date": rec.get("end_date"),
            "progress": {k: prog[k] for k in ("fraction", "percent", "done", "total", "label",
                                              "activity", "last_activity")},
        }
        if rec.get("status") == "running":
            active.append(brief)
        if prog["overdue"]:
            overdue.append(brief)
    active.sort(key=lambda r: (r["progress"]["activity"], r["progress"]["last_activity"] or ""),
                reverse=True)
    overdue.sort(key=lambda r: r.get("end_date") or "")
    return {
        "total": len(rows),
        "by_status": by_status,
        "by_category": by_category,
        "active": active,
        "active_count": len(active),
        "overdue": overdue,
        "overdue_count": len(overdue),
    }


@router.get("/scope_files")
def list_scope_files():
    """The .json files in the scope directory, for the new-engagement picker."""
    base = _scope_dir()
    files = []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    for name in names:
        path = os.path.join(base, name)
        if not name.lower().endswith(".json") or not os.path.isfile(path):
            continue
        entry = {"ref": name, "name": name}
        try:
            data = _read_scope_file(path)
            entry.update({
                "valid": True,
                "owner": data.get("owner", ""),
                "hosts": len(data.get("hosts") or []),
                "url_prefixes": len(data.get("url_prefixes") or []),
            })
        except (OSError, ValueError):
            entry["valid"] = False
        files.append(entry)
    return {"dir": base, "files": files}


# --------------------------------------------------------------------------
# Single engagement
# --------------------------------------------------------------------------

@router.get("/{engagement_id}")
def get_engagement(engagement_id: str, ws: Optional[str] = Depends(_workspace)):
    """Full detail: progress, plus linked jobs and findings as real records."""
    return _detail(_load(engagement_id, ws))


@router.patch("/{engagement_id}")
def patch_engagement(engagement_id: str, body: EngagementUpdate,
                     ws: Optional[str] = Depends(_workspace)):
    """Update name, description, category, assignees, notes, tags, dates, scope_ref."""
    _load(engagement_id, ws)
    fields = body.model_dump(exclude_unset=True)
    for required in ("name", "category"):
        if required in fields and fields[required] is None:
            raise HTTPException(status_code=422, detail=f"{required} cannot be null")
    for key, empty in (("description", ""), ("notes", ""), ("assignees", []), ("tags", [])):
        if key in fields and fields[key] is None:
            fields[key] = empty
    if fields:
        _guard(store.update, engagement_id, **fields)
    return _detail(store.get(engagement_id))


@router.post("/{engagement_id}/status")
def post_status(engagement_id: str, body: StatusBody, ws: Optional[str] = Depends(_workspace)):
    """Change status. 409 if the transition is not allowed from the current one."""
    _load(engagement_id, ws)
    _guard(store.set_status, engagement_id, body.status)
    return _detail(store.get(engagement_id))


@router.post("/{engagement_id}/load_scope")
def load_scope(engagement_id: str, ws: Optional[str] = Depends(_workspace)):
    """Make the engagement's scope file the suite's current scope.

    Reads scope_ref and hands it to the scope module exactly as if it had been
    POSTed to /api/scope (so it is also saved as the current scope on disk).
    """
    rec = _load(engagement_id, ws)
    try:
        path = _resolve_scope_ref(rec.get("scope_ref"))
        data = _read_scope_file(path)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except (ValueError, OSError) as exc:  # includes json.JSONDecodeError
        raise HTTPException(status_code=400, detail=f"cannot load scope: {exc}")

    try:
        from routes import scope as scope_routes
    except ImportError:
        raise HTTPException(status_code=503, detail="scope module not loaded")
    body = scope_routes.ScopeBody(**{k: data[k] for k in scope_routes.ScopeBody.model_fields
                                     if k in data})
    state = scope_routes.post_scope(body)
    state.update({"engagement_id": engagement_id, "scope_ref": rec.get("scope_ref"),
                  "loaded_from": path})
    return state


# --------------------------------------------------------------------------
# Goals
# --------------------------------------------------------------------------

@router.post("/{engagement_id}/goals", status_code=201)
def post_goal(engagement_id: str, body: GoalCreate, ws: Optional[str] = Depends(_workspace)):
    """Add a goal. Returns the goal and the engagement's new progress."""
    _load(engagement_id, ws)
    goal = _guard(store.add_goal, engagement_id, body.model_dump())
    return {"goal": goal, "engagement": _detail(store.get(engagement_id))}


@router.patch("/{engagement_id}/goals/{goal_id}")
def patch_goal(engagement_id: str, goal_id: str, body: GoalUpdate,
               ws: Optional[str] = Depends(_workspace)):
    """Update a goal: done, title, required_count, note, target, kind, tool."""
    _load(engagement_id, ws)
    fields = body.model_dump(exclude_unset=True)
    for key in ("title", "kind", "done"):
        if key in fields and fields[key] is None:
            raise HTTPException(status_code=422, detail=f"{key} cannot be null")
    for key in ("target", "tool", "note"):
        if key in fields and fields[key] is None:
            fields[key] = ""
    if "title" in fields:
        fields["title"] = fields["title"].strip()
        if not fields["title"]:
            raise HTTPException(status_code=422, detail="title must not be blank")
    goal = _guard(store.update_goal, engagement_id, goal_id, **fields)
    return {"goal": goal, "engagement": _detail(store.get(engagement_id))}


def _link(engagement_id: str, goal_id: str, body: AttachBody, ws: Optional[str], attach: bool):
    _load(engagement_id, ws)
    job_id = (body.job_id or "").strip()
    finding_id = (body.finding_id or "").strip()
    if not job_id and not finding_id:
        raise HTTPException(status_code=422, detail="provide job_id or finding_id")
    goal = None
    if job_id:
        goal = _guard(store.attach_job if attach else store.detach_job,
                      engagement_id, goal_id, job_id)
    if finding_id:
        goal = _guard(store.attach_finding if attach else store.detach_finding,
                      engagement_id, goal_id, finding_id)
    return {"goal": goal, "engagement": _detail(store.get(engagement_id))}


@router.post("/{engagement_id}/goals/{goal_id}/attach")
def attach(engagement_id: str, goal_id: str, body: AttachBody,
           ws: Optional[str] = Depends(_workspace)):
    """Count a job and/or a finding toward a goal. Idempotent.

    Ids are stored as given and resolved when the engagement is read, so a job
    that has not been logged yet (or a finding from a module that is not
    loaded) can still be attached; it shows up with ``resolved: false``.
    """
    return _link(engagement_id, goal_id, body, ws, True)


@router.post("/{engagement_id}/goals/{goal_id}/detach")
def detach(engagement_id: str, goal_id: str, body: AttachBody,
           ws: Optional[str] = Depends(_workspace)):
    """Remove a linked job and/or finding from a goal."""
    return _link(engagement_id, goal_id, body, ws, False)


@router.delete("/{engagement_id}/goals/{goal_id}")
def delete_goal(engagement_id: str, goal_id: str, ws: Optional[str] = Depends(_workspace)):
    """Remove a goal from an engagement."""
    _load(engagement_id, ws)
    _guard(store.remove_goal, engagement_id, goal_id)
    return {"deleted": goal_id, "engagement": _detail(store.get(engagement_id))}
