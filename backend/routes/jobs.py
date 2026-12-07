"""Job status / control endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException

import jobs as jobs_mod

router = APIRouter(prefix="/api/jobs", tags=["jobs"])

_STATUS_MAP = {
    "pending": "queued",
    "running": "running",
    "completed": "done",
    "failed": "error",
    "cancelled": "error",
}


def _target_from_name(name: str) -> str:
    """Our job names are 'kind target' (e.g. 'sqli http://...'); pull the target."""
    if not name:
        return ""
    parts = name.split(None, 1)
    return parts[1] if len(parts) == 2 else ""


def _progress(status: str) -> int:
    if status in ("pending",):
        return 0
    if status == "running":
        return 50
    return 100


@router.get("")
def list_all() -> list:
    """Frontend-shaped list: [{id, type, target, status, progress, created}]."""
    out = []
    for s in jobs_mod.list_jobs():
        raw_status = s.get("status", "pending")
        out.append({
            "id": s.get("id"),
            "type": s.get("kind"),
            "target": _target_from_name(s.get("name", "")),
            "status": _STATUS_MAP.get(raw_status, raw_status),
            "progress": _progress(raw_status),
            "created": s.get("started_at"),
            # keep the raw fields too, for any consumer that wants them
            "name": s.get("name"),
            "kind": s.get("kind"),
        })
    return out


@router.get("/{job_id}")
def get_detail(job_id: str) -> dict:
    job = jobs_mod.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job not found")
    return job.detail()


@router.post("/{job_id}/cancel")
async def cancel(job_id: str) -> dict:
    job = jobs_mod.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job not found")
    cancelled = await jobs_mod.cancel_job(job_id)
    return {"id": job_id, "cancel_requested": cancelled, "status": job.status}
