"""In-memory background job registry backed by asyncio Tasks.

Jobs wrap a coroutine. Status transitions: pending -> running -> completed|failed
(or cancelled). Completed/failed/cancelled jobs are appended to a JSONL log.
"""
from __future__ import annotations

import asyncio
import json
import os
import time
import traceback
import uuid
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional

import os as _os
_HERE = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
REPORTS_DIR = _os.environ.get("RECON_REPORTS_DIR") or _os.path.join(_HERE, "reports")
JOBS_LOG = os.path.join(REPORTS_DIR, "jobs.jsonl")


@dataclass
class Job:
    id: str
    name: str
    kind: str
    status: str = "pending"  # pending | running | completed | failed | cancelled
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    result: Any = None
    error: Optional[str] = None
    task: Optional[asyncio.Task] = field(default=None, repr=False)

    def summary(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "kind": self.kind,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    def detail(self) -> dict:
        d = self.summary()
        d["result"] = self.result if self._json_safe(self.result) else repr(self.result)
        d["error"] = self.error
        return d

    @staticmethod
    def _json_safe(value: Any) -> bool:
        try:
            json.dumps(value)
            return True
        except (TypeError, ValueError):
            return False


_jobs: Dict[str, Job] = {}
_lock = asyncio.Lock()


def _append_log(job: Job) -> None:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    entry = job.detail()
    try:
        with open(JOBS_LOG, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except OSError:
        pass


def submit_job(coro: Awaitable[Any], *, name: str, kind: str) -> str:
    """Submit a coroutine to run in the background. Returns the job id."""
    job_id = uuid.uuid4().hex
    job = Job(id=job_id, name=name, kind=kind)
    _jobs[job_id] = job

    async def _runner() -> None:
        job.status = "running"
        job.started_at = time.time()
        try:
            job.result = await coro
            job.status = "completed"
        except asyncio.CancelledError:
            job.status = "cancelled"
            job.finished_at = time.time()
            _append_log(job)
            raise
        except Exception as exc:  # noqa: BLE001
            job.status = "failed"
            job.error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
        finally:
            if job.status != "cancelled":
                job.finished_at = time.time()
                _append_log(job)

    job.task = asyncio.ensure_future(_runner())
    return job_id


def get_job(job_id: str) -> Optional[Job]:
    return _jobs.get(job_id)


def list_jobs() -> List[dict]:
    return [job.summary() for job in _jobs.values()]


async def cancel_job(job_id: str) -> bool:
    """Cancel an in-flight job. Returns True if a cancel was requested."""
    job = _jobs.get(job_id)
    if job is None or job.task is None:
        return False
    if job.task.done():
        return False
    job.task.cancel()
    return True
