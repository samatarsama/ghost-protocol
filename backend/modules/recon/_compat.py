"""Glue to the backend core (scope.py, jobs.py), with fallbacks.

The backend may be imported as ``backend.scope`` (cwd = recon_suite) or as
``scope`` (cwd = backend). Scope state lives in that module, so we must use the
same module object the app uses: an already-imported module wins over a fresh
import. Resolution happens on every call, so a backend that is imported after
us is still picked up.
"""
import asyncio
import importlib
import inspect
import sys
import uuid


class OutOfScope(PermissionError):
    """Target is not covered by the current engagement scope."""


def _backend_module(name, required_attrs):
    candidates = (f"backend.{name}", name)
    for mod_name in candidates:
        mod = sys.modules.get(mod_name)
        if mod is not None and all(hasattr(mod, a) for a in required_attrs):
            return mod
    for mod_name in candidates:
        try:
            mod = importlib.import_module(mod_name)
        except ImportError:
            continue
        if all(hasattr(mod, a) for a in required_attrs):
            return mod
    return None


def _scope_module():
    mod = _backend_module("scope", ("require_in_scope", "get_current_scope"))
    if mod is None:
        from . import scope_stub as mod
    return mod


def scope_backend_name():
    return _scope_module().__name__


def get_current_scope():
    return _scope_module().get_current_scope()


def require_in_scope(scope, **target):
    return _scope_module().require_in_scope(scope, **target)


def ensure_in_scope(*, host=None, port=None, url=None):
    """Raise OutOfScope unless the target is in the current scope.

    Any exception from the backend check counts as a violation (fail closed).
    Looked up through module globals so tests can patch require_in_scope /
    get_current_scope on this module.
    """
    target = {k: v for k, v in (("host", host), ("port", port), ("url", url)) if v is not None}
    label = ", ".join(f"{k}={v}" for k, v in target.items())
    try:
        result = require_in_scope(get_current_scope(), **target)
    except OutOfScope:
        raise
    except Exception as e:
        raise OutOfScope(str(e) or f"{label} is out of scope") from e
    if result is False:
        raise OutOfScope(f"{label} is out of scope")


def in_scope(*, host=None, port=None, url=None):
    try:
        ensure_in_scope(host=host, port=port, url=url)
    except OutOfScope:
        return False
    return True


# ---- jobs ----------------------------------------------------------------

_fallback_jobs = {}


def _fallback_submit(coro, *, name, kind):
    job_id = uuid.uuid4().hex[:12]
    job = {"id": job_id, "name": name, "kind": kind, "status": "running",
           "result": None, "error": None}
    _fallback_jobs[job_id] = job

    async def runner():
        try:
            job["result"] = await coro
            job["status"] = "done"
        except Exception as e:  # recorded on the job, never lost silently
            job["error"] = f"{e.__class__.__name__}: {e}"
            job["status"] = "failed"

    job["task"] = asyncio.get_running_loop().create_task(runner())
    return job_id


def fallback_job(job_id):
    job = _fallback_jobs.get(job_id)
    return None if job is None else {k: v for k, v in job.items() if k != "task"}


async def submit_job(coro, *, name, kind):
    """Submit to the backend job runner; returns the job id as a string."""
    mod = _backend_module("jobs", ("submit_job",))
    if mod is None:
        return _fallback_submit(coro, name=name, kind=kind)
    res = mod.submit_job(coro, name=name, kind=kind)
    if inspect.isawaitable(res):
        res = await res
    if isinstance(res, dict):
        res = res.get("job_id") or res.get("id")
    elif not isinstance(res, (str, int)):
        res = getattr(res, "job_id", None) or getattr(res, "id", res)
    return str(res)
