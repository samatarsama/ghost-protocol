#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""runner.py -- the autonomous loop, budget enforcement, and state machine.

The runner is the part that *acts*. It never trusts the LLM: every proposed step
is validated against the whitelist (tools_catalog), scope is enforced before any
target-bound tool, budgets are checked each iteration, and destructive tools stop
for a human unless the mode explicitly permits them. The LLM's reply is parsed as
a structured proposal and dispatched through the suite's own HTTP API -- it is
never eval'd or shell'd (invariant #7).

Hard invariants baked in here (not AI-configurable):

* Scope is enforced before every target-bound tool (invariant #1). The runner
  never calls scope.set_bypass and has no tool to enable it (#2). If the operator
  has bypass ON, the runner still runs but records ``scope_verdict=bypass_on``.
* Budgets (minutes / llm_calls / tool_calls) are clamped to caps and enforced
  every iteration (#4).
* Stop is immediate: POST /stop cancels the asyncio task; partial state is kept
  with status=stopped (#5).
* Every dispatched tool call is recorded to Commands as actor="agent" via the
  audit module (#6); LLM calls are recorded via llm.py's existing hook.
* One active run per engagement (#8).
"""
from __future__ import annotations

import asyncio
import os
import sys
import time
from typing import Any, Callable, Dict, List, Optional

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

import scope as scope_mod  # noqa: E402

from . import planner, store, tools_catalog  # noqa: E402
from .models import Run, RunConfig, StepRecord, now_iso  # noqa: E402

try:
    from modules.audit import audit_context, log_command  # type: ignore  # noqa: E402
except Exception:  # noqa: BLE001
    from contextlib import contextmanager

    @contextmanager
    def audit_context(**_k):  # type: ignore
        yield

    def log_command(*_a, **_k):  # type: ignore
        return None

try:
    from modules.engagements import store as eng_store  # type: ignore  # noqa: E402
except Exception:  # noqa: BLE001
    eng_store = None  # type: ignore


class RunStartError(Exception):
    """Refused to start a run (bad preconditions). Maps to HTTP 400."""


class ActiveRunExists(Exception):
    """A run is already active for this engagement. Maps to HTTP 409."""


# Guard against a stuck LLM proposing denied tools forever.
_MAX_CONSECUTIVE_DENIALS = 5

# Injection points for tests ------------------------------------------------
_time_fn: Callable[[], float] = time.monotonic
# run_id -> {"t0": float, "denials": int}
_meta: Dict[str, dict] = {}


def set_time_fn(fn: Callable[[], float]) -> None:
    """Override the monotonic clock used for the minutes budget (tests)."""
    global _time_fn
    _time_fn = fn


def reset_time_fn() -> None:
    global _time_fn
    _time_fn = time.monotonic


# Dispatcher: (method, path, query, body, headers) -> {status_code, json, text}.
Dispatcher = Callable[..., Any]
_dispatcher: Optional[Dispatcher] = None


def set_dispatcher(fn: Optional[Dispatcher]) -> None:
    """Override the HTTP dispatcher (tests inject a fake; None restores httpx)."""
    global _dispatcher
    _dispatcher = fn


def _self_base() -> str:
    return os.environ.get("RECON_SELF_BASE", "http://127.0.0.1:8000").rstrip("/")


async def _httpx_dispatch(method: str, path: str, *, query=None, body=None,
                          headers=None) -> dict:
    """Default dispatcher: call the suite's own API over loopback as the agent."""
    import httpx

    url = _self_base() + path
    hdrs = dict(headers or {})
    # Identify every call as the AI agent so the audit trail attributes it.
    hdrs.setdefault("X-Recon-Agent", "1")
    hdrs.setdefault("X-Recon-Actor", "agent")
    hdrs.setdefault("X-Recon-Source", "ai_runner")
    async with httpx.AsyncClient(timeout=120.0) as client:
        resp = await client.request(method, url, params=query, json=body, headers=hdrs)
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001
            data = None
        return {"status_code": resp.status_code, "json": data,
                "text": resp.text[:2000] if data is None else ""}


async def _dispatch(method: str, path: str, **kw) -> dict:
    fn = _dispatcher or _httpx_dispatch
    return await fn(method, path, **kw)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
async def start_run(engagement_id: str, config: RunConfig,
                    *, workspace_id: Optional[str] = None,
                    plan: Optional[List[dict]] = None) -> str:
    """Validate preconditions, create + persist a Run, spawn the loop task, and
    return the run id immediately.

    Raises ActiveRunExists (409) if a run is already live for the engagement, or
    RunStartError (400) if goals are missing or no scope is loaded.
    """
    if store.active_run_for(engagement_id) is not None:
        raise ActiveRunExists(f"a run is already active for engagement {engagement_id}")

    eng = eng_store.get(engagement_id) if eng_store else None
    if eng is None:
        raise RunStartError(f"engagement {engagement_id} not found")
    if not (eng.get("goals") or []):
        raise RunStartError("engagement has no goals; add goals before starting a run")

    # Invariant #1/#2: scope enforcement is mandatory. A run cannot start with no
    # scope loaded unless the operator has deliberately enabled bypass.
    if scope_mod.get_current_scope() is None and not scope_mod.is_bypass_active():
        raise RunStartError(
            "no scope is loaded; load the engagement's scope before starting an AI run"
        )

    run = Run(
        id=store.new_run_id(),
        engagement_id=engagement_id,
        status="planning",
        config=config,
        plan=list(plan or []),
        workspace_id=workspace_id or eng.get("workspace_id"),
    )
    store.register_live(run)
    store.save(run)
    _meta[run.id] = {"t0": _time_fn(), "denials": 0}

    task = asyncio.ensure_future(_run_loop(run))
    store.set_task(run.id, task)
    return run.id


async def stop_run(run_id: str) -> dict:
    """Immediately stop a run: cancel its task, mark stopped, preserve state."""
    run = store.get_live(run_id)
    if run is None:
        snap = store.load(run_id)
        if snap is None:
            raise RunStartError(f"no such run {run_id}")
        return snap
    store.request_stop(run_id)
    task = store.get_task(run_id)
    if task is not None and not task.done():
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            pass
    # The task may already have finalized; only stamp if still in-flight.
    if run.status not in ("completed", "failed", "stopped"):
        run.status = "stopped"
        run.stop_reason = "stopped by user"
        run.ended_at = now_iso()
        run.pending_approval = None
        _finalize(run)
    return run.brief()


async def approve_run(run_id: str, approved: bool, note: str = "") -> dict:
    """Resolve a waiting_approval run: run the pending step (approved) or reject
    it, then resume the loop."""
    run = store.get_live(run_id)
    if run is None:
        raise RunStartError(f"no such run {run_id} (not active)")
    if run.status != "waiting_approval" or not run.pending_approval:
        raise RunStartError(f"run {run_id} is not waiting for approval")

    pending = run.pending_approval
    run.pending_approval = None
    step = _find_step(run, pending.get("step_n"))

    if approved:
        if step:
            step.outcome = "approved"
            step.note = note or "approved by user"
        _budget_tick(run)
        await _execute_step(run, pending, step, approved=True)
    else:
        if step:
            step.outcome = "rejected"
            step.note = note or "rejected by user"
        store.save(run)

    run.status = "running"
    store.save(run)
    task = asyncio.ensure_future(_run_loop(run))
    store.set_task(run_id, task)
    return run.brief()


async def resume_run(run_id: str) -> dict:
    """Resume a paused run (e.g. after a pause_on_critical stop)."""
    run = store.get_live(run_id)
    if run is None:
        raise RunStartError(f"no such run {run_id} (not active)")
    if run.status != "paused":
        raise RunStartError(f"run {run_id} is not paused")
    run.status = "running"
    store.save(run)
    task = asyncio.ensure_future(_run_loop(run))
    store.set_task(run_id, task)
    return run.brief()


# ---------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------
async def _run_loop(run: Run) -> None:
    """Drive the engagement until a budget, a stop, an approval gate, a critical
    finding, completion, or an error ends this leg of the loop."""
    cfg = run.config
    meta = _meta.setdefault(run.id, {"t0": _time_fn(), "denials": 0})
    with audit_context(actor="agent", source="ai_runner", workspace_id=run.workspace_id):
        try:
            if run.status in ("planning", "waiting_approval"):
                run.status = "running"
                store.save(run)

            while True:
                await asyncio.sleep(0)  # yield so a stop/cancel can interrupt

                if store.stop_requested(run.id):
                    return _stop_now(run)

                # --- budget: minutes ---
                run.budget_used["seconds"] = int(_time_fn() - meta["t0"])
                if run.budget_used["seconds"] >= cfg.max_minutes * 60:
                    return _complete(run, "budget: max_minutes reached")
                if run.budget_used["llm_calls"] >= cfg.max_llm_calls:
                    return _complete(run, "budget: max_llm_calls reached")
                if run.budget_used["tool_calls"] >= cfg.max_tool_calls:
                    return _complete(run, "budget: max_tool_calls reached")

                # --- ask the LLM for the next step ---
                run.budget_used["llm_calls"] += 1
                store.save(run)
                try:
                    proposal = await planner.pick_next_step(
                        _engagement_state(run),
                        _recent_results(run),
                        tools_catalog.tool_manifest_summary(),
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - planner/LLM failure
                    return _fail(run, f"planner failed: {type(exc).__name__}: {exc}")

                if proposal.get("done"):
                    return _complete(run, "LLM reported all goals satisfied")

                n = len(run.steps) + 1
                step = StepRecord(
                    n=n, tool=proposal["tool"], args=proposal["args"],
                    goal_id=proposal.get("goal_id", ""),
                    reasoning=proposal.get("reasoning", ""),
                    outcome="proposed",
                )
                run.steps.append(step)

                decision, reason = tools_catalog.validate_tool_call(
                    step.tool, step.args, cfg.mode)
                step.verdict, step.verdict_reason = decision, reason

                if decision == "deny":
                    step.outcome = "denied"
                    meta["denials"] += 1
                    store.save(run)
                    _record_command(run, step, status="denied")
                    if meta["denials"] >= _MAX_CONSECUTIVE_DENIALS:
                        return _fail(run, "too many consecutive denied proposals")
                    continue
                meta["denials"] = 0

                if decision == "approve":
                    step.outcome = "awaiting_approval"
                    run.status = "waiting_approval"
                    run.pending_approval = {
                        "step_n": step.n, "tool": step.tool, "args": step.args,
                        "goal_id": step.goal_id, "reasoning": step.reasoning,
                        "reason": reason,
                    }
                    store.save(run)
                    return  # loop ends here; approve_run resumes it

                # decision == "allow": enforce scope, dispatch, record.
                _budget_tick(run)
                await _execute_step(run, run.pending_approval or {
                    "tool": step.tool, "args": step.args}, step, approved=False)

                if run.status in ("paused", "stopped", "failed", "completed"):
                    return

        except asyncio.CancelledError:
            _stop_now(run)
            raise
        except Exception as exc:  # noqa: BLE001
            _fail(run, f"loop error: {type(exc).__name__}: {exc}")


# ---------------------------------------------------------------------------
# Step execution
# ---------------------------------------------------------------------------
async def _execute_step(run: Run, pending: dict, step: Optional[StepRecord],
                        *, approved: bool) -> None:
    """Enforce scope, dispatch the tool through the HTTP API, record the result.

    ``step`` is the StepRecord to fill in. Scope is enforced here for every
    target-bound tool -- this is invariant #1 and cannot be skipped.
    """
    if step is None:
        return
    name = pending.get("tool") or step.tool
    args = pending.get("args") or step.args or {}
    started = _time_fn()

    effective = tools_catalog.resolve_tool(name, args)
    manifest = tools_catalog.TOOL_MANIFEST.get(effective)
    if manifest is None:
        step.outcome = "error"
        step.note = f"no dispatch mapping for tool {name!r}"
        step.duration_ms = int((_time_fn() - started) * 1000)
        store.save(run)
        _record_command(run, step, status="error")
        return

    # --- scope enforcement (invariant #1) ---
    target_args = manifest.get("target_args") or {}
    scope_kw = {}
    for scope_field, arg_key in target_args.items():
        val = args.get(arg_key)
        if val not in (None, ""):
            scope_kw[scope_field] = val
    if scope_kw:
        if scope_mod.is_bypass_active():
            # Bypass is operator-controlled; the runner never sets it. We run but
            # record that enforcement was off so the audit trail shows it (#2).
            step.scope_verdict = "bypass_on"
        else:
            try:
                scope_mod.require_in_scope(scope_mod.get_current_scope(), **scope_kw)
                step.scope_verdict = "in_scope"
            except scope_mod.ScopeViolation as exc:
                step.scope_verdict = "out_of_scope"
                step.outcome = "denied"
                step.note = f"scope violation: {exc}"
                step.duration_ms = int((_time_fn() - started) * 1000)
                store.save(run)
                _record_command(run, step, status="denied")
                return
    else:
        step.scope_verdict = "n/a"

    # --- build + dispatch the HTTP call ---
    method = manifest["method"]
    path = manifest["path"]
    body = dict(args)
    try:
        path = path.format(**{k: body.pop(k) for k in _path_fields(path) if k in body})
    except KeyError as exc:
        step.outcome = "error"
        step.note = f"missing path argument {exc}"
        step.duration_ms = int((_time_fn() - started) * 1000)
        store.save(run)
        _record_command(run, step, status="error")
        return

    query = None
    if manifest.get("query"):
        query = {k: body.pop(k) for k in manifest["query"] if k in body}
    send_body = None if method in ("GET", "DELETE") else body

    run.budget_used["tool_calls"] += 1
    try:
        resp = await _dispatch(method, path, query=query, body=send_body)
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001
        step.outcome = "error"
        step.note = f"dispatch failed: {type(exc).__name__}: {exc}"
        step.duration_ms = int((_time_fn() - started) * 1000)
        store.save(run)
        _record_command(run, step, status="error")
        return

    code = resp.get("status_code", 0)
    result = resp.get("json")
    step.result = _trim(result)
    step.duration_ms = int((_time_fn() - started) * 1000)
    if 200 <= code < 300:
        step.outcome = "executed"
        step.result_summary = _summarize(result, code)
        status = "ok"
    else:
        step.outcome = "error"
        step.result_summary = f"HTTP {code}"
        step.note = resp.get("text") or (f"HTTP {code}")
        status = "denied" if code in (401, 403) else "error"

    step.critical = _result_is_critical(result)
    store.save(run)
    _record_command(run, step, status=status)

    # Update engagement progress for engagement-related tools.
    _maybe_update_engagement(run, effective, args, result)

    if step.critical and run.config.pause_on_critical:
        run.status = "paused"
        run.stop_reason = "paused: critical finding (pause_on_critical)"
        store.save(run)


def _budget_tick(run: Run) -> None:
    meta = _meta.get(run.id)
    if meta:
        run.budget_used["seconds"] = int(_time_fn() - meta["t0"])


# ---------------------------------------------------------------------------
# Terminal states
# ---------------------------------------------------------------------------
def _complete(run: Run, reason: str) -> None:
    run.status = "completed"
    run.stop_reason = reason
    run.ended_at = now_iso()
    run.pending_approval = None
    _finalize(run)


def _fail(run: Run, error: str) -> None:
    run.status = "failed"
    run.error = error
    run.stop_reason = error
    run.ended_at = now_iso()
    run.pending_approval = None
    _finalize(run)


def _stop_now(run: Run) -> None:
    if run.status not in ("completed", "failed", "stopped"):
        run.status = "stopped"
        run.stop_reason = run.stop_reason or "stopped"
        run.ended_at = now_iso()
        run.pending_approval = None
        _finalize(run)


def _finalize(run: Run) -> None:
    store.save(run)
    _meta.pop(run.id, None)
    # Keep the live snapshot briefly so the UI can read the final state; the
    # route layer retires it after the client has seen it. We leave it live.


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _path_fields(path: str) -> List[str]:
    import re
    return re.findall(r"\{(\w+)\}", path)


def _engagement_state(run: Run) -> dict:
    eng = eng_store.get(run.engagement_id) if eng_store else None
    return eng or {"id": run.engagement_id, "goals": []}


def _recent_results(run: Run) -> List[dict]:
    out = []
    for s in run.steps[-8:]:
        if s.outcome == "executed":
            out.append({"tool": s.tool, "goal_id": s.goal_id,
                        "summary": s.result_summary, "result": s.result})
    return out


def _trim(result: Any, limit: int = 2000) -> Any:
    import json as _json
    try:
        text = _json.dumps(result, default=str)
    except Exception:  # noqa: BLE001
        return {"repr": repr(result)[:limit]}
    if len(text) <= limit:
        return result
    return {"_truncated": True, "preview": text[:limit]}


def _summarize(result: Any, code: int) -> str:
    if isinstance(result, dict):
        for k in ("job_id", "mark_id", "finding_id", "id"):
            if result.get(k):
                return f"{k}={result[k]}"
        keys = ", ".join(list(result.keys())[:6])
        return f"ok ({keys})" if keys else "ok"
    if isinstance(result, list):
        return f"ok ({len(result)} items)"
    return f"HTTP {code}"


def _result_is_critical(result: Any) -> bool:
    """Scan a tool result for a critical-severity finding."""
    def _check(obj: Any, depth: int = 0) -> bool:
        if depth > 4:
            return False
        if isinstance(obj, dict):
            sev = str(obj.get("severity", "")).lower()
            if sev == "critical":
                return True
            return any(_check(v, depth + 1) for v in obj.values())
        if isinstance(obj, list):
            return any(_check(v, depth + 1) for v in obj[:50])
        return False
    return _check(result)


def _record_command(run: Run, step: StepRecord, *, status: str) -> None:
    """Record the AI tool call to Commands as actor="agent" (invariant #6).

    The HTTP dispatch to the suite's own API already produces its own audit
    record at the route; this extra record ties the call to the run/step and
    captures denials/scope verdicts that never reach a route.
    """
    log_command(
        action=f"ai_runner.{step.tool}",
        target=_target_of(step.args),
        params={"run_id": run.id, "step": step.n, "goal_id": step.goal_id,
                "verdict": step.verdict, "scope_verdict": step.scope_verdict,
                "args": step.args},
        result_summary=step.result_summary or step.note or step.outcome,
        status=status,
        actor="agent",
        source="ai_runner",
        workspace_id=run.workspace_id,
        duration_ms=step.duration_ms,
    )


def _target_of(args: Dict[str, Any]) -> str:
    for k in ("url", "host", "domain", "target", "module_id", "finding_id", "id"):
        v = (args or {}).get(k)
        if v:
            return str(v)
    return ""


def _maybe_update_engagement(run: Run, tool: str, args: dict, result: Any) -> None:
    """Keep the engagement in step with engagement-related tool calls.

    Status changes and goal adds happen through the HTTP API (so they go through
    the normal store + audit), so there is nothing to mirror here; this hook is
    the documented place for future progress bookkeeping and currently records a
    lightweight note. Kept intentionally conservative to avoid double writes.
    """
    return None


# ---------------------------------------------------------------------------
def _find_step(run: Run, n: Optional[int]) -> Optional[StepRecord]:
    if n is None:
        return None
    for s in run.steps:
        if s.n == n:
            return s
    return None
