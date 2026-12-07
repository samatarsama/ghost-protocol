"""Audit / records subsystem: three append-only streams that make the suite's
activity reviewable.

* **Traffic**      every HTTP request made through an instrumented httpx client
* **Commands**     every business-level tool invocation ("shell history" of the app)
* **LLM Records**  every call to ``llm.ask_llm``

Public surface::

    from modules.audit import (
        audit_command, log_command,            # Commands
        instrumented_client, install,          # Traffic (see http_hook.py)
        record_llm, install_llm_hook,          # LLM Records
        traffic_store, command_store, llm_store,
    )

Importing this package installs the LLM record hook into ``llm.py`` (a no-op if
that module is not importable). Nothing here ever raises into the caller: audit
failures are printed to stderr and swallowed.
"""
from __future__ import annotations

import contextvars
import functools
import inspect
import json
import re
import sys
import time
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterator, Optional, Union

from pydantic import BaseModel

from .http_hook import (  # noqa: F401  (re-exported)
    install, install_global, instrumented_client, uninstall_global,
)
from .models import (  # noqa: F401
    CommandRecord, LLMRecord, TrafficRecord, now_iso,
)
from .stores import (  # noqa: F401
    CommandStore, LLMRecordStore, TrafficStore, command_store, get_store,
    llm_store, redact, safe_write, traffic_store,
)

__all__ = [
    "audit_command", "log_command", "audit_context",
    "install", "instrumented_client", "install_global", "uninstall_global",
    "record_llm", "install_llm_hook", "uninstall_llm_hook",
    "traffic_store", "command_store", "llm_store", "get_store",
    "TrafficRecord", "CommandRecord", "LLMRecord",
    "TrafficStore", "CommandStore", "LLMRecordStore",
]

_ACTORS = ("user", "agent", "scheduled", "system")
_STATUSES = ("ok", "error", "denied")

# Body fields tried, in order, to derive a human-readable `target`.
TARGET_KEYS = (
    "target", "url", "domain", "host", "endpoint", "query", "q", "path",
    "finding_id", "mark_id", "job_id", "id", "name",
)

# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
_SCOPE_DENIAL_RE = re.compile(
    r"out[ _-]of[ _-]scope|not (?:with)?in (?:the |an )?authorized|not in scope|"
    r"no scope is loaded|scope[ _]violation", re.I)

_cmd_ctx: contextvars.ContextVar = contextvars.ContextVar("audit_cmd_ctx", default=None)


@contextmanager
def audit_context(*, actor: Optional[str] = None, source: Optional[str] = None,
                  workspace_id: Optional[str] = None) -> Iterator[None]:
    """Set default actor/source/workspace for commands logged inside the block::

        with audit_context(actor="agent", source="mcp"):
            await run_tool(...)        # any log_command / @audit_command inside
    """
    merged = dict(_cmd_ctx.get() or {})
    merged.update({k: v for k, v in
                   (("actor", actor), ("source", source), ("workspace_id", workspace_id)) if v})
    token = _cmd_ctx.set(merged)
    try:
        yield
    finally:
        _cmd_ctx.reset(token)


def log_command(action: str, target: str = "", params: Optional[dict] = None,
                result_summary: str = "", status: str = "ok", *,
                actor: Optional[str] = None, source: Optional[str] = None,
                workspace_id: Optional[str] = None,
                duration_ms: Optional[int] = None) -> Optional[dict]:
    """Append one CommandRecord. Safe to call from anywhere; never raises.

    Returns the stored (redacted) record, or None if the write failed.
    """
    try:
        ctx = _cmd_ctx.get() or {}
        actor = actor or ctx.get("actor") or "user"
        rec = CommandRecord(
            actor=actor if actor in _ACTORS else "system",
            source=str(source or ctx.get("source") or "api"),
            action=str(action),
            target=str(target or ""),
            params=_jsonable(params or {}),
            result_summary=str(result_summary or ""),
            status=status if status in _STATUSES else "error",
            workspace_id=workspace_id or ctx.get("workspace_id"),
            duration_ms=duration_ms,
        )
        return safe_write("commands", rec)
    except Exception as exc:  # noqa: BLE001
        print(f"[audit] log_command failed: {exc!r}", file=sys.stderr)
        return None


def _jsonable(obj: Any) -> Any:
    try:
        return json.loads(json.dumps(obj, default=str))
    except Exception:  # noqa: BLE001
        return {"repr": repr(obj)[:500]}


def _extract(kwargs: Dict[str, Any]) -> tuple:
    """Pull (params, request_headers) out of a route handler's keyword args."""
    params: Dict[str, Any] = {}
    headers = None
    for name, value in kwargs.items():
        if isinstance(value, BaseModel):
            params.update(value.model_dump())
        elif isinstance(value, dict):
            params.update(value)
        elif isinstance(value, (str, int, float, bool)):
            params[name] = value
        elif isinstance(value, (list, tuple)):
            params[name] = list(value)
        elif hasattr(value, "headers") and hasattr(value, "url"):  # starlette Request
            headers = value.headers
    return params, headers


def _target_of(params: Dict[str, Any]) -> str:
    for key in TARGET_KEYS:
        val = params.get(key)
        if val not in (None, "", [], {}):
            return str(val)
    return ""


def summarize_result(result: Any) -> tuple:
    """Map a handler's return value to ``(status, result_summary)``."""
    status_code = getattr(result, "status_code", None)
    if status_code is not None and not isinstance(result, (dict, BaseModel)):
        body = getattr(result, "body", b"") or b""
        text = bytes(body).decode("utf-8", "replace")[:300] if isinstance(body, (bytes, bytearray, memoryview)) else ""
        if status_code >= 400:
            return ("denied" if status_code in (401, 403) else "error",
                    f"failed: HTTP {status_code} {text}".strip())
        try:
            result = json.loads(text) if text else {}
        except ValueError:
            return "ok", f"HTTP {status_code}"
    if isinstance(result, BaseModel):
        result = result.model_dump()
    if isinstance(result, dict):
        if result.get("job_id"):
            return "ok", f"started job {result['job_id']}"
        if result.get("ok") is False or (result.get("error") and not result.get("ok")):
            detail = result.get("error") or result.get("detail") or result.get("errors") or "ok=false"
            status = "denied" if _SCOPE_DENIAL_RE.search(str(detail)) else "error"
            return status, f"failed: {detail}"
        for key in ("mark_id", "finding_id", "id"):
            if result.get(key):
                return "ok", f"created {result[key]}"
        keys = ", ".join(list(result.keys())[:6])
        return "ok", f"ok ({keys})" if keys else "ok"
    if isinstance(result, (list, tuple)):
        return "ok", f"ok ({len(result)} items)"
    return "ok", "ok"


def _classify_exception(exc: BaseException) -> tuple:
    code = getattr(exc, "status_code", None)
    detail = getattr(exc, "detail", None) or str(exc) or type(exc).__name__
    denied = (
        code in (401, 403)
        or type(exc).__name__ in ("ScopeViolation", "PermissionError")
        or bool(_SCOPE_DENIAL_RE.search(str(detail)))
    )
    prefix = f"HTTP {code} " if code else f"{type(exc).__name__}: "
    return ("denied" if denied else "error"), f"failed: {prefix}{detail}"


def audit_command(action: Union[str, Callable[[Dict[str, Any]], str]], source: str = "api", *,
                  actor: str = "user", target: Optional[Union[str, Callable[[Dict[str, Any]], str]]] = None,
                  summary: Optional[Callable[[Any], str]] = None) -> Callable:
    """Decorator for route handlers (sync or async) that records a CommandRecord.

    ::

        @router.post("/sqli")
        @audit_command("scanners.sqli")
        async def sqli(body: SqliBody): ...

    * ``action`` -- dotted name; may contain ``{field}`` placeholders filled from
      the request params, or be a callable ``params -> str``
      (e.g. ``lambda p: "scope.bypass.enable" if p["enabled"] else "scope.bypass.disable"``).
    * ``target`` / ``params`` are extracted from the handler's keyword arguments:
      pydantic bodies are dumped, scalar path/query params are kept, and the
      target is the first non-empty of ``TARGET_KEYS`` (override with ``target=``
      as a field name or a callable).
    * ``summary`` -- optional callable ``result -> str`` for a custom
      ``result_summary`` on success (default: "started job ...", "created ...", "ok").
    * A ``Request`` argument, if the handler has one, may carry ``x-recon-actor``
      and ``x-recon-source`` headers that override the defaults.
    * The handler's return value / exception passes through untouched. Exceptions
      are recorded (``denied`` for 401/403/scope violations, else ``error``) and
      re-raised. Put this decorator *below* the ``@router...`` line.
    """

    def decorate(fn: Callable) -> Callable:
        sig = None
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            pass

        def _bind(args: tuple, kwargs: dict) -> Dict[str, Any]:
            if sig is None or not args:
                return dict(kwargs)
            try:
                return dict(sig.bind_partial(*args, **kwargs).arguments)
            except TypeError:
                return dict(kwargs)

        def _record(args: tuple, kwargs: dict, started: float, result: Any = None,
                    exc: Optional[BaseException] = None) -> None:
            try:
                params, headers = _extract(_bind(args, kwargs))
                if callable(action):
                    act = str(action(params))
                else:
                    try:
                        act = action.format(**params) if "{" in action else action
                    except (KeyError, IndexError, ValueError):
                        act = action
                if callable(target):
                    tgt = str(target(params))
                elif isinstance(target, str):
                    tgt = str(params.get(target, "") or "")
                else:
                    tgt = _target_of(params)
                status, text = _classify_exception(exc) if exc is not None else summarize_result(result)
                if exc is None and status == "ok" and summary is not None:
                    try:
                        text = str(summary(result))
                    except Exception:  # noqa: BLE001
                        pass
                hdr_actor = (headers.get("x-recon-actor") if headers is not None else None)
                hdr_source = (headers.get("x-recon-source") if headers is not None else None)
                ctx = _cmd_ctx.get() or {}
                log_command(
                    act, tgt, params, text, status,
                    actor=hdr_actor or ctx.get("actor") or actor,
                    source=hdr_source or ctx.get("source") or source,
                    workspace_id=(headers.get("x-recon-workspace") if headers is not None else None)
                    or params.get("workspace_id"),
                    duration_ms=int((time.monotonic() - started) * 1000),
                )
            except Exception as err:  # noqa: BLE001
                print(f"[audit] audit_command({action!r}) failed to record: {err!r}", file=sys.stderr)

        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def awrapper(*args: Any, **kwargs: Any) -> Any:
                started = time.monotonic()
                try:
                    result = await fn(*args, **kwargs)
                except Exception as exc:
                    _record(args, kwargs, started, exc=exc)
                    raise
                _record(args, kwargs, started, result=result)
                return result
            return awrapper

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            started = time.monotonic()
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                _record(args, kwargs, started, exc=exc)
                raise
            _record(args, kwargs, started, result=result)
            return result
        return wrapper

    return decorate


# ---------------------------------------------------------------------------
# LLM records
# ---------------------------------------------------------------------------
# Module that called ask_llm -> source label, used when the caller passed no
# explicit ``source=``. First substring hit wins.
LLM_CALLER_HINTS = (
    ("routes.chat", "chat"),
    ("triage_sqli", "ai_triage_sqli"),
    ("triage_xss", "ai_triage_xss"),
    ("summary_port", "ai_summary_port"),
    ("judge", "ai_judge"),
    ("generate", "ai_generate"),
)


def record_llm(*, system: str = "", user: str = "", response: str = "",
               duration_ms: int = 0, backend: str = "none", model: str = "",
               stream: bool = False, error: Optional[str] = None,
               tokens_prompt: Optional[int] = None, tokens_completion: Optional[int] = None,
               source: Optional[str] = None, caller: str = "", **_ignored: Any) -> Optional[dict]:
    """Append one LLMRecord. This is the callable installed as
    ``llm._llm_record_hook``; it can also be called directly. Never raises."""
    try:
        if not source:
            source = next((label for needle, label in LLM_CALLER_HINTS if needle in (caller or "")), "other")
        rec = LLMRecord.build(
            system=system, user=user, response=response,
            backend=str(backend or "none"), model=str(model or ""), source=str(source),
            tokens_prompt=tokens_prompt if isinstance(tokens_prompt, int) else None,
            tokens_completion=tokens_completion if isinstance(tokens_completion, int) else None,
            duration_ms=int(duration_ms or 0), stream=bool(stream),
            error=str(error) if error else None,
        )
        return safe_write("llm", rec)
    except Exception as exc:  # noqa: BLE001
        print(f"[audit] record_llm failed: {exc!r}", file=sys.stderr)
        return None


def install_llm_hook() -> bool:
    """Point ``llm._llm_record_hook`` at ``record_llm``. Returns True on success."""
    try:
        import llm as llm_mod  # lazy: backend/llm.py
    except Exception:  # noqa: BLE001
        return False
    if not hasattr(llm_mod, "_llm_record_hook"):
        print("[audit] llm.py has no _llm_record_hook attribute; LLM calls are not recorded",
              file=sys.stderr)
        return False
    llm_mod._llm_record_hook = record_llm
    return True


def uninstall_llm_hook() -> None:
    try:
        import llm as llm_mod
        if getattr(llm_mod, "_llm_record_hook", None) is record_llm:
            llm_mod._llm_record_hook = None
    except Exception:  # noqa: BLE001
        pass


LLM_HOOK_INSTALLED = install_llm_hook()
