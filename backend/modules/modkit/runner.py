"""Execute a module: validate options, enforce scope, build a hooked client,
run the check, and (optionally) push findings to the reports API.

Nothing here ever sends a working exploit; that boundary is enforced upstream
(the registry refuses forbidden kinds) and by the modules themselves.
"""
from __future__ import annotations

import logging
import os
import sys
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from .base import (
    FORBIDDEN_KINDS,
    Module,
    ModuleContext,
    ModuleMeta,
    ModuleResult,
    Option,
)
from . import registry

logger = logging.getLogger("recon_suite.modkit")

DEFAULT_TIMEOUT = 15.0

# Append-only history of runs.
_RUNS_FILE = os.path.join(
    os.environ.get("RECON_REPORTS_DIR")
    or os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "..", "reports"),
    "modkit_runs.jsonl",
)


class OptionError(ValueError):
    """Raised when option validation fails."""


# ---------------------------------------------------------------------------
# Option validation / coercion
# ---------------------------------------------------------------------------
def _coerce(opt: Option, value: Any) -> Any:
    kind = opt.kind
    if value is None:
        return None
    if kind == "int" or kind == "port":
        try:
            iv = int(value)
        except (TypeError, ValueError):
            raise OptionError(f"option {opt.name!r} must be an integer, got {value!r}")
        if kind == "port" and not (0 < iv < 65536):
            raise OptionError(f"option {opt.name!r} must be a valid port (1-65535)")
        return iv
    if kind == "bool":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if kind in ("url", "host", "string", "text"):
        sv = str(value)
        if kind == "url" and sv and urlsplit(sv).scheme not in ("http", "https"):
            raise OptionError(f"option {opt.name!r} must be an http(s) URL, got {sv!r}")
        return sv
    return value


def validate_options(meta: ModuleMeta, options: Dict[str, Any]) -> Dict[str, Any]:
    """Return a resolved dict: required present, types coerced, choices honoured."""
    resolved: Dict[str, Any] = {}
    options = options or {}
    for opt in meta.options:
        raw = options.get(opt.name, opt.default)
        if raw is None or (isinstance(raw, str) and raw == ""):
            if opt.required and opt.default is None:
                raise OptionError(f"missing required option {opt.name!r}")
            resolved[opt.name] = opt.default
            continue
        val = _coerce(opt, raw)
        if opt.choices is not None and val not in opt.choices:
            raise OptionError(
                f"option {opt.name!r}={val!r} not in choices {opt.choices!r}"
            )
        resolved[opt.name] = val
    return resolved


# ---------------------------------------------------------------------------
# Scope derivation
# ---------------------------------------------------------------------------
def _derive_targets(resolved: Dict[str, Any], meta: ModuleMeta) -> Dict[str, Any]:
    """Pull host/port/url from the resolved options for the scope check."""
    url = resolved.get("URL") or resolved.get("url")
    host = resolved.get("RHOST") or resolved.get("RHOSTS") or resolved.get("host")
    port = resolved.get("RPORT") or resolved.get("port")
    if url and not host:
        parts = urlsplit(str(url))
        host = parts.hostname
        if port is None and parts.port:
            port = parts.port
    return {"url": url, "host": host, "port": port}


# ---------------------------------------------------------------------------
# Reports push
# ---------------------------------------------------------------------------
def _reports_url() -> str:
    return f"http://127.0.0.1:{os.environ.get('PORT') or 8900}/api/reports/finding"


async def _make_push(client):
    async def push(finding: dict) -> Optional[dict]:
        payload = dict(finding)
        payload.setdefault("source", "modkit")
        try:
            resp = await client.post(
                _reports_url(),
                json=payload,
                headers={"x-recon-audit-source": "reports_push"},
            )
            if resp.is_success:
                return resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
            logger.warning("modkit: reports push rejected (HTTP %s)", resp.status_code)
        except Exception as exc:  # noqa: BLE001
            logger.warning("modkit: reports push failed: %r", exc)
        return None

    return push


# ---------------------------------------------------------------------------
# Run history persistence
# ---------------------------------------------------------------------------
def _append_run(record: dict) -> None:
    try:
        os.makedirs(os.path.dirname(_RUNS_FILE), exist_ok=True)
        import json

        with open(_RUNS_FILE, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except Exception as exc:  # noqa: BLE001
        logger.warning("modkit: failed to persist run: %r", exc)


def list_runs(module_id: Optional[str] = None, limit: int = 50) -> List[dict]:
    import json

    if not os.path.exists(_RUNS_FILE):
        return []
    rows: List[dict] = []
    try:
        with open(_RUNS_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if module_id and rec.get("module_id") != module_id:
                    continue
                rows.append(rec)
    except Exception as exc:  # noqa: BLE001
        logger.warning("modkit: failed to read runs: %r", exc)
    rows.reverse()
    return rows[: max(1, int(limit or 50))]


def get_run(run_id: str) -> Optional[dict]:
    for rec in list_runs(limit=100000):
        if rec.get("id") == run_id:
            return rec
    return None


# ---------------------------------------------------------------------------
# The runner
# ---------------------------------------------------------------------------
def _new_run_id() -> str:
    import uuid

    return "mkr_" + uuid.uuid4().hex[:12]


async def run_module(
    module_id: str,
    options: Dict[str, Any],
    *,
    push_to_reports: bool = True,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict:
    """Run one module and return a ModuleResult-as-dict plus bookkeeping."""
    started = time.monotonic()
    run_id = _new_run_id()

    # 1. Lookup (registry refuses forbidden kinds at register time; double-check).
    try:
        module_cls = registry.get_module(module_id)
    except KeyError as exc:
        return _error_result(run_id, module_id, options, f"{exc}", started)
    meta: ModuleMeta = module_cls.META
    if (meta.kind or "").lower() in FORBIDDEN_KINDS:
        return _error_result(
            run_id, module_id, options,
            f"module kind {meta.kind!r} is forbidden in this detection-only framework",
            started,
        )

    # 2. Validate options.
    try:
        resolved = validate_options(meta, options)
    except OptionError as exc:
        return _error_result(run_id, module_id, options, f"option error: {exc}", started)

    # 3. Scope check.
    scope_obj = None
    try:
        import scope as scope_mod  # backend/scope.py

        scope_obj = scope_mod.get_current_scope()
        if meta.requires_scope:
            tgt = _derive_targets(resolved, meta)
            scope_mod.require_in_scope(
                scope_obj, host=tgt["host"], port=tgt["port"], url=tgt["url"]
            )
    except Exception as exc:  # ScopeViolation or import error
        name = type(exc).__name__
        if name == "ScopeViolation":
            return _error_result(run_id, module_id, resolved, f"out_of_scope: {exc}", started)
        # scope module unavailable (bare unit test) -> proceed without enforcement
        logger.info("modkit: scope check skipped (%s)", exc)

    # 4. Build hooked client.
    client, close = _build_client(timeout)
    push = await _make_push(client) if push_to_reports else None

    ctx = ModuleContext(
        options=resolved,
        http=client,
        logger=logger,
        scope=scope_obj,
        reports_push=push,
    )

    # 5. Run the module.
    try:
        module = module_cls()
        result = await module.run(ctx)
        if not isinstance(result, ModuleResult):
            raise TypeError(f"module {module_id} returned {type(result).__name__}, not ModuleResult")
    except Exception as exc:  # noqa: BLE001
        logger.exception("modkit: module %s raised", module_id)
        out = _error_result(run_id, module_id, resolved, f"{type(exc).__name__}: {exc}", started)
        await close()
        return out

    result.duration_ms = int((time.monotonic() - started) * 1000)

    # 6. Push findings (vulnerable, or ok with findings).
    pushed = 0
    if push_to_reports and push is not None:
        want = result.status == "vulnerable" or (result.status == "ok" and result.findings)
        if want:
            for finding in result.findings:
                res = await push(finding)
                if res is not None:
                    pushed += 1
    await close()

    # 7. Return + persist.
    envelope = {
        "id": run_id,
        "module_id": module_id,
        "kind": meta.kind,
        "severity": meta.severity,
        "options": resolved,
        "result": result.to_dict(),
        "pushed_findings": pushed,
        "at": _now_iso(),
    }
    _append_run(envelope)
    return envelope


async def run_module_batch(module_ids: List[str], options: Dict[str, Any]) -> List[dict]:
    """Run several modules that share an option set against the same target.

    This is the "quick audit" pattern: pass one URL and a list of
    config_audit / vuln_check module ids.
    """
    out: List[dict] = []
    for mid in module_ids:
        out.append(await run_module(mid, options))
    return out


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _build_client(timeout: float):
    """Return (client, async close()). Uses the audit module's hooked client
    factory when available so all traffic is recorded."""
    import httpx

    kwargs = dict(timeout=timeout, follow_redirects=False,
                  headers={"User-Agent": "recon-suite-modkit/1.0"})
    if os.environ.get("RECON_MODKIT_INSECURE", "").strip() in ("1", "true", "yes"):
        kwargs["verify"] = False
    try:
        from modules.audit.http_hook import instrumented_client  # type: ignore

        client = instrumented_client("modkit", **kwargs)
    except Exception:  # noqa: BLE001
        client = httpx.AsyncClient(**kwargs)

    async def close():
        try:
            await client.aclose()
        except Exception:  # noqa: BLE001
            pass

    return client, close


def _now_iso() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _error_result(run_id: str, module_id: str, options: dict, msg: str, started: float) -> dict:
    result = ModuleResult(status="error", summary=msg, evidence={"error": msg})
    result.duration_ms = int((time.monotonic() - started) * 1000)
    envelope = {
        "id": run_id,
        "module_id": module_id,
        "kind": None,
        "severity": "info",
        "options": options,
        "result": result.to_dict(),
        "pushed_findings": 0,
        "at": _now_iso(),
    }
    _append_run(envelope)
    return envelope
