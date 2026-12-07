"""Scope management endpoints."""
from __future__ import annotations

import json
import os
from typing import Optional, Union

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import scope as scope_mod

try:  # audit is optional, degrade to a no-op decorator if it isn't present
    from modules.audit import audit_command  # type: ignore
except Exception:  # noqa: BLE001
    def audit_command(*_a, **_k):  # type: ignore
        def _wrap(fn):
            return fn
        return _wrap

router = APIRouter(prefix="/api/scope", tags=["scope"])

import os as _os
_PROJ = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
CURRENT_SCOPE_PATH = _os.environ.get("RECON_SCOPE_PATH") or _os.path.join(_PROJ, "scope", "current.json")
EXAMPLE_SCOPE_PATH = _os.path.join(_PROJ, "scope", "example.json")


class ScopeBody(BaseModel):
    owner: str = ""
    authorized_at: str = ""
    hosts: list = []
    ports: list = []
    url_prefixes: list = []
    notes: str = ""


class CheckBody(BaseModel):
    host: Optional[str] = None
    port: Optional[Union[str, int]] = None
    url: Optional[str] = None


@router.post("")
@audit_command("scope.load", target="owner")
def post_scope(body: ScopeBody) -> dict:
    sc = scope_mod.Scope.from_dict(body.model_dump())
    scope_mod.set_current_scope(sc)
    os.makedirs(os.path.dirname(CURRENT_SCOPE_PATH), exist_ok=True)
    scope_mod.save_scope(sc, CURRENT_SCOPE_PATH)
    return {"loaded": True, "saved_to": CURRENT_SCOPE_PATH, "scope": sc.to_dict()}


@router.get("")
def get_scope() -> dict:
    sc = scope_mod.get_current_scope()
    bypass = scope_mod.get_bypass_info()
    if sc is None:
        return {"loaded": False, "bypass": bypass}
    return {"loaded": True, "scope": sc.to_dict(), "bypass": bypass}


class BypassBody(BaseModel):
    enabled: bool
    reason: str = ""
    operator: str = ""
    duration_minutes: int = 60
    confirm: str = ""     # must equal "SKRU AV" when enabling


@router.post("/bypass")
@audit_command("scope.bypass.toggle", target="reason")
def post_bypass(body: BypassBody) -> dict:
    """Turn scope enforcement OFF (engagement mode) or back ON.

    Enabling requires body.confirm == "SKRU AV" and a non-empty reason.
    Capped at RECON_BYPASS_MAX_MINUTES (default 480 minutes / 8 hours).
    Every event is written to reports/scope_overrides.jsonl.
    """
    try:
        info = scope_mod.set_bypass(
            enabled=body.enabled,
            reason=body.reason,
            operator=body.operator,
            duration_minutes=body.duration_minutes,
            confirm=body.confirm,
        )
    except scope_mod.ScopeViolation as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return {"ok": True, "bypass": info}


@router.get("/bypass")
def get_bypass() -> dict:
    return {"bypass": scope_mod.get_bypass_info()}


@router.get("/example")
def get_example() -> dict:
    """Return the contents of scope/example.json (safe loopback-only scope)."""
    if os.path.exists(EXAMPLE_SCOPE_PATH):
        try:
            with open(EXAMPLE_SCOPE_PATH, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, json.JSONDecodeError):
            pass
    # Fallback to the built-in default if the file is missing/corrupt.
    return scope_mod.default_example_scope().to_dict()


@router.post("/check")
def check(body: CheckBody) -> dict:
    sc = scope_mod.get_current_scope()
    out: dict = {}
    if sc is None:
        for fieldname in ("host", "port", "url"):
            if getattr(body, fieldname) is not None:
                out[fieldname] = {"ok": False, "reason": "no scope loaded"}
        out["ok"] = False
        return out

    all_ok = True
    if body.host is not None:
        ok = scope_mod.check_host(sc, body.host)
        all_ok = all_ok and ok
        out["host"] = {"ok": ok, "reason": "in scope" if ok else "host not in scope"}
    if body.port is not None:
        ok = scope_mod.check_port(sc, body.port)
        all_ok = all_ok and ok
        out["port"] = {"ok": ok, "reason": "in scope" if ok else "port not in scope"}
    if body.url is not None:
        ok = scope_mod.check_url(sc, body.url)
        all_ok = all_ok and ok
        out["url"] = {"ok": ok, "reason": "in scope" if ok else "url prefix not in scope"}
    out["ok"] = all_ok
    return out
