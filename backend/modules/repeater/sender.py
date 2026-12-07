"""Scope-checked httpx sender with full request / response capture.

``send_request`` is the heart of the Repeater. It:

1. Scope-checks the target (host + port + full URL) via ``scope.require_in_scope``.
   Out-of-scope targets are **not** sent -- a send_result with ``error`` and
   ``scope_verdict="out_of_scope"`` is returned instead (never raised).
2. Honours the engagement-mode bypass (``scope_verdict="bypass_on"``).
3. Sends through ``httpx.AsyncClient(..., trust_env=False)`` -- which the audit
   module's global auto-hook instruments, so every send also lands in the
   global Traffic log.
4. Tags the request with ``X-Recon-Scope-Verdict`` so the audit hook records the
   same verdict this module computed.
5. Captures status, timing, headers, redirect chain and body (truncated at 1 MB).
6. Persists the result via ``store.add_send`` and returns it.
"""
from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

import httpx

from . import store

MAX_BODY = 1024 * 1024  # 1 MB response-body cap
VERDICT_HEADER = "X-Recon-Scope-Verdict"


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------
def _scope_mod():
    import scope as scope_mod  # backend/scope.py; on sys.path when run from backend/
    return scope_mod


def _target_parts(url: str) -> Tuple[Optional[str], Optional[int], str]:
    parts = urlsplit(url)
    host = parts.hostname
    port = parts.port
    if port is None:
        port = 443 if parts.scheme == "https" else 80 if parts.scheme == "http" else None
    return host, port, url


def _default_port(url: str) -> Optional[int]:
    return _target_parts(url)[1]


# ---------------------------------------------------------------------------
# Body / headers building
# ---------------------------------------------------------------------------
def _effective_content_type(headers: List[List[str]], content_type: Optional[str]) -> str:
    if content_type:
        return content_type.lower()
    for k, v in headers:
        if k.lower() == "content-type":
            return str(v).lower()
    return ""


def _strip_content_type(headers: List[List[str]]) -> List[Tuple[str, str]]:
    return [(k, v) for k, v in headers if k.lower() != "content-type"]


def _build_body(method: str, headers: List[List[str]], body: Optional[str],
                content_type: Optional[str]) -> Tuple[List[Tuple[str, str]], Dict[str, Any]]:
    """Return (header_pairs, request_kwargs). Mirrors the content-type tabs:
    json object -> ``json=``, urlencoded form -> ``data=``, else raw ``content=``."""
    pairs: List[Tuple[str, str]] = [(k, v) for k, v in headers]
    if body is None or body == "":
        return pairs, {}
    ctl = _effective_content_type(headers, content_type)

    if "json" in ctl:
        try:
            obj = json.loads(body)
            if isinstance(obj, (dict, list)):
                # httpx sets application/json itself; drop any manual header.
                return _strip_content_type(headers), {"json": obj}
        except ValueError:
            pass
    if "x-www-form-urlencoded" in ctl:
        data = parse_qsl(body, keep_blank_values=True)
        return _strip_content_type(headers), {"data": data}

    # Raw: send the exact bytes, keep the caller's content-type header as-is.
    return pairs, {"content": body.encode("utf-8", "replace")}


# ---------------------------------------------------------------------------
# Send
# ---------------------------------------------------------------------------
async def send_request(request_dict: dict, *, follow_redirects: bool = True,
                       timeout: float = 30, verify: bool = True) -> dict:
    """Scope-check, send (if allowed) and record one request. Never raises for
    network / scope problems -- those come back inside the send_result."""
    req = store.normalize_request(request_dict or {})
    # carry over an id so the send is linked to a saved request when present
    request_id = (request_dict or {}).get("id") or None
    snapshot = dict(req)
    if request_id:
        snapshot["id"] = request_id

    method = req["method"]
    url = req["url"]
    headers = req["headers"]
    host, port, _ = _target_parts(url)

    scope_mod = _scope_mod()
    bypass = False
    try:
        bypass = bool(scope_mod.is_bypass_active())
    except Exception:  # noqa: BLE001
        bypass = False

    # ---- scope gate -------------------------------------------------------
    try:
        scope_mod.require_in_scope(
            scope_mod.get_current_scope(), host=host, port=port, url=url)
    except scope_mod.ScopeViolation as exc:
        result = _result(snapshot, request_id, response=None,
                         error=f"out_of_scope: {exc}", verdict="out_of_scope")
        store.add_send(result)
        return result

    verdict = "bypass_on" if bypass else "in_scope"
    send_headers, body_kwargs = _build_body(method, headers, req["body"], req["content_type"])
    send_headers = list(send_headers) + [(VERDICT_HEADER, verdict)]

    try:
        async with httpx.AsyncClient(
            follow_redirects=follow_redirects, timeout=timeout, verify=verify,
            trust_env=False,
        ) as client:
            t0 = time.perf_counter()
            resp = await client.request(method, url, headers=send_headers, **body_kwargs)
            content = resp.content  # fully read
            elapsed_ms = int((time.perf_counter() - t0) * 1000)
    except Exception as exc:  # noqa: BLE001
        result = _result(snapshot, request_id, response=None,
                         error=f"{type(exc).__name__}: {exc}", verdict=verdict)
        store.add_send(result)
        return result

    body_text = content.decode("utf-8", "replace")
    body_size = len(content)
    if len(body_text) > MAX_BODY:
        kept = len(body_text) - MAX_BODY
        body_text = body_text[:MAX_BODY] + f"\n<truncated: {kept} more chars, {body_size} bytes total>"

    response = {
        "status_code": resp.status_code,
        "elapsed_ms": elapsed_ms,
        "headers": [[k, v] for k, v in resp.headers.multi_items()],
        "body_text": body_text,
        "body_size": body_size,
        "redirected_from": [str(r.url) for r in resp.history],
        "content_type": resp.headers.get("content-type"),
    }
    result = _result(snapshot, request_id, response=response, error=None, verdict=verdict)
    store.add_send(result)
    return result


def _result(snapshot: dict, request_id: Optional[str], *, response: Optional[dict],
            error: Optional[str], verdict: str) -> dict:
    return {
        "id": store.new_id("send", 5),
        "request_id": request_id,
        "request_snapshot": snapshot,
        "response": response,
        "sent_at": store.now_iso(),
        "error": error,
        "scope_verdict": verdict,
    }
