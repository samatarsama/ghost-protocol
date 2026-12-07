"""Pydantic models for the three audit streams: Traffic, Commands, LLM Records.

All three are flat, JSON-serialisable records that are appended one per line to
their JSONL store (see ``stores.py``). IDs are short random tokens with a
per-stream prefix (``traf_``, ``cmd_``, ``llm_``); timestamps are ISO-8601 UTC.
"""
from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any, Dict, Literal, Optional

from pydantic import BaseModel, Field

SYSTEM_MAX = 500      # LLMRecord.system is cut to this many chars
USER_MAX = 500        # LLMRecord.user
RESPONSE_MAX = 2000   # LLMRecord.response
BODY_MAX = 2000       # request bodies / long strings in params
TRUNC_MARK = "… (truncated)"

ScopeVerdict = Literal["in_scope", "out_of_scope", "bypass_on", "no_scope_check"]
SCOPE_VERDICTS = ("in_scope", "out_of_scope", "bypass_on", "no_scope_check")

# Reference list for UI dropdowns; `source` is a free string, not an enum.
TRAFFIC_SOURCES = (
    "crawler", "sqli_scanner", "xss_scanner", "promptinject_scanner", "portscan",
    "fuzzer", "shodan_client", "cve_lookup", "versions", "owasp", "recon",
    "reports_push", "mcp_client", "llm", "chat", "other",
)
LLM_SOURCES = (
    "chat", "ai_triage_sqli", "ai_triage_xss", "ai_summary_port", "ai_judge",
    "ai_generate", "other",
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def new_id(prefix: str) -> str:
    """``<prefix>_<10 url-safe chars>``."""
    return f"{prefix}_{secrets.token_hex(5)}"


def truncate(text: Any, limit: int) -> str:
    """Cut ``text`` to ``limit`` chars, appending a visible marker when cut."""
    s = "" if text is None else str(text)
    if len(s) <= limit:
        return s
    return s[:limit] + TRUNC_MARK


class TrafficRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("traf"))
    at: str = Field(default_factory=now_iso)
    source: str = "other"
    method: str = "GET"
    url: str = ""
    status_code: Optional[int] = None
    duration_ms: int = 0
    req_bytes: int = 0
    resp_bytes: int = 0
    scope_verdict: ScopeVerdict = "no_scope_check"
    error: Optional[str] = None
    content_type: Optional[str] = None
    user_agent: Optional[str] = None
    # --- extras beyond the base contract (all optional) ---
    # True/False = the URL did / did not match the scope loaded at request time
    # (an independent observation; `scope_verdict` is the caller's claim).
    scope_match: Optional[bool] = None
    req_headers: Optional[Dict[str, str]] = None
    resp_headers: Optional[Dict[str, str]] = None
    req_body: Optional[str] = None


class CommandRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("cmd"))
    at: str = Field(default_factory=now_iso)
    actor: Literal["user", "agent", "scheduled", "system"] = "user"
    source: str = "api"          # "frontend" | "mcp" | "api" | "cli"
    action: str = ""             # e.g. "scanners.sqli", "scope.bypass.enable"
    target: str = ""
    params: Dict[str, Any] = Field(default_factory=dict)
    result_summary: str = ""
    status: Literal["ok", "error", "denied"] = "ok"
    workspace_id: Optional[str] = None
    duration_ms: Optional[int] = None   # extra: wall time of the wrapped handler


class LLMRecord(BaseModel):
    id: str = Field(default_factory=lambda: new_id("llm"))
    at: str = Field(default_factory=now_iso)
    backend: str = "none"        # "openai" | "mcp" | "none" | "dry_run"
    model: str = ""
    source: str = "other"
    system: str = ""             # truncated to SYSTEM_MAX
    user: str = ""               # truncated to USER_MAX
    response: str = ""           # truncated to RESPONSE_MAX
    tokens_prompt: Optional[int] = None
    tokens_completion: Optional[int] = None
    duration_ms: int = 0
    stream: bool = False
    error: Optional[str] = None
    # --- extras: original (pre-truncation) lengths and context-chip count ---
    system_len: int = 0
    user_len: int = 0
    response_len: int = 0
    context_chips: int = 0

    @classmethod
    def build(cls, *, system: str = "", user: str = "", response: str = "", **kw: Any) -> "LLMRecord":
        system, user, response = str(system or ""), str(user or ""), str(response or "")
        return cls(
            system=truncate(system, SYSTEM_MAX),
            user=truncate(user, USER_MAX),
            response=truncate(response, RESPONSE_MAX),
            system_len=len(system),
            user_len=len(user),
            response_len=len(response),
            context_chips=system.count("[context]\n"),
            **kw,
        )
