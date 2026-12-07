"""MCP prompt templates for the recon-suite MCP server.

Prompts are reusable instruction templates a client can surface as slash
commands. The server calls :func:`list_prompts` for ``prompts/list`` and
:func:`get_prompt` for ``prompts/get``.

``get_prompt`` returns the MCP shape::

    {"description": ..., "messages": [{"role": "user"|"assistant",
                                       "content": {"type": "text", "text": ...}}]}
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

try:  # pragma: no cover - import style depends on how the server is launched
    from mcp_tools import MCPError
except ImportError:  # pragma: no cover
    from backend.mcp_tools import MCPError  # type: ignore


PROMPTS: List[Dict[str, Any]] = [
    {
        "name": "authorize-engagement",
        "description": "Walk through building a scope file safely before any testing.",
        "arguments": [
            {"name": "scope_description", "description": "Plain-text description of what's in scope.", "required": False},
            {"name": "owner", "description": "Who authorized the engagement.", "required": False},
            {"name": "authorization_date", "description": "Date authorization was granted.", "required": False},
        ],
    },
    {
        "name": "triage-findings",
        "description": "Review current findings and recommend which to mark for deeper testing.",
        "arguments": [],
    },
    {
        "name": "write-vdp-report",
        "description": "Draft a responsible-disclosure report from marked findings.",
        "arguments": [
            {"name": "finding_ids", "description": "Comma-separated finding ids to include.", "required": False},
        ],
    },
    {
        "name": "plan-retest",
        "description": "Draft a step-by-step retest plan for a mark and save it to its plan field.",
        "arguments": [
            {"name": "mark_id", "description": "The mark to plan a retest for.", "required": False},
        ],
    },
]

_PROMPTS_BY_NAME = {p["name"]: p for p in PROMPTS}


def list_prompts() -> List[Dict[str, Any]]:
    return list(PROMPTS)


def _msg(role: str, text: str) -> Dict[str, Any]:
    return {"role": role, "content": {"type": "text", "text": text}}


def _authorize_engagement(args: Dict[str, str]) -> str:
    desc = args.get("scope_description") or "(describe the authorized targets here)"
    owner = args.get("owner") or "(authorizing party)"
    date = args.get("authorization_date") or "(authorization date)"
    return (
        "You are helping an operator set up an AUTHORIZED security engagement. "
        "Before any recon or scanning runs, you must build a correct scope file. "
        "Scope is the gate: the suite refuses to touch anything not explicitly in scope.\n\n"
        f"Engagement authorized by: {owner}\n"
        f"Authorization date: {date}\n"
        f"Intended scope: {desc}\n\n"
        "Steps:\n"
        "1. Call scope_example to see the safe loopback-only template.\n"
        "2. Translate the intended scope into explicit hosts, ports, and url_prefixes. "
        "Never widen beyond what was authorized; prefer exact hosts over broad ranges.\n"
        "3. Confirm with the operator that every entry is in writing and authorized.\n"
        "4. Call scope_load with owner, authorized_at, hosts, ports, url_prefixes, notes.\n"
        "5. Call scope_get to confirm it loaded, and spot-check a couple of targets with "
        "scope_check (including one that should FAIL, to prove the gate works).\n"
        "Refuse to proceed to any scan until the operator confirms authorization."
    )


def _triage_findings(args: Dict[str, str]) -> str:
    return (
        "You are a security analyst triaging recon findings. Review the findings in the "
        "resource recon-suite://reports/findings (or call reports_list / triage_findings) "
        "and recommend which to mark for deeper testing. Prioritize by severity and "
        "exploitability. For each recommendation, give a one-line justification and a "
        "suggested priority (low/medium/high/urgent). Use the reports_mark tool to mark the "
        "ones the operator approves, do not mark anything without confirmation."
    )


def _write_vdp_report(args: Dict[str, str]) -> str:
    ids = args.get("finding_ids")
    scope = (f"Focus on these finding ids: {ids}." if ids
             else "Pull the relevant findings from the marks list (recon-suite://reports/marks).")
    return (
        "You are drafting a responsible-disclosure (VDP) report email for the asset owner. "
        f"{scope}\n\n"
        "For each finding include: a clear title, affected target/URL, severity, a concise "
        "description of the issue and its impact, reproduction steps (from the stored "
        "evidence/payload), and a remediation recommendation. Keep the tone professional and "
        "cooperative. Do NOT include any exploitation that goes beyond what was authorized. "
        "End with contact details and an offer to help verify fixes. Pull the finding details "
        "with reports_get and the full export with reports_export(format='markdown')."
    )


def _plan_retest(args: Dict[str, str]) -> str:
    mark_id = args.get("mark_id")
    which = (f"for mark {mark_id}" if mark_id else "for the mark the operator names")
    return (
        f"Given a mark {which}, draft a step-by-step retest plan. Read the mark and its "
        "finding (reports_get / recon-suite://reports/marks). The plan should list concrete, "
        "in-scope steps to re-verify the issue, the exact tool/endpoint to use (e.g. "
        "scanner_sqli, scanner_fuzzer), expected evidence of success, and a rollback/cleanup "
        "note. Keep every step inside the authorized scope. When the plan is ready, save it to "
        "the mark with reports_update_mark(mark_id, plan=...)."
    )


_BUILDERS = {
    "authorize-engagement": _authorize_engagement,
    "triage-findings": _triage_findings,
    "write-vdp-report": _write_vdp_report,
    "plan-retest": _plan_retest,
}


def get_prompt(name: str, arguments: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Build a prompt by name. Returns the MCP prompts/get result.

    Raises :class:`MCPError` (code -32602) for an unknown prompt name.
    """
    spec = _PROMPTS_BY_NAME.get(name)
    builder = _BUILDERS.get(name)
    if spec is None or builder is None:
        raise MCPError(f"unknown prompt: {name!r}", code=-32602)
    text = builder(arguments or {})
    return {
        "description": spec["description"],
        "messages": [_msg("user", text)],
    }
