"""Read-only MCP resources for the recon-suite MCP server.

Resources expose suite data (scope, findings, marks, stats, exports, job
history, docs) under ``recon-suite://`` URIs. The server calls
:func:`list_resources` for ``resources/list`` and :func:`read_resource` for
``resources/read``.

Each resource read returns a list of content entries shaped for MCP::

    {"uri": ..., "mimeType": ..., "text": ...}
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List

from mcp_tools import Backend, MCPError

import os as _os
_PROJ = _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__)))
_REPORTS_DIR = _os.environ.get("RECON_REPORTS_DIR") or _os.path.join(_PROJ, "reports")
_JOBS_LOG = _os.path.join(_REPORTS_DIR, "jobs.jsonl")
_README = _os.path.join(_PROJ, "README.md")

# Cap list resources so a huge findings table can't blow past a sane size.
_MAX_FINDINGS = 500
_JOBS_TAIL = 100


RESOURCES: List[Dict[str, str]] = [
    {
        "uri": "recon-suite://scope/current",
        "name": "Current scope",
        "description": "The currently loaded authorization scope (JSON).",
        "mimeType": "application/json",
    },
    {
        "uri": "recon-suite://reports/findings",
        "name": "Findings",
        "description": "All findings (JSON array), capped at the most recent entries.",
        "mimeType": "application/json",
    },
    {
        "uri": "recon-suite://reports/marks",
        "name": "Marks",
        "description": "Findings marked for deeper testing (JSON array).",
        "mimeType": "application/json",
    },
    {
        "uri": "recon-suite://reports/stats",
        "name": "Report stats",
        "description": "Summary counts across findings and marks (JSON).",
        "mimeType": "application/json",
    },
    {
        "uri": "recon-suite://reports/export/html",
        "name": "HTML report",
        "description": "The full findings report rendered as a standalone HTML page.",
        "mimeType": "text/html",
    },
    {
        "uri": "recon-suite://jobs/history",
        "name": "Job history",
        "description": "Tail of the completed/failed job log (JSONL, last 100).",
        "mimeType": "application/json",
    },
    {
        "uri": "recon-suite://docs/readme",
        "name": "README",
        "description": "The recon-suite README.md (Markdown).",
        "mimeType": "text/markdown",
    },
]


def list_resources() -> List[Dict[str, str]]:
    return list(RESOURCES)


def _text_content(uri: str, mime: str, text: str) -> Dict[str, Any]:
    return {"uri": uri, "mimeType": mime, "text": text}


def _json_text(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, default=str)


async def read_resource(backend: Backend, uri: str) -> List[Dict[str, Any]]:
    """Read a resource URI. Returns a list of content entries.

    Raises :class:`MCPError` (code -32602) for an unknown URI.
    """
    if uri == "recon-suite://scope/current":
        data = await backend.get("/api/scope")
        return [_text_content(uri, "application/json", _json_text(data))]

    if uri == "recon-suite://reports/findings":
        data = await backend.get("/api/reports")
        if isinstance(data, list) and len(data) > _MAX_FINDINGS:
            data = {
                "truncated": True,
                "total": len(data),
                "showing": _MAX_FINDINGS,
                "findings": data[:_MAX_FINDINGS],
            }
        return [_text_content(uri, "application/json", _json_text(data))]

    if uri == "recon-suite://reports/marks":
        data = await backend.get("/api/reports/marks")
        return [_text_content(uri, "application/json", _json_text(data))]

    if uri == "recon-suite://reports/stats":
        data = await backend.get("/api/reports/stats")
        return [_text_content(uri, "application/json", _json_text(data))]

    if uri == "recon-suite://reports/export/html":
        content = await backend.get("/api/reports/export", params={"format": "html"})
        if isinstance(content, (dict, list)):
            content = _json_text(content)
        return [_text_content(uri, "text/html", str(content))]

    if uri == "recon-suite://jobs/history":
        return [_text_content(uri, "application/json", _json_text(_read_jobs_tail()))]

    if uri == "recon-suite://docs/readme":
        return [_text_content(uri, "text/markdown", _read_readme())]

    raise MCPError(f"unknown resource: {uri!r}", code=-32602)


def _read_jobs_tail() -> List[dict]:
    if not os.path.exists(_JOBS_LOG):
        return []
    try:
        with open(_JOBS_LOG, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return []
    out: List[dict] = []
    for line in lines[-_JOBS_TAIL:]:
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def _read_readme() -> str:
    if os.path.exists(_README):
        try:
            with open(_README, "r", encoding="utf-8") as fh:
                return fh.read()
        except OSError:
            pass
    return "# recon-suite\n\n(README.md not found)"
