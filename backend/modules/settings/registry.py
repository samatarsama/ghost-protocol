#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
registry.py - the env-var settings the suite respects.

The suite is configured entirely through environment variables. This registry
describes each one (category, description, default, whether it is sensitive,
whether it is editable at runtime) and reads its CURRENT value from the
environment. Sensitive values are masked to ``***<last-4>`` (or ``not set``).

Settings are READ-ONLY over the API: changing an env var needs a process
restart (see backend/routes/settings_api.py and README_platform.md). The
``editable`` flag records which could in principle be hot-reloaded; today none
are changed through the API.
"""

from __future__ import annotations

import os
from typing import Dict, List, Optional

# Categories: llm, shodan, nvd, scope, bypass, paths, server
#
# Each spec: key, category, description, default, sensitive, editable
_SPECS: List[dict] = [
    # ---- llm ----
    {"key": "LLM_BACKEND", "category": "llm",
     "description": "Which LLM backend to use (openai | mcp | none).",
     "default": "none", "sensitive": False, "editable": False},
    {"key": "LLM_DRY_RUN", "category": "llm",
     "description": "If set, LLM calls are stubbed and never hit the network.",
     "default": "", "sensitive": False, "editable": False},
    {"key": "OPENAI_API_KEY", "category": "llm",
     "description": "OpenAI API key used by the chat assistant and AI recon.",
     "default": "", "sensitive": True, "editable": False},
    {"key": "OPENAI_BASE_URL", "category": "llm",
     "description": "Override the OpenAI API base URL (for a proxy / local model).",
     "default": "https://api.openai.com/v1", "sensitive": False, "editable": False},
    {"key": "OPENAI_MODEL", "category": "llm",
     "description": "Default OpenAI model id.",
     "default": "gpt-4o-mini", "sensitive": False, "editable": False},
    # ---- shodan ----
    {"key": "SHODAN_API_KEY", "category": "shodan",
     "description": "Shodan API key for host intel lookups.",
     "default": "", "sensitive": True, "editable": False},
    # ---- nvd / intel ----
    {"key": "NVD_API_KEY", "category": "nvd",
     "description": "NVD API key for faster CVE lookups (higher rate limit).",
     "default": "", "sensitive": True, "editable": False},
    {"key": "NVD_RATE_LIMIT", "category": "nvd",
     "description": "Requests/sec cap for NVD lookups.",
     "default": "0.5", "sensitive": False, "editable": True},
    {"key": "OTX_API_KEY", "category": "nvd",
     "description": "AlienVault OTX API key (optional threat-intel enrichment).",
     "default": "", "sensitive": True, "editable": False},
    {"key": "RECON_NVD_OFFLINE", "category": "nvd",
     "description": "If set, CVE lookups use only the bundled fallback (no network).",
     "default": "", "sensitive": False, "editable": False},
    {"key": "RECON_NVD_CACHE_DIR", "category": "nvd",
     "description": "Directory for the CVE lookup cache.",
     "default": "<reports>/nvd_cache", "sensitive": False, "editable": False},
    # ---- scope ----
    {"key": "RECON_SCOPE_PATH", "category": "scope",
     "description": "Path to the default scope JSON loaded on startup.",
     "default": "<project>/scope/current.json", "sensitive": False, "editable": False},
    {"key": "RECON_SCOPE_DIR", "category": "scope",
     "description": "Directory holding saved scope files.",
     "default": "<project>/scope", "sensitive": False, "editable": False},
    # ---- bypass ----
    {"key": "RECON_BYPASS_MAX_MINUTES", "category": "bypass",
     "description": "Hard cap (minutes) on how long the scope bypass can stay on.",
     "default": "480", "sensitive": False, "editable": False},
    {"key": "RECON_BYPASS_AUDIT_STRICT", "category": "bypass",
     "description": "If set, a failed bypass-audit write raises instead of being swallowed.",
     "default": "", "sensitive": False, "editable": False},
    {"key": "RECON_SCOPE_AUDIT_LOG", "category": "bypass",
     "description": "Path to the scope-override audit log.",
     "default": "<reports>/scope_overrides.jsonl", "sensitive": False, "editable": False},
    # ---- paths ----
    {"key": "RECON_REPORTS_DIR", "category": "paths",
     "description": "Directory for all JSONL stores (findings, assets, workspaces, ...).",
     "default": "<project>/reports", "sensitive": False, "editable": False},
    {"key": "RECON_FRONTEND_DIR", "category": "paths",
     "description": "Directory served as the static frontend.",
     "default": "<project>/frontend", "sensitive": False, "editable": False},
    {"key": "RECON_SEARCH_DB", "category": "paths",
     "description": "SQLite DB path for the crawler/search index.",
     "default": "<reports>/search.db", "sensitive": False, "editable": False},
    {"key": "RECON_SCANNERS_DIR", "category": "paths",
     "description": "Directory holding the external scanner tools.",
     "default": "<project>/tools/scanners", "sensitive": False, "editable": False},
    {"key": "RECON_FUZZER_PATH", "category": "paths",
     "description": "Path to the fuzzer wordlist / binary.",
     "default": "", "sensitive": False, "editable": False},
    {"key": "RECON_PENDING_FINDINGS", "category": "paths",
     "description": "Path the orchestrator writes findings to when the API is unreachable.",
     "default": "<reports>/pending_findings.jsonl", "sensitive": False, "editable": False},
    {"key": "RECON_CHAT_HISTORY", "category": "paths",
     "description": "Path for persisted chat history.",
     "default": "<reports>/chat_history.jsonl", "sensitive": False, "editable": False},
    # ---- server ----
    {"key": "PORT", "category": "server",
     "description": "Port the backend listens on.",
     "default": "8000", "sensitive": False, "editable": False},
    {"key": "RECON_SUITE_URL", "category": "server",
     "description": "Base URL the MCP server / orchestrator uses to reach the API.",
     "default": "http://127.0.0.1:8000", "sensitive": False, "editable": False},
    {"key": "MCP_TRANSPORT", "category": "server",
     "description": "MCP transport (stdio | http).",
     "default": "stdio", "sensitive": False, "editable": False},
    {"key": "MCP_BACKEND_MODE", "category": "server",
     "description": "How the MCP server reaches the backend (http | inproc).",
     "default": "http", "sensitive": False, "editable": False},
    {"key": "MCP_HTTP_HOST", "category": "server",
     "description": "Host the MCP HTTP transport binds to.",
     "default": "127.0.0.1", "sensitive": False, "editable": False},
    {"key": "MCP_HTTP_PORT", "category": "server",
     "description": "Port the MCP HTTP transport binds to.",
     "default": "8765", "sensitive": False, "editable": False},
    {"key": "MCP_SERVER_CMD", "category": "server",
     "description": "Command used to launch the MCP server (for client configs).",
     "default": "", "sensitive": False, "editable": False},
    {"key": "RECON_VERSIONS_INSECURE", "category": "server",
     "description": "If set, the version scanner skips TLS verification.",
     "default": "", "sensitive": False, "editable": False},
    {"key": "RECON_VERSIONS_MAX_FINDINGS", "category": "server",
     "description": "Cap on findings emitted per version scan.",
     "default": "200", "sensitive": False, "editable": False},
]

CATEGORIES = ("llm", "shodan", "nvd", "scope", "bypass", "paths", "server")


def _mask(value: str) -> str:
    """Mask a sensitive value: ***<last-4>, or 'not set'."""
    if not value:
        return "not set"
    if len(value) <= 4:
        return "***"
    return "***" + value[-4:]


def _render(spec: dict) -> dict:
    raw = os.environ.get(spec["key"])
    is_set = raw is not None and raw != ""
    if spec["sensitive"]:
        current = _mask(raw or "")
    else:
        current = raw if is_set else spec["default"]
    return {
        "key": spec["key"],
        "category": spec["category"],
        "description": spec["description"],
        "current": current,
        "default": spec["default"],
        "sensitive": spec["sensitive"],
        "editable": spec["editable"],
        "is_set": is_set,
    }


def list_settings() -> List[dict]:
    """All settings, as rendered dicts (current value read live)."""
    return [_render(s) for s in _SPECS]


def grouped() -> Dict[str, List[dict]]:
    """Settings grouped by category, in CATEGORIES order."""
    out: Dict[str, List[dict]] = {c: [] for c in CATEGORIES}
    for s in _SPECS:
        out.setdefault(s["category"], []).append(_render(s))
    return out


def get_setting(key: str) -> Optional[dict]:
    for s in _SPECS:
        if s["key"] == key:
            return _render(s)
    return None
