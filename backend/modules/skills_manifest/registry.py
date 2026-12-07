#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
registry.py - a read-only inventory of the capabilities the suite exposes.

These are the suite's OWN tools (scanners, recon, reporting, platform), not
Claude-skills. The list is hardcoded here; the API in
backend/routes/skills_api.py is a thin read-only view over it.

Each entry:
    id              dotted capability id, e.g. "scanner.sqli"
    kind            one of KINDS (scanner, fuzzer, recon, intel, reporting,
                    search, chat, platform, mcp)
    name            human name
    description     one line
    endpoint        the HTTP route that drives it (or "n/a" for non-HTTP)
    requires_scope  whether a loaded scope / in-scope target is needed
    severity_range  the severities its findings can carry ([] if n/a)
    doc_ref         a README to read for detail
"""

from __future__ import annotations

from typing import List, Optional

KINDS = (
    "scanner", "fuzzer", "recon", "intel", "reporting",
    "search", "chat", "platform", "mcp",
)

SKILLS: List[dict] = [
    # ---- scanners (5) ----
    {"id": "scanner.sqli", "kind": "scanner", "name": "SQL Injection Scanner",
     "description": "Error/boolean/time-based SQLi probes with DB-signature detection.",
     "endpoint": "POST /api/scanners/sqli", "requires_scope": True,
     "severity_range": ["medium", "critical"], "doc_ref": "/README_backend.md"},
    {"id": "scanner.xss", "kind": "scanner", "name": "XSS Scanner",
     "description": "Reflected and stored cross-site-scripting probes with context analysis.",
     "endpoint": "POST /api/scanners/xss", "requires_scope": True,
     "severity_range": ["low", "high"], "doc_ref": "/README_backend.md"},
    {"id": "scanner.port", "kind": "scanner", "name": "Port Scanner",
     "description": "TCP connect scan of authorized hosts with service banner grab.",
     "endpoint": "POST /api/scanners/port", "requires_scope": True,
     "severity_range": ["info", "medium"], "doc_ref": "/README_backend.md"},
    {"id": "scanner.prompt_injection", "kind": "scanner", "name": "Prompt Injection Scanner",
     "description": "Probes LLM-backed endpoints for prompt-injection and jailbreak susceptibility.",
     "endpoint": "POST /api/scanners/prompt_injection", "requires_scope": True,
     "severity_range": ["medium", "high"], "doc_ref": "/README_backend.md"},
    {"id": "scanner.headers", "kind": "scanner", "name": "Security Headers Scanner",
     "description": "Checks a target for missing/weak security response headers.",
     "endpoint": "POST /api/scanners/headers", "requires_scope": True,
     "severity_range": ["info", "medium"], "doc_ref": "/README_backend.md"},
    # ---- fuzzer ----
    {"id": "fuzzer.paths", "kind": "fuzzer", "name": "Content/Path Fuzzer",
     "description": "Wordlist-driven path and parameter fuzzing with response diffing.",
     "endpoint": "POST /api/fuzzer/run", "requires_scope": True,
     "severity_range": ["info", "high"], "doc_ref": "/README_backend.md"},
    # ---- owasp ----
    {"id": "owasp.top10", "kind": "scanner", "name": "OWASP Top 10 Hunter",
     "description": "Runs the OWASP Top 10 (2021) A01-A10 category checks against a target.",
     "endpoint": "POST /api/owasp/scan", "requires_scope": True,
     "severity_range": ["info", "critical"], "doc_ref": "/README_owasp.md"},
    # ---- versions / intel ----
    {"id": "intel.versions", "kind": "intel", "name": "Version & CVE Mapper",
     "description": "Fingerprints components, maps versions to CVEs and grades A-F by worst CVSS.",
     "endpoint": "POST /api/versions/scan", "requires_scope": True,
     "severity_range": ["low", "critical"], "doc_ref": "/README_versions.md"},
    {"id": "intel.shodan", "kind": "intel", "name": "Shodan Lookup",
     "description": "Pulls host intel (open ports, services, banners) from Shodan.",
     "endpoint": "POST /api/recon/shodan", "requires_scope": True,
     "severity_range": ["info", "high"], "doc_ref": "/README_recon.md"},
    # ---- dorks ----
    {"id": "recon.dorks", "kind": "recon", "name": "Dork Builder",
     "description": "Builds Google/Bing dork queries for a domain across categories.",
     "endpoint": "POST /api/dorks/build", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_dorks.md"},
    # ---- recon (subdork) ----
    {"id": "recon.subdork", "kind": "recon", "name": "Subdomain Enumeration",
     "description": "Passive (and optional brute-force) subdomain discovery with scope verdicts.",
     "endpoint": "POST /api/recon/subdomains", "requires_scope": True,
     "severity_range": ["info", "info"], "doc_ref": "/README_recon.md"},
    # ---- crawler / search ----
    {"id": "search.crawler", "kind": "search", "name": "Site Crawler & Index",
     "description": "Crawls in-scope hosts, indexes pages (FTS5) and categorizes content.",
     "endpoint": "POST /api/search/crawl", "requires_scope": True,
     "severity_range": [], "doc_ref": "/README_search.md"},
    {"id": "search.query", "kind": "search", "name": "Full-Text Search",
     "description": "Full-text search over crawled/indexed pages and documents.",
     "endpoint": "GET /api/search", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_search.md"},
    # ---- reporting ----
    {"id": "reporting.mark", "kind": "reporting", "name": "Mark for Deeper Testing",
     "description": "Flags a finding for follow-up with a priority, plan and note log.",
     "endpoint": "POST /api/reports/mark", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_reports.md"},
    {"id": "reporting.export", "kind": "reporting", "name": "Report Export",
     "description": "Exports findings + marks as JSON, Markdown or HTML.",
     "endpoint": "GET /api/reports/export", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_reports.md"},
    # ---- chat ----
    {"id": "chat.assistant", "kind": "chat", "name": "Recon Chat Assistant",
     "description": "LLM assistant with recon context (findings, scope) for triage and planning.",
     "endpoint": "POST /api/chat", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_backend.md"},
    # ---- mcp ----
    {"id": "mcp.server", "kind": "mcp", "name": "MCP Server",
     "description": "Exposes the suite's tools/resources/prompts over MCP for Codex/Claude Desktop.",
     "endpoint": "n/a (stdio / mcp)", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_mcp.md"},
    # ---- platform (this agent's own layer) ----
    {"id": "platform.workspaces", "kind": "platform", "name": "Workspaces",
     "description": "Logical isolation per engagement; one workspace active at a time.",
     "endpoint": "GET /api/workspaces", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_platform.md"},
    {"id": "platform.assets", "kind": "platform", "name": "Assets Inventory",
     "description": "Unified, deduped view of discovered entities across all modules.",
     "endpoint": "GET /api/assets", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_platform.md"},
    {"id": "platform.notifications", "kind": "platform", "name": "Notifications",
     "description": "Event bus + SSE stream for nudges (findings, jobs, scope, engagements).",
     "endpoint": "GET /api/notifications", "requires_scope": False,
     "severity_range": [], "doc_ref": "/README_platform.md"},
]


def list_skills(kind: Optional[str] = None) -> List[dict]:
    if kind is None:
        return [dict(s) for s in SKILLS]
    return [dict(s) for s in SKILLS if s.get("kind") == kind]


def get_skill(skill_id: str) -> Optional[dict]:
    for s in SKILLS:
        if s.get("id") == skill_id:
            return dict(s)
    return None


def kinds() -> List[str]:
    """Distinct kinds present, in a stable order."""
    seen = []
    for s in SKILLS:
        if s["kind"] not in seen:
            seen.append(s["kind"])
    return seen
