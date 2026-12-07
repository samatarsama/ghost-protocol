#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools_catalog.py -- the hard whitelist of tools the AI runner may call.

This module is the single source of truth for *what the autonomous driver is
allowed to do*. Three sets split every known tool into tiers:

* ``SAFE_TOOLS``       -- non-destructive, already scope-gated: execute without
                          approval in autonomous modes.
* ``DESTRUCTIVE_TOOLS``-- write/publish/state-change: require a human OK even in
                          autonomous mode (one narrow exception: finding "marks"
                          in the ``autonomous_with_marks`` mode).
* ``FORBIDDEN_TOOLS``  -- never callable by the AI, in any mode.

Tools that are not in ``SAFE_TOOLS ∪ DESTRUCTIVE_TOOLS`` are denied by default
(deny-by-omission). Scope-bypass endpoints, DELETE routes, settings and audit
purges are simply never listed here, so the runner has no manifest entry to
dispatch them -- see ``TOOL_MANIFEST``.

``validate_tool_call(name, args, run_mode)`` returns ``(decision, reason)`` where
decision is ``"allow"``, ``"approve"`` or ``"deny"``.
"""
from __future__ import annotations

import os
import sys
from typing import Any, Dict, Optional, Tuple

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)


# ---------------------------------------------------------------------------
# The tiers
# ---------------------------------------------------------------------------
SAFE_TOOLS = {
    "scope_get", "scope_check", "scope_example",
    "recon_dorks", "recon_subdomains", "recon_shodan",
    "scanner_portscan", "scanner_sqli", "scanner_xss", "scanner_promptinject", "scanner_fuzzer",
    "owasp_scan", "version_scan", "cve_lookup",
    "search_crawl", "search_query", "search_get_page", "search_hosts", "search_overview",
    "search_subdomains", "search_documents", "search_metadata", "search_links", "search_snapshots",
    "modkit_list", "modkit_get",
    # modkit_run is special-cased below: safe iff kind in
    # {auxiliary, discovery, vuln_check, config_audit}; poc kind -> destructive.
    "reports_list", "reports_get", "reports_stats",
    "repeater_send",   # scope-gated at the route layer
    "chat_send",
    "engagement_get", "engagement_list",
    "workspace_current", "workspace_list",
    "asset_list", "asset_stats",
    "job_list", "job_get", "job_wait",
    "audit_traffic_tail", "audit_commands_tail", "audit_llm_tail",
    "skills_list",
}

DESTRUCTIVE_TOOLS = {
    "reports_mark", "reports_update_mark",
    "search_add_observation", "search_update_observation",
    "notification_publish",
    "engagement_set_status", "engagement_add_goal", "engagement_load_scope",
    "workspace_activate", "scope_load",
    "asset_import",        # writes to the assets store
    "modkit_run_poc",      # synthetic marker; dispatched when modkit_run is a poc kind
    "repeater_save",
}

FORBIDDEN_TOOLS = {
    # Never callable by AI, regardless of mode. These have no manifest entry
    # either, so even a bug that let one past here could not be dispatched.
    "scope_bypass_toggle", "scope_set_bypass", "scope_bypass",
    "settings_update", "audit_purge", "engagement_delete", "report_delete",
}

# The special marker modkit_run collapses to when the target module is a poc.
MODKIT_RUN = "modkit_run"
MODKIT_POC_MARKER = "modkit_run_poc"
# modkit kinds that are safe to run without approval.
SAFE_MODKIT_KINDS = {"auxiliary", "discovery", "vuln_check", "config_audit"}


# ---------------------------------------------------------------------------
# HTTP dispatch manifest
# ---------------------------------------------------------------------------
# Maps each dispatchable tool to the suite's own HTTP API. ``target_args`` names
# the argument keys that bind the call to a target; the runner feeds those to
# scope.require_in_scope *before* dispatch (invariant #1). A tool with an empty
# ``target_args`` is not target-bound (scope check is n/a). ``path`` may carry
# ``{placeholders}`` filled from args; ``query`` args go on the query string;
# everything else in ``args`` becomes the JSON body for POST/PATCH.
#
# NOTE: scope-bypass, DELETE, settings and audit-purge routes are deliberately
# absent. Deny-by-omission: no manifest entry means nothing to dispatch.
TOOL_MANIFEST: Dict[str, dict] = {
    # --- scope (read) ---
    "scope_get":        {"method": "GET",  "path": "/api/scope"},
    "scope_check":      {"method": "POST", "path": "/api/scope/check",
                         "target_args": {"host": "host", "port": "port", "url": "url"}},
    "scope_example":    {"method": "GET",  "path": "/api/scope/example"},
    # --- recon ---
    "recon_dorks":      {"method": "POST", "path": "/api/recon/dorks",
                         "target_args": {"host": "domain"}},
    "recon_subdomains": {"method": "POST", "path": "/api/recon/subdomains",
                         "target_args": {"host": "domain"}},
    "recon_shodan":     {"method": "POST", "path": "/api/recon/shodan",
                         "target_args": {"host": "target"}},
    # --- scanners ---
    "scanner_portscan": {"method": "POST", "path": "/api/scanners/portscan",
                         "target_args": {"host": "host"}},
    "scanner_sqli":     {"method": "POST", "path": "/api/scanners/sqli",
                         "target_args": {"url": "url"}},
    "scanner_xss":      {"method": "POST", "path": "/api/scanners/xss",
                         "target_args": {"url": "url"}},
    "scanner_promptinject": {"method": "POST", "path": "/api/scanners/promptinject",
                             "target_args": {"url": "url"}},
    "scanner_fuzzer":   {"method": "POST", "path": "/api/fuzzer/run",
                         "target_args": {"url": "url"}},
    # --- owasp / versions / cve ---
    "owasp_scan":       {"method": "POST", "path": "/api/owasp/scan",
                         "target_args": {"url": "url"}},
    "version_scan":     {"method": "POST", "path": "/api/versions/scan",
                         "target_args": {"url": "url"}},
    "cve_lookup":       {"method": "POST", "path": "/api/versions/lookup"},
    # --- search (read-only) ---
    "search_crawl":     {"method": "POST", "path": "/api/search/crawl",
                         "target_args": {"url": "url", "host": "host"}},
    "search_query":     {"method": "POST", "path": "/api/search/query"},
    "search_get_page":  {"method": "GET",  "path": "/api/search/page",
                         "query": ("url",), "target_args": {"url": "url"}},
    "search_hosts":     {"method": "GET",  "path": "/api/search/hosts"},
    "search_overview":  {"method": "GET",  "path": "/api/search/overview"},
    "search_subdomains": {"method": "GET", "path": "/api/search/subdomains"},
    "search_documents": {"method": "GET",  "path": "/api/search/documents"},
    "search_metadata":  {"method": "GET",  "path": "/api/search/metadata"},
    "search_links":     {"method": "GET",  "path": "/api/search/links"},
    "search_snapshots": {"method": "GET",  "path": "/api/search/snapshots"},
    # --- modkit ---
    "modkit_list":      {"method": "GET",  "path": "/api/modkit/modules"},
    "modkit_get":       {"method": "GET",  "path": "/api/modkit/modules/{module_id}"},
    "modkit_run":       {"method": "POST", "path": "/api/modkit/run"},
    "modkit_run_poc":   {"method": "POST", "path": "/api/modkit/run"},
    # --- reports ---
    "reports_list":     {"method": "GET",  "path": "/api/reports"},
    "reports_get":      {"method": "GET",  "path": "/api/reports/{finding_id}"},
    "reports_stats":    {"method": "GET",  "path": "/api/reports/stats"},
    "reports_mark":     {"method": "POST", "path": "/api/reports/mark"},
    "reports_update_mark": {"method": "PATCH", "path": "/api/reports/mark/{mark_id}"},
    # --- repeater (scope-gated downstream) ---
    "repeater_send":    {"method": "POST", "path": "/api/repeater/send",
                         "target_args": {"url": "url"}},
    "repeater_save":    {"method": "POST", "path": "/api/repeater/requests"},
    # --- search observations ---
    "search_add_observation":    {"method": "POST",  "path": "/api/search/findings"},
    "search_update_observation": {"method": "PATCH", "path": "/api/search/findings/{obs_id}"},
    # --- chat ---
    "chat_send":        {"method": "POST", "path": "/api/chat"},
    # --- engagements ---
    "engagement_get":   {"method": "GET",  "path": "/api/engagements/{engagement_id}"},
    "engagement_list":  {"method": "GET",  "path": "/api/engagements"},
    "engagement_set_status": {"method": "POST", "path": "/api/engagements/{engagement_id}/status"},
    "engagement_add_goal":   {"method": "POST", "path": "/api/engagements/{engagement_id}/goals"},
    "engagement_load_scope": {"method": "POST", "path": "/api/engagements/{engagement_id}/load_scope"},
    # --- notifications / assets / workspaces / skills ---
    "notification_publish": {"method": "POST", "path": "/api/notifications"},
    "asset_list":       {"method": "GET",  "path": "/api/assets"},
    "asset_stats":      {"method": "GET",  "path": "/api/assets/stats"},
    "asset_import":     {"method": "POST", "path": "/api/assets/import"},
    "workspace_current": {"method": "GET", "path": "/api/workspaces/current"},
    "workspace_list":   {"method": "GET",  "path": "/api/workspaces"},
    "workspace_activate": {"method": "POST", "path": "/api/workspaces/{ws_id}/activate"},
    "skills_list":      {"method": "GET",  "path": "/api/skills"},
    "scope_load":       {"method": "POST", "path": "/api/scope"},
    # --- audit tails / jobs ---
    "audit_traffic_tail":  {"method": "GET", "path": "/api/audit/traffic"},
    "audit_commands_tail": {"method": "GET", "path": "/api/audit/commands"},
    "audit_llm_tail":      {"method": "GET", "path": "/api/audit/llm"},
    "job_list":         {"method": "GET",  "path": "/api/jobs"},
    "job_get":          {"method": "GET",  "path": "/api/jobs/{job_id}"},
}


def _modkit_kind(module_id: str) -> Optional[str]:
    """Best-effort lookup of a modkit module's declared kind.

    Prefers the live registry META; falls back to the ``kind/name`` id prefix so
    the poc gate still holds even if the registry is unavailable.
    """
    try:
        from modules.modkit import registry  # type: ignore

        registry.ensure_discovered()
        return registry.get_module(module_id).META.kind
    except Exception:  # noqa: BLE001 - never let a lookup failure open the gate
        pass
    prefix = (module_id or "").split("/", 1)[0].strip().lower()
    return prefix or None


def is_poc_modkit(args: Dict[str, Any]) -> bool:
    """True when a modkit_run call targets a poc-kind module (treated destructive)."""
    module_id = str((args or {}).get("module_id") or "")
    return _modkit_kind(module_id) == "poc"


def resolve_tool(name: str, args: Dict[str, Any]) -> str:
    """Collapse modkit_run to its effective tool name for dispatch/validation.

    A ``modkit_run`` that targets a poc module becomes the ``modkit_run_poc``
    marker so the destructive tier applies; otherwise it stays ``modkit_run``.
    """
    if name == MODKIT_RUN and is_poc_modkit(args):
        return MODKIT_POC_MARKER
    return name


def validate_tool_call(
    name: str, args: Optional[Dict[str, Any]], run_mode: str
) -> Tuple[str, str]:
    """Decide whether a proposed tool call may run.

    Returns ``(decision, reason)``:
      * ``("deny", ...)``    -- forbidden, unknown, or not on the whitelist.
      * ``("approve", ...)`` -- destructive: needs a human OK before it runs.
      * ``("allow", ...)``   -- may execute now.

    Rules:
      * deny if ``name`` is forbidden or outside SAFE ∪ DESTRUCTIVE.
      * modkit_run with a poc-kind module is treated as destructive.
      * destructive + ``approve_each``          -> approve.
      * destructive + ``autonomous_with_marks`` -> allow ONLY finding marks;
        everything else destructive -> approve.
      * destructive + ``autonomous``            -> approve.
      * safe tools always allow (scope is still enforced separately by the
        runner before dispatch).
    """
    args = args or {}
    if not name or not isinstance(name, str):
        return "deny", "missing tool name"
    if name in FORBIDDEN_TOOLS:
        return "deny", f"tool {name!r} is forbidden for the AI runner"
    if run_mode == "plan_only":
        # plan_only composes/records a plan and executes nothing at all.
        return "deny", "plan_only mode executes nothing"

    effective = resolve_tool(name, args)

    # modkit_run that is NOT a poc kind is a safe, scope-gated detection run.
    if effective == MODKIT_RUN:
        return "allow", "safe (non-poc modkit module)"

    if effective in SAFE_TOOLS:
        if effective == "search_crawl":
            # Always safe, but flagged high-visibility for the audit trail.
            return "allow", "crawl initiated"
        return "allow", "safe"

    if effective in DESTRUCTIVE_TOOLS:
        if run_mode == "plan_only":
            return "deny", "plan_only mode executes nothing"
        if run_mode == "autonomous_with_marks":
            # Only finding marks may run unattended in this mode.
            if effective in ("reports_mark", "reports_update_mark"):
                return "allow", "destructive: mark allowed in autonomous_with_marks"
            return "approve", "destructive"
        # approve_each and autonomous both pause destructive tools.
        return "approve", "destructive"

    return "deny", f"tool {name!r} is not on the AI runner whitelist"


def tool_manifest_summary() -> list:
    """A compact manifest the planner shows the LLM: name, tier, target args."""
    out = []
    for name in sorted(SAFE_TOOLS | DESTRUCTIVE_TOOLS):
        if name == MODKIT_POC_MARKER:
            continue  # internal marker, not a name the LLM proposes
        entry = TOOL_MANIFEST.get(name, {})
        out.append({
            "tool": name,
            "tier": "safe" if name in SAFE_TOOLS else "destructive",
            "target_args": sorted((entry.get("target_args") or {}).values()),
        })
    # modkit_run is what the LLM actually names; expose it explicitly.
    out.append({"tool": MODKIT_RUN, "tier": "safe/destructive (poc=destructive)",
                "target_args": []})
    return out
