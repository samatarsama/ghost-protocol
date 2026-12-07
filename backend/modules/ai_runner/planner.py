#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""planner.py -- the LLM-facing half of the runner.

Two coroutines wrap ``backend.llm.ask_llm``:

* ``compose_engagement_plan`` -- turn a free-text description + an authorized
  scope into a structured draft engagement (name, goals ...).
* ``pick_next_step`` -- given the engagement state and recent results, choose the
  single next tool call that advances the most urgent incomplete goal.

Both ask for STRICT JSON and parse it defensively. ``pick_next_step`` retries
once with a "fix the JSON" nudge before giving up. Every call tags the LLM record
with ``source="ai_runner.compose"`` / ``"ai_runner.next_step"`` for traceability.

The LLM never executes anything here: it only *proposes*. Enforcement (whitelist,
scope, budgets, approval) happens in runner.py -- a malformed or malicious
proposal can at worst be denied.
"""
from __future__ import annotations

import json
import os
import re
import sys
from typing import Any, Dict, List, Optional

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from llm import ask_llm  # noqa: E402

# ---------------------------------------------------------------------------
# System prompts (documented verbatim in README_ai_runner.md)
# ---------------------------------------------------------------------------
COMPOSE_SYSTEM = (
    "You are a security engagement planner. Given a brief description and an "
    "authorized scope, produce a JSON engagement with: name, description, "
    "category, goals[{title, kind, target, required_count}]. Only propose "
    "targets within the scope hosts/url_prefixes. Return STRICT JSON, no prose."
)

NEXT_STEP_SYSTEM = (
    "You are a security engagement runner. Given the engagement, its goals, "
    "recent tool results, pick the single next tool call that advances the most "
    "urgent incomplete goal. Return STRICT JSON: {\"tool\": \"...\", "
    "\"args\": {...}, \"goal_id\": \"...\", \"reasoning\": \"...\", "
    "\"done\": false}. Set done=true only when all goals satisfied. Available "
    "tools and their input schemas are listed."
)

_FIX_JSON_NUDGE = (
    "\n\nYour previous reply was not valid JSON. Reply again with ONLY the JSON "
    "object described above -- no prose, no markdown fences, nothing else."
)

_VALID_CATEGORIES = {
    "recon", "web", "api", "mobile", "cloud", "network",
    "payments", "admin", "privesc", "general",
}
_VALID_GOAL_KINDS = {"recon", "scan", "manual", "finding_count", "custom"}


class PlannerError(Exception):
    """Raised when the LLM output cannot be parsed into the expected structure."""


# ---------------------------------------------------------------------------
# JSON extraction
# ---------------------------------------------------------------------------
def _extract_json(text: str) -> Any:
    """Parse a JSON object out of an LLM reply, tolerating ```json fences / prose.

    Raises PlannerError when nothing parseable is found.
    """
    if text is None:
        raise PlannerError("empty LLM response")
    s = str(text).strip()
    if not s:
        raise PlannerError("empty LLM response")
    # Strip a leading/trailing code fence if present.
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", s, re.DOTALL)
    if fence:
        s = fence.group(1).strip()
    try:
        return json.loads(s)
    except ValueError:
        pass
    # Fall back to the first balanced {...} span.
    start = s.find("{")
    if start != -1:
        depth = 0
        for i in range(start, len(s)):
            if s[i] == "{":
                depth += 1
            elif s[i] == "}":
                depth -= 1
                if depth == 0:
                    try:
                        return json.loads(s[start:i + 1])
                    except ValueError:
                        break
    raise PlannerError(f"could not parse JSON from LLM response: {s[:200]!r}")


def _scope_context(scope: Optional[dict]) -> str:
    sc = scope or {}
    return json.dumps({
        "hosts": sc.get("hosts", []),
        "ports": sc.get("ports", []),
        "url_prefixes": sc.get("url_prefixes", []),
        "owner": sc.get("owner", ""),
    }, ensure_ascii=False)


# ---------------------------------------------------------------------------
# compose_engagement_plan
# ---------------------------------------------------------------------------
async def compose_engagement_plan(
    description: str, scope: Optional[dict], prior_findings_count: int = 0,
) -> dict:
    """Compose a draft engagement from a description + scope. Returns a dict with
    name/description/category/goals. Raises PlannerError on unusable output."""
    user = (
        f"Scope (authorized targets only):\n{_scope_context(scope)}\n\n"
        f"Prior findings already recorded: {int(prior_findings_count or 0)}\n\n"
        f"Engagement description:\n{(description or '').strip() or '(none given)'}\n\n"
        "Produce the JSON engagement now."
    )
    raw = await ask_llm(COMPOSE_SYSTEM, user, max_tokens=1200, source="ai_runner.compose")
    data = _extract_json(raw)
    return _normalize_plan(data)


def _normalize_plan(data: Any) -> dict:
    if not isinstance(data, dict):
        raise PlannerError("composed plan is not a JSON object")
    name = str(data.get("name") or "").strip()
    if not name:
        raise PlannerError("composed plan has no name")
    category = str(data.get("category") or "general").strip().lower()
    if category not in _VALID_CATEGORIES:
        category = "general"
    goals_in = data.get("goals") or []
    if not isinstance(goals_in, list):
        raise PlannerError("composed plan goals must be a list")
    goals: List[dict] = []
    for g in goals_in:
        if not isinstance(g, dict):
            continue
        title = str(g.get("title") or "").strip()
        if not title:
            continue
        kind = str(g.get("kind") or "manual").strip().lower()
        if kind not in _VALID_GOAL_KINDS:
            kind = "manual"
        rc = g.get("required_count")
        try:
            rc = int(rc) if rc not in (None, "") else None
            if rc is not None and rc < 1:
                rc = None
        except (TypeError, ValueError):
            rc = None
        goals.append({
            "title": title[:300],
            "kind": kind,
            "target": str(g.get("target") or "").strip(),
            "required_count": rc,
        })
    if not goals:
        raise PlannerError("composed plan produced no usable goals")
    return {
        "name": name[:200],
        "description": str(data.get("description") or "").strip(),
        "category": category,
        "goals": goals,
    }


# ---------------------------------------------------------------------------
# pick_next_step
# ---------------------------------------------------------------------------
async def pick_next_step(
    engagement_state: dict,
    recent_results: List[dict],
    allowed_tools_summary: List[dict],
) -> dict:
    """Ask the LLM for the single next tool call. Returns a normalized proposal
    dict: {tool, args, goal_id, reasoning, done}. Retries once on bad JSON, then
    raises PlannerError."""
    user = _next_step_user(engagement_state, recent_results, allowed_tools_summary)

    raw = await ask_llm(NEXT_STEP_SYSTEM, user, max_tokens=800, source="ai_runner.next_step")
    try:
        return _normalize_step(_extract_json(raw))
    except PlannerError:
        # One retry with an explicit fix-the-JSON nudge.
        raw2 = await ask_llm(
            NEXT_STEP_SYSTEM, user + _FIX_JSON_NUDGE,
            max_tokens=800, source="ai_runner.next_step",
        )
        return _normalize_step(_extract_json(raw2))


def _next_step_user(
    engagement_state: dict, recent_results: List[dict], allowed_tools_summary: List[dict],
) -> str:
    eng = {
        "id": engagement_state.get("id"),
        "name": engagement_state.get("name"),
        "category": engagement_state.get("category"),
        "status": engagement_state.get("status"),
        "goals": [
            {
                "id": g.get("id"),
                "title": g.get("title"),
                "kind": g.get("kind"),
                "target": g.get("target"),
                "done": g.get("done"),
                "required_count": g.get("required_count"),
            }
            for g in (engagement_state.get("goals") or [])
        ],
    }
    recent = recent_results[-8:] if recent_results else []
    return (
        f"Engagement:\n{json.dumps(eng, ensure_ascii=False)}\n\n"
        f"Recent tool results (most recent last):\n"
        f"{json.dumps(recent, ensure_ascii=False)[:4000]}\n\n"
        f"Available tools (name, tier, target args):\n"
        f"{json.dumps(allowed_tools_summary, ensure_ascii=False)}\n\n"
        "Pick the single next tool call now as STRICT JSON."
    )


def _normalize_step(data: Any) -> dict:
    if not isinstance(data, dict):
        raise PlannerError("next-step proposal is not a JSON object")
    done = bool(data.get("done"))
    tool = str(data.get("tool") or "").strip()
    if not done and not tool:
        raise PlannerError("next-step proposal has neither a tool nor done=true")
    args = data.get("args")
    if not isinstance(args, dict):
        args = {}
    return {
        "tool": tool,
        "args": args,
        "goal_id": str(data.get("goal_id") or "").strip(),
        "reasoning": str(data.get("reasoning") or "").strip()[:2000],
        "done": done,
    }
