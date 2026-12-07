#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""models.py -- pydantic models for the AI Engagement Runner.

Everything that enters the runner from the outside (a start request, an approval
decision, a compose request) passes through one of these first. The ``Run`` and
``StepRecord`` models double as the on-disk shape (see store.py).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

# ---------------------------------------------------------------------------
# Run modes and lifecycle
# ---------------------------------------------------------------------------
# plan_only              -- compose + record a plan, execute nothing
# approve_each           -- every step waits for a human OK (safest live mode)
# autonomous_with_marks  -- safe tools run; the only destructive tools allowed
#                           without approval are finding "marks"; everything else
#                           still pauses for approval
# autonomous             -- safe tools run; destructive tools still pause
RunMode = Literal["plan_only", "approve_each", "autonomous_with_marks", "autonomous"]
RUN_MODES = ("plan_only", "approve_each", "autonomous_with_marks", "autonomous")

RunStatus = Literal[
    "planning", "waiting_approval", "running", "paused",
    "completed", "stopped", "failed",
]

# Budget caps -- hard ceilings the runner will never exceed regardless of input.
DEFAULT_MAX_MINUTES, CAP_MAX_MINUTES = 30, 240
DEFAULT_MAX_LLM_CALLS, CAP_MAX_LLM_CALLS = 40, 200
DEFAULT_MAX_TOOL_CALLS, CAP_MAX_TOOL_CALLS = 60, 300


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clamp(value: Optional[int], default: int, cap: int) -> int:
    try:
        v = int(value) if value is not None else default
    except (TypeError, ValueError):
        v = default
    return max(1, min(v, cap))


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
class RunConfig(BaseModel):
    """Validated, clamped run configuration. Budgets are always within caps."""

    model_config = ConfigDict(extra="ignore")

    engagement_id: str
    mode: RunMode = "approve_each"
    max_minutes: int = DEFAULT_MAX_MINUTES
    max_llm_calls: int = DEFAULT_MAX_LLM_CALLS
    max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS
    pause_on_critical: bool = True

    @field_validator("max_minutes")
    @classmethod
    def _mm(cls, v: int) -> int:
        return _clamp(v, DEFAULT_MAX_MINUTES, CAP_MAX_MINUTES)

    @field_validator("max_llm_calls")
    @classmethod
    def _ml(cls, v: int) -> int:
        return _clamp(v, DEFAULT_MAX_LLM_CALLS, CAP_MAX_LLM_CALLS)

    @field_validator("max_tool_calls")
    @classmethod
    def _mt(cls, v: int) -> int:
        return _clamp(v, DEFAULT_MAX_TOOL_CALLS, CAP_MAX_TOOL_CALLS)


class StartBody(BaseModel):
    """Body for POST /api/engagements/{id}/run_ai and POST /api/ai_runner/runs."""

    model_config = ConfigDict(extra="ignore")

    mode: RunMode = "approve_each"
    max_minutes: Optional[int] = None
    max_llm_calls: Optional[int] = None
    max_tool_calls: Optional[int] = None
    pause_on_critical: bool = True


class ComposeBody(BaseModel):
    """Body for POST /api/engagements/{id}/ai_compose."""

    model_config = ConfigDict(extra="ignore")

    description: str = Field(default="", max_length=4000)
    dry_run: bool = True


class ApproveBody(BaseModel):
    """Body for POST /api/ai_runner/runs/{id}/approve."""

    model_config = ConfigDict(extra="ignore")

    approved: bool = True
    note: str = Field(default="", max_length=2000)


# ---------------------------------------------------------------------------
# Steps and runs
# ---------------------------------------------------------------------------
StepOutcome = Literal[
    "proposed", "executed", "skipped", "denied",
    "awaiting_approval", "approved", "rejected", "error",
]


class StepRecord(BaseModel):
    """One proposed (and possibly executed) step of the loop."""

    model_config = ConfigDict(extra="ignore")

    n: int                                   # 1-based step number
    tool: str = ""
    args: Dict[str, Any] = Field(default_factory=dict)
    goal_id: str = ""
    reasoning: str = ""
    verdict: str = ""                        # allow | approve | deny (from validate)
    verdict_reason: str = ""
    outcome: StepOutcome = "proposed"
    scope_verdict: str = ""                  # in_scope | out_of_scope | bypass_on | n/a
    result_summary: str = ""
    result: Optional[Any] = None
    critical: bool = False
    note: str = ""                           # approval/rejection note, error text
    started_at: str = Field(default_factory=now_iso)
    duration_ms: Optional[int] = None


class Run(BaseModel):
    """A single autonomous run over one engagement."""

    model_config = ConfigDict(extra="ignore")

    id: str                                  # run_<10hex>
    engagement_id: str
    status: RunStatus = "planning"
    config: RunConfig
    plan: List[Dict[str, Any]] = Field(default_factory=list)
    steps: List[StepRecord] = Field(default_factory=list)
    started_at: str = Field(default_factory=now_iso)
    ended_at: Optional[str] = None
    pending_approval: Optional[Dict[str, Any]] = None
    budget_used: Dict[str, int] = Field(
        default_factory=lambda: {"llm_calls": 0, "tool_calls": 0, "seconds": 0}
    )
    stop_reason: str = ""
    error: Optional[str] = None
    workspace_id: Optional[str] = None

    def public(self) -> dict:
        """Full JSON-able view (what the detail endpoint returns)."""
        return self.model_dump()

    def brief(self) -> dict:
        """Compact view for list/active endpoints."""
        return {
            "id": self.id,
            "engagement_id": self.engagement_id,
            "status": self.status,
            "mode": self.config.mode,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "budget_used": dict(self.budget_used),
            "budget_caps": {
                "max_minutes": self.config.max_minutes,
                "max_llm_calls": self.config.max_llm_calls,
                "max_tool_calls": self.config.max_tool_calls,
            },
            "steps": len(self.steps),
            "stop_reason": self.stop_reason,
            "error": self.error,
            "pending_approval": self.pending_approval,
        }
