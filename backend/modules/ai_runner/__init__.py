"""AI Engagement Runner.

An autonomous driver that takes an engagement (goals + a loaded scope), composes
a plan with the LLM, and then runs the recon framework itself: each step the LLM
proposes a single structured tool call, the runner validates it against a hard
whitelist, enforces scope *before* every target-bound tool, dispatches the call
through the suite's own HTTP API as ``actor="agent"``, and records everything.

The safety model lives in :mod:`tools_catalog` (what the AI may and may not call)
and in :mod:`runner` (budgets, approval gates, immediate stop, one-run-per-
engagement). Those invariants are baked in -- they are not configurable by the
AI and cannot be toggled off through any tool the runner is given.

Public surface::

    from modules.ai_runner import (
        tools_catalog, planner, runner, store, models,
    )
"""
from __future__ import annotations

from . import models, planner, runner, store, tools_catalog  # noqa: F401

__all__ = ["models", "planner", "runner", "store", "tools_catalog"]
