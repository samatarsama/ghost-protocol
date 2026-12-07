#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
models.py - Pydantic v2 models for the engagements subsystem.

An *engagement* is a named pentest / VDP effort: it has a category, a
lifecycle (draft -> running <-> paused -> completed, archived at any point),
a scope file it runs under, and a list of measurable *goals*. Goals are the
planned sub-tasks; each can name the scanner/tool that should run for it and
collects the job ids and finding ids that count toward it.

Storage works with plain dicts (see store.py). Everything that enters from
the outside passes through these models first.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


Category = Literal[
    "recon", "web", "api", "mobile", "cloud", "network",
    "payments", "admin", "privesc", "general",
]
Status = Literal["draft", "running", "paused", "completed", "archived"]
GoalKind = Literal["recon", "scan", "manual", "finding_count", "custom"]

CATEGORIES = ("recon", "web", "api", "mobile", "cloud", "network",
              "payments", "admin", "privesc", "general")
STATUSES = ("draft", "running", "paused", "completed", "archived")
GOAL_KINDS = ("recon", "scan", "manual", "finding_count", "custom")

# Which status changes are legal. Anything can be archived; an archived
# engagement can be restored to any live status. A draft has to run before
# it can be paused or completed. Setting the status it already has is a no-op.
ALLOWED_TRANSITIONS = {
    "draft":     {"running", "archived"},
    "running":   {"paused", "completed", "archived"},
    "paused":    {"running", "completed", "archived"},
    "completed": {"running", "archived"},
    "archived":  {"draft", "running", "paused", "completed"},
}


def _now_iso() -> str:
    """UTC timestamp, ISO 8601, with a trailing Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_date(value: str) -> date:
    """Parse 'YYYY-MM-DD' or a full ISO datetime into a date. Raises ValueError."""
    text = (value or "").strip()
    if not text:
        raise ValueError("empty date")
    try:
        return date.fromisoformat(text[:10]) if len(text) == 10 else \
            datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        raise ValueError(f"not an ISO date: {value!r}") from None


def _clean_date(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    parse_date(text)  # validates
    return text


def _clean_list(values: Optional[List[str]]) -> List[str]:
    """Strip, drop empties, de-duplicate while keeping order."""
    out: List[str] = []
    for v in values or []:
        s = str(v).strip()
        if s and s not in out:
            out.append(s)
    return out


# --------------------------------------------------------------------------
# Goals
# --------------------------------------------------------------------------

class Goal(BaseModel):
    """One measurable sub-goal / planned sub-task of an engagement."""

    model_config = ConfigDict(extra="ignore")

    id: str                                   # goal_<8-char>
    title: str = Field(min_length=1)          # "Enumerate all public subdomains"
    kind: GoalKind = "manual"
    target: str = ""                          # URL / domain / description
    tool: str = ""                            # scanner/tool to run, e.g. "subdork", "sqli"
    done: bool = False
    linked_job_ids: List[str] = Field(default_factory=list)
    linked_finding_ids: List[str] = Field(default_factory=list)
    linked_at: Dict[str, str] = Field(default_factory=dict)   # linked id -> attach time
    required_count: Optional[int] = Field(default=None, ge=1)  # e.g. "get 5 findings"
    note: str = ""


class GoalCreate(BaseModel):
    """Body for POST /api/engagements/{id}/goals, and the goals[] of a create."""

    model_config = ConfigDict(extra="ignore")

    title: str = Field(min_length=1, max_length=300)
    kind: GoalKind = "manual"
    target: str = ""
    tool: str = ""
    done: bool = False
    required_count: Optional[int] = Field(default=None, ge=1)
    note: str = ""

    @field_validator("title")
    @classmethod
    def _title_not_blank(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("title must not be blank")
        return v


class GoalUpdate(BaseModel):
    """Body for PATCH .../goals/{goal_id}. Only fields that are sent change.

    Send ``"required_count": null`` to clear a count target.
    """

    model_config = ConfigDict(extra="ignore")

    title: Optional[str] = Field(default=None, min_length=1, max_length=300)
    kind: Optional[GoalKind] = None
    target: Optional[str] = None
    tool: Optional[str] = None
    done: Optional[bool] = None
    required_count: Optional[int] = Field(default=None, ge=1)
    note: Optional[str] = None


class AttachBody(BaseModel):
    """Body for .../attach and .../detach: a job id, a finding id, or both."""

    model_config = ConfigDict(extra="ignore")

    job_id: Optional[str] = Field(default=None, max_length=200)
    finding_id: Optional[str] = Field(default=None, max_length=200)


# --------------------------------------------------------------------------
# Engagements
# --------------------------------------------------------------------------

class Engagement(BaseModel):
    """An engagement as it lives in the store."""

    model_config = ConfigDict(extra="ignore")

    id: str                                   # eng_<12-char hash>
    name: str
    description: str = ""
    category: Category = "general"
    status: Status = "draft"
    goals: List[Goal] = Field(default_factory=list)
    scope_ref: Optional[str] = None           # path to scope json
    workspace_id: Optional[str] = None        # owned by the workspace module
    assignees: List[str] = Field(default_factory=list)
    start_date: Optional[str] = None
    end_date: Optional[str] = None            # VDP window / deadline
    created_at: str
    updated_at: str
    tags: List[str] = Field(default_factory=list)
    notes: str = ""
    previous_status: Optional[Status] = None  # status held before archiving


class EngagementCreate(BaseModel):
    """Body for POST /api/engagements."""

    model_config = ConfigDict(extra="ignore")

    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    category: Category = "general"
    scope_ref: Optional[str] = None
    goals: List[GoalCreate] = Field(default_factory=list)
    workspace_id: Optional[str] = None        # falls back to the X-Workspace-Id header
    assignees: List[str] = Field(default_factory=list)
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    notes: str = ""

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v

    @field_validator("start_date", "end_date")
    @classmethod
    def _dates(cls, v: Optional[str]) -> Optional[str]:
        return _clean_date(v)

    @field_validator("assignees", "tags")
    @classmethod
    def _lists(cls, v: List[str]) -> List[str]:
        return _clean_list(v)

    @field_validator("scope_ref")
    @classmethod
    def _scope_ref(cls, v: Optional[str]) -> Optional[str]:
        return (v or "").strip() or None


class EngagementUpdate(BaseModel):
    """Body for PATCH /api/engagements/{id}. Only fields that are sent change.

    Status is deliberately absent: it changes through POST .../status so the
    transition rules always apply.
    """

    model_config = ConfigDict(extra="ignore")

    name: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = None
    category: Optional[Category] = None
    assignees: Optional[List[str]] = None
    notes: Optional[str] = None
    tags: Optional[List[str]] = None
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    scope_ref: Optional[str] = None

    @field_validator("name")
    @classmethod
    def _name_not_blank(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v

    @field_validator("start_date", "end_date")
    @classmethod
    def _dates(cls, v: Optional[str]) -> Optional[str]:
        return _clean_date(v)

    @field_validator("assignees", "tags")
    @classmethod
    def _lists(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        return None if v is None else _clean_list(v)

    @field_validator("scope_ref")
    @classmethod
    def _scope_ref(cls, v: Optional[str]) -> Optional[str]:
        return (v or "").strip() or None


class StatusBody(BaseModel):
    """Body for POST /api/engagements/{id}/status."""

    model_config = ConfigDict(extra="ignore")

    status: Status
