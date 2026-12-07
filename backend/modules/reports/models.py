#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
models.py - Pydantic v2 models for the reports & marking subsystem.

These describe the shapes that cross the API boundary and that get stored
in the JSONL files. Storage itself works with plain dicts (see store.py),
but every value that enters from the outside is validated through these
models first so the rest of the code can trust what it holds.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


Severity = Literal["info", "low", "medium", "high", "critical"]
Source = Literal[
    "shodan", "subdork", "sqli", "xss", "port", "prompt_injection", "fuzzer",
    "owasp", "versions", "ai_recon", "modkit",
]
Priority = Literal["low", "medium", "high", "urgent"]
MarkStatus = Literal["open", "in_progress", "done", "dismissed"]

# Order used everywhere we sort "most important first".
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
PRIORITY_ORDER = {"urgent": 0, "high": 1, "medium": 2, "low": 3}


def _now_iso() -> str:
    """UTC timestamp, ISO 8601, with a trailing Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class FindingSubmission(BaseModel):
    """What another module POSTs to push a finding in.

    Everything but source/target/title is optional so a module can send a
    minimal finding. Unknown source strings are rejected by the Literal.
    """

    model_config = ConfigDict(extra="ignore")

    source: Source
    target: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: Severity = "info"
    evidence: str = ""
    payload: str = ""
    response_snippet: str = ""
    detected_at: Optional[str] = None


class Finding(BaseModel):
    """A finding as it lives in the store (submission + bookkeeping)."""

    model_config = ConfigDict(extra="ignore")

    id: str
    source: Source
    target: str
    title: str
    severity: Severity = "info"
    evidence: str = ""
    payload: str = ""
    response_snippet: str = ""
    detected_at: str
    first_seen: str
    last_seen: str
    seen_count: int = 1


class Note(BaseModel):
    """One line in a mark's note log."""

    text: str
    at: str = Field(default_factory=_now_iso)


class Mark(BaseModel):
    """A finding flagged for deeper testing, with a plan and a note log."""

    model_config = ConfigDict(extra="ignore")

    id: str
    finding_id: str
    reason: str = ""
    priority: Priority = "medium"
    status: MarkStatus = "open"
    plan: str = ""
    notes: List[Note] = Field(default_factory=list)
    created_at: str
    updated_at: str


class MarkCreate(BaseModel):
    """Body for POST /api/reports/mark."""

    model_config = ConfigDict(extra="ignore")

    finding_id: str = Field(min_length=1)
    reason: str = ""
    priority: Priority = "medium"
    plan: str = ""


class MarkUpdate(BaseModel):
    """Body for PATCH /api/reports/mark/{id}. All fields optional."""

    model_config = ConfigDict(extra="ignore")

    note: Optional[str] = None
    status: Optional[MarkStatus] = None
    plan: Optional[str] = None


class ImportRequest(BaseModel):
    """Body for POST /api/reports/import."""

    path: str = Field(min_length=1)
