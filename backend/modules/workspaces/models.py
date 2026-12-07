#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
models.py - Pydantic v2 models for the workspaces subsystem.

A workspace is a logical isolation boundary. When "NRK VDP" is the active
workspace, the UI defaults to showing only that engagement's findings, scope
and assets. Storage works with plain dicts (see store.py); these models guard
the API boundary.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Workspace(BaseModel):
    """A workspace as it lives in the store."""

    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    description: str = ""
    color: str = "#4f8cff"
    created_at: str
    active_scope_ref: Optional[str] = None
    active_engagement_id: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    deleted: bool = False


class WorkspaceCreate(BaseModel):
    """Body for POST /api/workspaces."""

    model_config = ConfigDict(extra="ignore")

    name: str = Field(min_length=1)
    description: str = ""
    color: str = "#4f8cff"
    active_scope_ref: Optional[str] = None
    active_engagement_id: Optional[str] = None
    tags: List[str] = Field(default_factory=list)


class WorkspaceUpdate(BaseModel):
    """Body for PATCH /api/workspaces/{id}. All fields optional."""

    model_config = ConfigDict(extra="ignore")

    name: Optional[str] = None
    description: Optional[str] = None
    color: Optional[str] = None
    active_scope_ref: Optional[str] = None
    active_engagement_id: Optional[str] = None
    tags: Optional[List[str]] = None
