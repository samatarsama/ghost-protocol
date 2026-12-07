#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
models.py - Pydantic v2 models for the assets subsystem.

An asset is a discovered entity (a domain, subdomain, IP, URL, open
port/service, component, email, API endpoint or document) that any module in
the suite has turned up. The assets store is the unified view across modules.
"""

from __future__ import annotations

from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


Kind = Literal[
    "domain", "subdomain", "ip", "url", "port_service",
    "component", "email", "api_endpoint", "document",
]
Source = Literal[
    "subdork", "shodan", "crawler", "owasp", "versions", "ai_recon", "manual",
]
Confidence = Literal["low", "medium", "high"]

KINDS = (
    "domain", "subdomain", "ip", "url", "port_service",
    "component", "email", "api_endpoint", "document",
)
SOURCES = ("subdork", "shodan", "crawler", "owasp", "versions", "ai_recon", "manual")
CONFIDENCES = ("low", "medium", "high")


class Asset(BaseModel):
    """An asset as it lives in the store."""

    model_config = ConfigDict(extra="ignore")

    id: str
    kind: Kind
    value: str
    parent_id: Optional[str] = None
    source: Source
    discovered_at: str
    last_seen_at: str
    workspace_id: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    metadata: Dict = Field(default_factory=dict)
    confidence: Confidence = "medium"
    notes: str = ""


class AssetCreate(BaseModel):
    """Body for POST /api/assets (manual add)."""

    model_config = ConfigDict(extra="ignore")

    kind: Kind
    value: str = Field(min_length=1)
    parent_id: Optional[str] = None
    source: Source = "manual"
    workspace_id: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    metadata: Dict = Field(default_factory=dict)
    confidence: Confidence = "medium"
    notes: str = ""


class AssetUpdate(BaseModel):
    """Body for PATCH /api/assets/{id}. All fields optional."""

    model_config = ConfigDict(extra="ignore")

    tags: Optional[List[str]] = None
    notes: Optional[str] = None
    confidence: Optional[Confidence] = None
    metadata: Optional[Dict] = None
