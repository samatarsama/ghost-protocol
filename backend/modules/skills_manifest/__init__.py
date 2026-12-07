#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
skills_manifest - a read-only inventory of the suite's own capabilities.

Not Claude-skills: these are the suite's tools (scanners, recon, reporting,
platform). The list is hardcoded in registry.py and surfaced read-only by
backend/routes/skills_api.py.

Public surface:

    registry   SKILLS, list_skills, get_skill, kinds
"""

from . import registry

__all__ = ["registry"]
