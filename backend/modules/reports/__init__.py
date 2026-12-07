#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
reports - findings storage, the deep-test marking workflow, and export.

Public surface:

    store     add_finding, list_findings, get_finding, load, ...
    marking   mark, update_mark, list_marks
    export    export_json, export_markdown, export_html
    models    pydantic models for the API boundary

The FastAPI router lives in backend/routes/reports.py and is what app.py
mounts; everything it needs is re-exported here for convenience.
"""

from . import export, marking, models, store

__all__ = ["export", "marking", "models", "store"]
