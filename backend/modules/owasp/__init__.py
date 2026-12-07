#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OWASP Top 10 (2021) hunter.

A single target is probed for category findings A01..A10. Each check is an
``async def check_aXX(url, session) -> list[dict]`` returning normalized
findings; the orchestrator runs them behind a shared ``httpx.AsyncClient``,
aggregates, and pushes them to the reports API.

Public surface::

    checks         check_a01 .. check_a10, CHECKS registry, build_finding
    orchestrator   run_owasp_scan

The FastAPI router lives in ``backend/routes/owasp.py``.
"""

from . import checks, orchestrator

__all__ = ["checks", "orchestrator"]
