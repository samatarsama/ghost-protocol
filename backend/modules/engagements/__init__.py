#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
engagements - named pentest / VDP efforts with goals, progress and lifecycle.

Public surface:

    store      add_engagement, get, list, update, set_status, archive,
               add_goal, mark_goal_done, attach_job, attach_finding, ...
    progress   compute_progress, goal_progress, is_overdue
    models     pydantic models for the API boundary

The FastAPI router lives in backend/routes/engagements.py and is what app.py
mounts.
"""

from . import models, progress, store

__all__ = ["models", "progress", "store"]
