#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
workspaces - logical isolation across engagements.

A workspace groups a scope, an engagement and the assets/findings discovered
under it. One workspace is "current" at a time (global in-memory state, like
the current scope); the UI defaults to showing only the current workspace's
data.

Public surface:

    store   create_workspace, get_workspace, list_workspaces, update_workspace,
            delete_workspace, set_current_workspace, get_current_workspace
    models  pydantic models for the API boundary

The FastAPI router lives in backend/routes/workspaces.py.
"""

from . import models, store

__all__ = ["models", "store"]
