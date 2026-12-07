#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
settings - a read-only view of the env-var configuration the suite respects.

Every setting is an environment variable. The registry describes each one and
reads its current value live; sensitive values are masked. Settings are
read-only over the API because changing an env var needs a process restart.

Public surface:

    registry   list_settings, grouped, get_setting, CATEGORIES

The FastAPI router lives in backend/routes/settings_api.py.
"""

from . import registry

__all__ = ["registry"]
