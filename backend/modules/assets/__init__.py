#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
assets - a unified view of discovered entities across all modules.

Domains, subdomains, IPs, URLs, open port/services, components, emails, API
endpoints and documents turned up by any module land here, deduped by
(kind, value, workspace_id). ``store.import_from_sources`` sweeps the other
modules' persisted data and materializes assets idempotently.

Public surface:

    store   add_asset, get, list_assets, update, graph, stats,
            import_from_sources
    models  pydantic models for the API boundary

The FastAPI router lives in backend/routes/assets.py.
"""

from . import models, store

__all__ = ["models", "store"]
