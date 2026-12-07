"""modkit -- detection-oriented module framework for the recon suite.

A Metasploit-style ``use <module>`` / ``set`` / ``run`` workflow, but limited to
**safe detection and configuration auditing**. The framework refuses to register
or run any module whose ``kind`` is ``exploit``, ``payload``,
``post_exploitation``, ``credential_bruteforce`` or ``weaponized``. For
weaponization, use Metasploit in your own terminal -- this is the detection
layer only.

Public surface::

    from modules.modkit import (
        Module, ModuleMeta, ModuleResult, ModuleContext, Option,
        ALLOWED_KINDS, FORBIDDEN_KINDS,
        registry, runner,
    )
"""
from __future__ import annotations

from .base import (  # noqa: F401
    ALLOWED_KINDS,
    FORBIDDEN_KINDS,
    Module,
    ModuleContext,
    ModuleMeta,
    ModuleResult,
    Option,
    validate_meta,
)
from . import registry  # noqa: F401
from . import runner  # noqa: F401

__all__ = [
    "ALLOWED_KINDS",
    "FORBIDDEN_KINDS",
    "Module",
    "ModuleContext",
    "ModuleMeta",
    "ModuleResult",
    "Option",
    "validate_meta",
    "registry",
    "runner",
]

# Discover the built-in catalog on import.
registry.ensure_discovered()
