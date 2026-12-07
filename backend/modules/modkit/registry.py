"""Module discovery + allowlist enforcement.

The registry is the gate: it refuses to register any module whose ``kind`` is in
``FORBIDDEN_KINDS``. ``discover_from_folder`` imports every ``.py`` in the
catalog, registers the clean modules, and logs a *loud* warning for anything
that is missing META or declares a forbidden kind -- then skips it.
"""
from __future__ import annotations

import importlib.util
import inspect
import logging
import os
from typing import Dict, List, Optional, Type

from .base import Module, ModuleMeta, validate_meta

logger = logging.getLogger("recon_suite.modkit")

# id -> Module subclass
_REGISTRY: Dict[str, Type[Module]] = {}


def register(module_cls: Type[Module]) -> ModuleMeta:
    """Validate and register one Module subclass. Raises ValueError on a bad or
    forbidden module. Returns the registered META."""
    if not (inspect.isclass(module_cls) and issubclass(module_cls, Module)):
        raise ValueError("register() expects a Module subclass")
    meta = getattr(module_cls, "META", None)
    if meta is None:
        raise ValueError(f"{module_cls.__name__} has no META")
    validate_meta(meta)  # raises on forbidden / unknown kind
    _REGISTRY[meta.id] = module_cls
    logger.info("registered modkit module %s (%s)", meta.id, meta.kind)
    return meta


def _load_module_file(path: str):
    """Import a single .py file in isolation and return the module object."""
    name = "modkit_catalog_" + os.path.splitext(os.path.basename(path))[0]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def discover_from_folder(path: str) -> List[ModuleMeta]:
    """Import every ``.py`` in ``path`` and register the Module subclasses found.

    A class missing META or declaring a forbidden kind is logged loudly and
    skipped -- discovery never aborts for one bad file.
    """
    metas: List[ModuleMeta] = []
    if not os.path.isdir(path):
        logger.warning("modkit catalog folder not found: %s", path)
        return metas
    for fname in sorted(os.listdir(path)):
        if not fname.endswith(".py") or fname.startswith("_"):
            continue
        fpath = os.path.join(path, fname)
        try:
            mod = _load_module_file(fpath)
        except Exception as exc:  # noqa: BLE001
            logger.warning("modkit: failed to import %s: %r", fname, exc)
            continue
        for _, obj in inspect.getmembers(mod, inspect.isclass):
            if not issubclass(obj, Module) or obj is Module:
                continue
            if obj.__module__ != mod.__name__:
                continue  # imported symbol, not defined here
            meta = getattr(obj, "META", None)
            if meta is None:
                logger.warning(
                    "modkit: SKIPPING %s.%s -- no META declared", fname, obj.__name__
                )
                continue
            try:
                metas.append(register(obj))
            except ValueError as exc:
                logger.warning(
                    "modkit: REFUSED %s.%s -- %s (detection-only framework; "
                    "use Metasploit in your own terminal for weaponization)",
                    fname,
                    obj.__name__,
                    exc,
                )
    return metas


def list_modules(kind: Optional[str] = None, q: Optional[str] = None) -> List[ModuleMeta]:
    """Return META for all registered modules, optionally filtered by kind and/or
    a case-insensitive substring query over id/name/description/references."""
    out: List[ModuleMeta] = []
    needle = (q or "").strip().lower()
    for module_cls in _REGISTRY.values():
        meta = module_cls.META
        if kind and meta.kind != kind:
            continue
        if needle:
            hay = " ".join(
                [meta.id, meta.name, meta.description, " ".join(meta.references)]
            ).lower()
            if needle not in hay:
                continue
        out.append(meta)
    out.sort(key=lambda m: m.id)
    return out


def get_module(module_id: str) -> Type[Module]:
    """Return the Module subclass for ``module_id`` or raise KeyError."""
    if module_id not in _REGISTRY:
        raise KeyError(f"no such modkit module: {module_id!r}")
    return _REGISTRY[module_id]


def clear() -> None:
    """Drop every registered module (used by tests)."""
    _REGISTRY.clear()


def count() -> int:
    return len(_REGISTRY)


# ---------------------------------------------------------------------------
# Auto-discovery of the built-in catalog on first import.
# ---------------------------------------------------------------------------
_CATALOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "catalog")
_discovered = False


def ensure_discovered() -> None:
    """Discover the built-in catalog exactly once (idempotent)."""
    global _discovered
    if _discovered:
        return
    discover_from_folder(_CATALOG_DIR)
    _discovered = True
