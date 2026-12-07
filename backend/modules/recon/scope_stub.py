"""Fallback scope module, used only when the backend's scope.py is not importable.

It allows everything. That is deliberate (the recon modules must be importable
and testable before the backend lands) but it means NO scope enforcement is
active, so the first use prints a warning to stderr.
"""
import sys

_warned = False


def _warn():
    global _warned
    if not _warned:
        _warned = True
        print("[recon] WARNING: backend scope module not found - scope_stub in use, "
              "scope is NOT enforced", file=sys.stderr, flush=True)


def get_current_scope():
    _warn()
    return None


def require_in_scope(scope=None, **_):
    _warn()
    return None
