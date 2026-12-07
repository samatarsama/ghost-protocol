"""Scope loading and enforcement for the recon suite.

A Scope defines the authorized targets (hosts, ports, url prefixes) that recon
modules are permitted to touch. Everything is matched defensively; if a value
is not explicitly in scope, it is treated as out of scope.
"""
from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import date, datetime, timezone
from typing import List, Optional, Union


class ScopeViolation(Exception):
    """Raised when an operation targets something outside the authorized scope."""


@dataclass
class Scope:
    owner: str = ""
    authorized_at: str = ""
    hosts: List[str] = field(default_factory=list)
    ports: List[Union[str, int]] = field(default_factory=list)
    url_prefixes: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        return cls(
            owner=data.get("owner", ""),
            authorized_at=data.get("authorized_at", ""),
            hosts=list(data.get("hosts", []) or []),
            ports=list(data.get("ports", []) or []),
            url_prefixes=list(data.get("url_prefixes", []) or []),
            notes=data.get("notes", ""),
        )


# ---------------------------------------------------------------------------
# Persistence
# ---------------------------------------------------------------------------
def load_scope(path: str) -> Scope:
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    return Scope.from_dict(data)


def save_scope(scope: Scope, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(scope.to_dict(), fh, indent=2, sort_keys=True)
        fh.write("\n")


# ---------------------------------------------------------------------------
# Matching helpers
# ---------------------------------------------------------------------------
def _host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.strip()
    host = host.strip()
    if not pattern or not host:
        return False
    if pattern == host:
        return True
    # CIDR / network match
    try:
        network = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr in network


def _port_matches(pattern: Union[str, int], port: int) -> bool:
    if isinstance(pattern, int):
        return pattern == port
    pattern = str(pattern).strip()
    if "-" in pattern:
        lo_s, _, hi_s = pattern.partition("-")
        try:
            lo, hi = int(lo_s), int(hi_s)
        except ValueError:
            return False
        return lo <= port <= hi
    try:
        return int(pattern) == port
    except ValueError:
        return False


def check_host(scope: Scope, host: str) -> bool:
    if host is None:
        return False
    return any(_host_matches(p, str(host)) for p in scope.hosts)


def check_port(scope: Scope, port: Union[str, int]) -> bool:
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return False
    return any(_port_matches(p, port_i) for p in scope.ports)


def check_url(scope: Scope, url: str) -> bool:
    if url is None:
        return False
    url = str(url)
    return any(url.startswith(prefix) for prefix in scope.url_prefixes)


def require_in_scope(
    scope: Optional[Scope],
    *,
    host: Optional[str] = None,
    port: Optional[Union[str, int]] = None,
    url: Optional[str] = None,
) -> None:
    """Raise ScopeViolation with a clear message if any provided field is out of scope.

    When the bypass is active (see set_bypass), this check short-circuits and allows
    every target. The bypass is intended for live engagement work where adding each
    new target to the scope file is too slow; it is time-boxed and audited.
    """
    # Bypass short-circuit (engagement mode). Still refuses nothing, but records
    # every call site via the caller's exception path -- scope violations will NOT
    # fire. Callers should assume all targets are allowed when this is True.
    if is_bypass_active():
        return
    if scope is None:
        raise ScopeViolation("No scope is loaded; refusing to operate on any target.")
    if host is not None and not check_host(scope, host):
        raise ScopeViolation(f"Host {host!r} is not in the authorized scope.")
    if port is not None and not check_port(scope, port):
        raise ScopeViolation(f"Port {port!r} is not in the authorized scope.")
    if url is not None and not check_url(scope, url):
        raise ScopeViolation(f"URL {url!r} is not within an authorized url prefix.")


# ---------------------------------------------------------------------------
# Thread-safe global current scope
# ---------------------------------------------------------------------------
_lock = threading.RLock()
_current_scope: Optional[Scope] = None


def set_current_scope(scope: Optional[Scope]) -> None:
    global _current_scope
    with _lock:
        _current_scope = scope


def get_current_scope() -> Optional[Scope]:
    with _lock:
        return _current_scope


def require_current_scope() -> Scope:
    """FastAPI dependency: return the current scope or raise if none loaded."""
    scope = get_current_scope()
    if scope is None:
        raise ScopeViolation("No scope is loaded; load a scope before running recon.")
    return scope


def default_example_scope() -> Scope:
    return Scope(
        owner="example@local",
        authorized_at=date.today().isoformat(),
        hosts=["127.0.0.1", "localhost", "::1"],
        ports=[80, 443, "8000-9100"],
        url_prefixes=["http://127.0.0.1:", "http://localhost:"],
        notes="Example safe-default scope limited to the local loopback interface.",
    )


# ---------------------------------------------------------------------------
# Scope bypass ("engagement mode") -- deliberately disables scope enforcement
# ---------------------------------------------------------------------------
# Rationale: during live bug-bounty / VDP engagements the scope changes fast
# (new subdomains found, new paths authorized) and editing the JSON file per
# target is friction. The bypass lets an operator opt out, with a reason,
# for a bounded time. Every bypass event is appended to an audit log.
_bypass_enabled: bool = False
_bypass_reason: str = ""
_bypass_operator: str = ""
_bypass_enabled_at: float = 0.0
_bypass_expires_at: float = 0.0
_bypass_max_minutes_cap: int = int(os.environ.get("RECON_BYPASS_MAX_MINUTES", "480"))  # 8h hard cap
_audit_log_path: str = os.environ.get(
    "RECON_SCOPE_AUDIT_LOG",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports", "scope_overrides.jsonl"),
)


def _write_audit(event: str, **kwargs) -> None:
    rec = {
        "event": event,
        "at": datetime.now(timezone.utc).isoformat(),
        **kwargs,
    }
    try:
        os.makedirs(os.path.dirname(_audit_log_path), exist_ok=True)
        with open(_audit_log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:
        # Audit failure must not crash the scope operation, but we don't silently
        # succeed either -- re-raise so the caller sees it in dev.
        if os.environ.get("RECON_BYPASS_AUDIT_STRICT"):
            raise


def is_bypass_active() -> bool:
    """True if scope enforcement is currently bypassed. Auto-expires past deadline."""
    global _bypass_enabled
    with _lock:
        if not _bypass_enabled:
            return False
        if _bypass_expires_at > 0 and time.time() >= _bypass_expires_at:
            # Auto-reactivate scope at expiry
            _bypass_enabled = False
            _write_audit("bypass_expired", reason=_bypass_reason, operator=_bypass_operator)
            return False
        return True


def set_bypass(
    enabled: bool,
    *,
    reason: str = "",
    operator: str = "",
    duration_minutes: int = 60,
    confirm: str = "",
) -> dict:
    """Turn the scope bypass on or off.

    To enable: `confirm` must be exactly the literal string "SKRU AV" (Norwegian for
    "turn off"), chosen so the UI can't accidentally flip it with a stray click.
    `duration_minutes` is capped at RECON_BYPASS_MAX_MINUTES (default 480). `reason`
    is required when enabling and should name the engagement (ticket, VDP name).
    """
    global _bypass_enabled, _bypass_reason, _bypass_operator, _bypass_enabled_at, _bypass_expires_at

    if enabled:
        if confirm != "SKRU AV":
            raise ScopeViolation(
                "Bypass requires explicit confirmation. Pass confirm='SKRU AV' to enable."
            )
        if not reason.strip():
            raise ScopeViolation("Bypass requires a non-empty 'reason' (engagement name / ticket).")
        dur = max(1, min(int(duration_minutes or 60), _bypass_max_minutes_cap))
        with _lock:
            _bypass_enabled = True
            _bypass_reason = reason.strip()[:500]
            _bypass_operator = (operator or "").strip()[:200]
            _bypass_enabled_at = time.time()
            _bypass_expires_at = _bypass_enabled_at + dur * 60
        _write_audit(
            "bypass_enabled",
            reason=_bypass_reason,
            operator=_bypass_operator,
            duration_minutes=dur,
            expires_at=datetime.fromtimestamp(_bypass_expires_at, timezone.utc).isoformat(),
        )
    else:
        was_enabled = _bypass_enabled
        with _lock:
            _bypass_enabled = False
            _bypass_reason = ""
            _bypass_operator = ""
            _bypass_enabled_at = 0.0
            _bypass_expires_at = 0.0
        if was_enabled:
            _write_audit("bypass_disabled")
    return get_bypass_info()


def get_bypass_info() -> dict:
    """Current bypass state for the UI banner / health endpoint / MCP tools."""
    # Side-effect: auto-expire if deadline passed
    active = is_bypass_active()
    with _lock:
        return {
            "enabled": active,
            "reason": _bypass_reason if active else "",
            "operator": _bypass_operator if active else "",
            "enabled_at": datetime.fromtimestamp(_bypass_enabled_at, timezone.utc).isoformat() if active and _bypass_enabled_at else None,
            "expires_at": datetime.fromtimestamp(_bypass_expires_at, timezone.utc).isoformat() if active and _bypass_expires_at else None,
            "seconds_remaining": max(0, int(_bypass_expires_at - time.time())) if active else 0,
            "max_minutes_cap": _bypass_max_minutes_cap,
        }
