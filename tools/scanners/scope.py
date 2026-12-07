#!/usr/bin/env python3
"""Shared scope-enforcement module for the defensive scanner suite.

A *scope file* (JSON) declares what is in-bounds for a scan: authorized hosts,
ports, and URL prefixes, plus provenance metadata (owner, date, notes). Every
scanner loads a scope file and checks each target against it *before* any
network activity. Targets outside the declared scope are refused.

Scope file format (JSON)::

    {
      "owner": "name or email of the person who authorized this",
      "authorized_at": "2026-12-05",
      "hosts": ["example.com", "127.0.0.1", "10.0.0.0/24"],
      "ports": [80, 443, "8000-9000"],
      "url_prefixes": ["https://example.com/api/", "http://127.0.0.1:"],
      "notes": "free text -- purpose, ticket, permission reference"
    }

Matching is strict: exact host string or CIDR membership for hosts, exact port
or inclusive range for ports, and literal prefix match for URLs. No fuzzy
matching is performed.
"""

from __future__ import annotations

import ipaddress
import json
import sys
from typing import Any


class ScopeError(Exception):
    """Raised when a scope file is missing, malformed, or invalid."""


def load_scope(path: str) -> dict[str, Any]:
    """Load and validate a JSON scope file.

    Returns the parsed scope dict. Raises :class:`ScopeError` on any problem.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError as exc:
        raise ScopeError(f"scope file not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise ScopeError(f"scope file is not valid JSON: {exc}") from exc
    except OSError as exc:
        raise ScopeError(f"could not read scope file: {exc}") from exc

    if not isinstance(data, dict):
        raise ScopeError("scope file must contain a JSON object")

    # Normalize list fields to present (possibly empty) lists.
    for key in ("hosts", "ports", "url_prefixes"):
        if key in data and not isinstance(data[key], list):
            raise ScopeError(f"scope field '{key}' must be a list")
        data.setdefault(key, [])

    # Validate port entries early so errors surface at load time.
    for entry in data["ports"]:
        if isinstance(entry, bool) or not isinstance(entry, (int, str)):
            raise ScopeError(f"invalid port entry in scope: {entry!r}")
        if isinstance(entry, str):
            _parse_port_range(entry)  # raises on malformed range

    return data


def _parse_port_range(entry: str) -> tuple[int, int]:
    """Parse a string port entry (``"443"`` or ``"8000-9000"``) to ``(lo, hi)``."""
    entry = entry.strip()
    if "-" in entry:
        lo_s, hi_s = entry.split("-", 1)
        try:
            lo, hi = int(lo_s), int(hi_s)
        except ValueError as exc:
            raise ScopeError(f"malformed port range: {entry!r}") from exc
        if lo > hi:
            lo, hi = hi, lo
        return lo, hi
    try:
        val = int(entry)
    except ValueError as exc:
        raise ScopeError(f"malformed port entry: {entry!r}") from exc
    return val, val


def check_host(scope: dict[str, Any], host: str) -> bool:
    """Return True if ``host`` is authorized by the scope.

    A host matches if it equals a scope entry exactly, or if it is an IP
    address contained in a scope CIDR/IP entry.
    """
    hosts = scope.get("hosts", [])
    if host in hosts:
        return True

    try:
        target = ipaddress.ip_address(host)
    except ValueError:
        target = None

    if target is not None:
        for entry in hosts:
            if not isinstance(entry, str):
                continue
            try:
                net = ipaddress.ip_network(entry, strict=False)
            except ValueError:
                continue
            if target.version == net.version and target in net:
                return True
    return False


def check_port(scope: dict[str, Any], port: int) -> bool:
    """Return True if ``port`` matches an exact port or range in the scope."""
    for entry in scope.get("ports", []):
        if isinstance(entry, bool):
            continue
        if isinstance(entry, int):
            if entry == port:
                return True
        elif isinstance(entry, str):
            lo, hi = _parse_port_range(entry)
            if lo <= port <= hi:
                return True
    return False


def check_url(scope: dict[str, Any], url: str) -> bool:
    """Return True if ``url`` begins with one of the scope's URL prefixes."""
    prefixes = scope.get("url_prefixes", [])
    return any(isinstance(p, str) and url.startswith(p) for p in prefixes)


def scope_banner(scope: dict[str, Any], path: str) -> str:
    """Build a human-readable banner describing the loaded scope."""
    owner = scope.get("owner", "<unspecified>")
    authorized_at = scope.get("authorized_at", "<unspecified>")
    notes = scope.get("notes", "")
    lines = [
        "------------------------------------------------------------",
        f" SCOPE FILE : {path}",
        f" OWNER      : {owner}",
        f" AUTHORIZED : {authorized_at}",
        f" HOSTS      : {', '.join(str(h) for h in scope.get('hosts', [])) or '(none)'}",
        f" PORTS      : {', '.join(str(p) for p in scope.get('ports', [])) or '(none)'}",
        f" URL PREFIX : {', '.join(scope.get('url_prefixes', [])) or '(none)'}",
    ]
    if notes:
        lines.append(f" NOTES      : {notes}")
    lines.append(
        "------------------------------------------------------------"
    )
    return "\n".join(lines)


def confirm_scope(
    scope: dict[str, Any], path: str, assume_yes: bool, stream=sys.stderr
) -> bool:
    """Print the scope banner and require interactive ``CONFIRM`` to proceed.

    Returns True if the operator confirmed (or ``assume_yes`` is set). When
    ``assume_yes`` is False, reads a line from stdin and requires it to equal
    ``CONFIRM`` (case-insensitive).
    """
    print(scope_banner(scope, path), file=stream)
    if assume_yes:
        print(" Scope confirmed via --yes (non-interactive).", file=stream)
        return True
    print(
        " Type CONFIRM to proceed against the scope above, anything else aborts: ",
        end="",
        file=stream,
        flush=True,
    )
    try:
        answer = input().strip()
    except EOFError:
        print("\n No input received; aborting.", file=stream)
        return False
    if answer.upper() == "CONFIRM":
        return True
    print(" Not confirmed; aborting.", file=stream)
    return False
