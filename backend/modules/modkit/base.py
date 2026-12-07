"""Core data model for the detection-oriented module framework (modkit).

This is a *defensive* check framework. Every module does one of:

* gather information passively from headers / banners,
* verify a known CVE is *present* by response fingerprint (never by sending a
  working exploit),
* audit a misconfiguration, or
* produce a safe proof-of-concept that demonstrates risk without exploitation.

The allow/deny lists below are the hard scope boundary. The registry refuses to
register, and the runner refuses to run, anything whose ``kind`` is forbidden.
For weaponization, use Metasploit in your own terminal -- this is the detection
layer only.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Literal, Optional

# --- The scope boundary --------------------------------------------------------
ALLOWED_KINDS = {"auxiliary", "discovery", "vuln_check", "config_audit", "poc"}
FORBIDDEN_KINDS = {
    "exploit",
    "payload",
    "post_exploitation",
    "credential_bruteforce",
    "weaponized",
}

OptionKind = Literal["string", "int", "bool", "url", "host", "port", "text"]
Severity = Literal["info", "low", "medium", "high", "critical"]
ResultStatus = Literal["ok", "vulnerable", "not_vulnerable", "indeterminate", "error"]


@dataclass
class Option:
    """One configurable input for a module (think Metasploit ``set RHOSTS``)."""

    name: str  # e.g. "RHOSTS", "RPORT", "URL"
    required: bool = True
    default: Any = None
    description: str = ""
    kind: OptionKind = "string"
    choices: Optional[list] = None


@dataclass
class ModuleMeta:
    """Static description of a module -- what the catalog and UI render."""

    id: str  # e.g. "auxiliary/http_fingerprint"
    name: str
    description: str
    kind: str  # must be in ALLOWED_KINDS
    references: List[str] = field(default_factory=list)  # CVE/CWE/OWASP refs
    severity: Severity = "info"
    requires_scope: bool = True
    options: List[Option] = field(default_factory=list)
    authors: List[str] = field(default_factory=lambda: ["recon-suite"])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "kind": self.kind,
            "references": list(self.references),
            "severity": self.severity,
            "requires_scope": self.requires_scope,
            "options": [
                {
                    "name": o.name,
                    "required": o.required,
                    "default": o.default,
                    "description": o.description,
                    "kind": o.kind,
                    "choices": o.choices,
                }
                for o in self.options
            ],
            "authors": list(self.authors),
        }


@dataclass
class ModuleResult:
    """What a module returns after ``run``."""

    status: ResultStatus
    summary: str  # one-line finding
    evidence: dict = field(default_factory=dict)
    findings: List[dict] = field(default_factory=list)  # normalized, for reports
    raw: Optional[dict] = None
    duration_ms: int = 0

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "summary": self.summary,
            "evidence": self.evidence,
            "findings": list(self.findings),
            "raw": self.raw,
            "duration_ms": self.duration_ms,
        }


@dataclass
class ModuleContext:
    """Everything a module needs at run time.

    * ``options``     -- resolved + validated option dict (keys are Option names).
    * ``http``        -- an ``httpx.AsyncClient`` pre-hooked by the audit module,
                         so every request lands in the Traffic log automatically.
    * ``logger``      -- a stdlib logger.
    * ``scope``       -- the current Scope (or None).
    * ``reports_push``-- async callable to push one normalized finding dict.
    """

    options: Dict[str, Any]
    http: Any
    logger: logging.Logger
    scope: Any = None
    reports_push: Optional[Callable[[dict], Awaitable[Any]]] = None

    def opt(self, name: str, default: Any = None) -> Any:
        return self.options.get(name, default)


class Module:
    """Base class. A catalog module subclasses this and sets ``META``.

    Subclasses implement the async ``run`` coroutine and must stay within the
    defensive boundary described in this module's docstring.
    """

    META: ModuleMeta

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # pragma: no cover
        raise NotImplementedError


def validate_meta(meta: ModuleMeta) -> None:
    """Raise ValueError if ``meta`` is malformed or declares a forbidden kind."""
    if not isinstance(meta, ModuleMeta):
        raise ValueError("META must be a ModuleMeta instance")
    if not meta.id or "/" not in meta.id:
        raise ValueError(f"module id must look like 'kind/name', got {meta.id!r}")
    kind = (meta.kind or "").strip().lower()
    if kind in FORBIDDEN_KINDS:
        raise ValueError(
            f"module {meta.id!r} declares forbidden kind {kind!r}; this is a "
            "detection-only framework. Use Metasploit in your own terminal for "
            "weaponization."
        )
    if kind not in ALLOWED_KINDS:
        raise ValueError(
            f"module {meta.id!r} has unknown kind {kind!r}; allowed: "
            f"{sorted(ALLOWED_KINDS)}"
        )
    for opt in meta.options:
        if not isinstance(opt, Option) or not opt.name:
            raise ValueError(f"module {meta.id!r} has a malformed Option")
