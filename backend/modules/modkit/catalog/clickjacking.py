"""vuln_check/clickjacking -- detect missing framing protection.

Checks that the response sets ``X-Frame-Options`` or a CSP
``frame-ancestors`` directive. If neither is present the page can be framed by
an attacker for a UI-redress (clickjacking) attack. Read-only header inspection.
"""
from __future__ import annotations

import re

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

_FRAME_ANCESTORS = re.compile(r"frame-ancestors\s+([^;]+)", re.I)


class Clickjacking(Module):
    META = ModuleMeta(
        id="vuln_check/clickjacking",
        name="Clickjacking protection",
        description="Check X-Frame-Options and CSP frame-ancestors. Both missing or "
        "weak means the page can be framed for UI-redress attacks.",
        kind="vuln_check",
        references=["CWE-1021", "OWASP-WSTG-CLNT-09"],
        severity="medium",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        resp = await ctx.http.get(url)
        xfo = (resp.headers.get("x-frame-options", "") or "").strip()
        csp = resp.headers.get("content-security-policy", "") or ""
        fa_m = _FRAME_ANCESTORS.search(csp)
        frame_ancestors = fa_m.group(1).strip() if fa_m else ""

        xfo_ok = xfo.upper() in ("DENY", "SAMEORIGIN")
        # 'none' / 'self' are the protective values.
        fa_ok = bool(frame_ancestors) and frame_ancestors.lower() != "*"

        evidence = {
            "x_frame_options": xfo,
            "csp_frame_ancestors": frame_ancestors,
            "xfo_ok": xfo_ok,
            "frame_ancestors_ok": fa_ok,
        }
        if not xfo_ok and not fa_ok:
            return ModuleResult(
                status="vulnerable",
                summary="No framing protection (X-Frame-Options and frame-ancestors absent/weak)",
                evidence=evidence,
                findings=[{
                    "source": "modkit", "target": url,
                    "title": "Clickjacking: no X-Frame-Options or CSP frame-ancestors",
                    "severity": "medium",
                    "evidence": f"XFO={xfo!r} frame-ancestors={frame_ancestors!r}",
                }],
            )
        return ModuleResult(
            status="not_vulnerable",
            summary="Framing protection present",
            evidence=evidence,
        )
