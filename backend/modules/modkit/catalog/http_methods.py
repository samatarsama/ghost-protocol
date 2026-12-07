"""auxiliary/http_methods -- enumerate allowed HTTP methods.

Sends a single OPTIONS request and flags risky verbs (PUT, DELETE, TRACE,
PATCH) advertised in the ``Allow`` header. Does NOT invoke any of them.
"""
from __future__ import annotations

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

RISKY = ("PUT", "DELETE", "TRACE", "PATCH", "CONNECT")


class HttpMethods(Module):
    META = ModuleMeta(
        id="auxiliary/http_methods",
        name="HTTP methods audit",
        description="OPTIONS request; flags PUT/DELETE/TRACE/PATCH if advertised "
        "in the Allow header. The methods are never invoked.",
        kind="auxiliary",
        references=["CWE-650", "OWASP-WSTG-CONF-06"],
        severity="low",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        resp = await ctx.http.request("OPTIONS", url)
        allow_raw = resp.headers.get("allow", "") or resp.headers.get("access-control-allow-methods", "")
        methods = [m.strip().upper() for m in allow_raw.split(",") if m.strip()]
        risky = [m for m in methods if m in RISKY]
        evidence = {
            "status_code": resp.status_code,
            "allow": allow_raw,
            "methods": methods,
            "risky": risky,
        }
        if risky:
            findings = [
                {
                    "source": "modkit",
                    "target": url,
                    "title": "Risky HTTP methods advertised: " + ", ".join(risky),
                    "severity": "low",
                    "evidence": f"Allow: {allow_raw}",
                }
            ]
            return ModuleResult(
                status="ok",
                summary="Risky methods allowed: " + ", ".join(risky),
                evidence=evidence,
                findings=findings,
            )
        return ModuleResult(
            status="ok",
            summary="No risky methods advertised" + (f" (allow: {allow_raw})" if allow_raw else ""),
            evidence=evidence,
        )
