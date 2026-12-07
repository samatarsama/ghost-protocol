"""vuln_check/host_header_injection -- detect Host header reflection.

Sends a request with a spoofed ``Host`` and ``X-Forwarded-Host`` and checks
whether the spoofed value is reflected in the response body or in a redirect
``Location``. Reflection indicates cache-poisoning / password-reset-poisoning
exposure. Detection only: the probe value is benign and never acted upon.
"""
from __future__ import annotations

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

EVIL_HOST = "evil.example.com"


class HostHeaderInjection(Module):
    META = ModuleMeta(
        id="vuln_check/host_header_injection",
        name="Host header injection",
        description="Send a spoofed Host / X-Forwarded-Host and report reflection "
        "in the body or redirect Location.",
        kind="vuln_check",
        references=["CWE-644", "OWASP-WSTG-INPV-17"],
        severity="medium",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        findings = []
        reflected_in = []

        # Probe 1: spoofed Host header.
        r1 = await ctx.http.get(url, headers={"Host": EVIL_HOST})
        loc1 = r1.headers.get("location", "") or ""
        if EVIL_HOST in loc1:
            reflected_in.append("Location (Host)")
        if EVIL_HOST in (r1.text or ""):
            reflected_in.append("body (Host)")

        # Probe 2: X-Forwarded-Host.
        r2 = await ctx.http.get(url, headers={"X-Forwarded-Host": EVIL_HOST})
        loc2 = r2.headers.get("location", "") or ""
        if EVIL_HOST in loc2:
            reflected_in.append("Location (X-Forwarded-Host)")
        if EVIL_HOST in (r2.text or ""):
            reflected_in.append("body (X-Forwarded-Host)")

        evidence = {
            "sent_host": EVIL_HOST,
            "host_probe_status": r1.status_code,
            "host_probe_location": loc1,
            "xfh_probe_status": r2.status_code,
            "xfh_probe_location": loc2,
            "reflected_in": reflected_in,
        }
        if reflected_in:
            findings.append({
                "source": "modkit", "target": url,
                "title": "Host header reflected in " + ", ".join(reflected_in),
                "severity": "medium",
                "evidence": str(evidence)[:500],
            })
            return ModuleResult(
                status="vulnerable",
                summary="Spoofed Host reflected: " + ", ".join(reflected_in),
                evidence=evidence,
                findings=findings,
            )
        return ModuleResult(
            status="not_vulnerable",
            summary="Spoofed Host not reflected",
            evidence=evidence,
        )
