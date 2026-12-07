"""config_audit/security_headers -- audit the response security headers.

Checks for CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy
and Permissions-Policy and emits one finding per missing header. Read-only.
"""
from __future__ import annotations

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

# header name -> (severity-when-missing, friendly label)
HEADERS = {
    "content-security-policy": ("medium", "Content-Security-Policy"),
    "strict-transport-security": ("medium", "Strict-Transport-Security (HSTS)"),
    "x-content-type-options": ("low", "X-Content-Type-Options"),
    "x-frame-options": ("medium", "X-Frame-Options"),
    "referrer-policy": ("low", "Referrer-Policy"),
    "permissions-policy": ("low", "Permissions-Policy"),
}


class SecurityHeaders(Module):
    META = ModuleMeta(
        id="config_audit/security_headers",
        name="Security headers audit",
        description="Check CSP, HSTS, X-Content-Type-Options, X-Frame-Options, "
        "Referrer-Policy and Permissions-Policy; one finding per missing header.",
        kind="config_audit",
        references=["OWASP Secure Headers Project"],
        severity="medium",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        resp = await ctx.http.get(url)
        present = {k.lower(): v for k, v in resp.headers.items()}
        missing = []
        findings = []
        for name, (sev, label) in HEADERS.items():
            if name not in present:
                missing.append(label)
                findings.append({
                    "source": "modkit", "target": url,
                    "title": f"Missing security header: {label}",
                    "severity": sev,
                    "evidence": f"{label} not set on {url}",
                })
        evidence = {
            "status_code": resp.status_code,
            "missing": missing,
            "present": [HEADERS[n][1] for n in HEADERS if n in present],
        }
        if missing:
            return ModuleResult(
                status="vulnerable",
                summary=f"{len(missing)} security header(s) missing: " + ", ".join(missing),
                evidence=evidence,
                findings=findings,
            )
        return ModuleResult(
            status="not_vulnerable",
            summary="All audited security headers present",
            evidence=evidence,
        )
