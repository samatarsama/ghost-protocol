"""vuln_check/cors_misconfig -- detect an over-permissive CORS policy.

Sends a benign ``Origin`` header with a value the target does not own and checks
whether the server reflects it in ``Access-Control-Allow-Origin`` while also
setting ``Access-Control-Allow-Credentials: true``. That combination lets any
site read authenticated responses. Detection only: no cross-origin data is read.
"""
from __future__ import annotations

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

EVIL_ORIGIN = "https://evil.recon-check.local"


class CorsMisconfig(Module):
    META = ModuleMeta(
        id="vuln_check/cors_misconfig",
        name="CORS misconfiguration",
        description="Send a foreign Origin and check whether it is reflected in "
        "Access-Control-Allow-Origin together with Allow-Credentials: true.",
        kind="vuln_check",
        references=["CWE-346", "OWASP-WSTG-CLNT-07"],
        severity="medium",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        resp = await ctx.http.get(url, headers={"Origin": EVIL_ORIGIN})
        acao = resp.headers.get("access-control-allow-origin", "")
        acac = (resp.headers.get("access-control-allow-credentials", "") or "").strip().lower()
        reflected = acao.strip() == EVIL_ORIGIN
        wildcard = acao.strip() == "*"
        creds = acac == "true"

        evidence = {
            "sent_origin": EVIL_ORIGIN,
            "access_control_allow_origin": acao,
            "access_control_allow_credentials": acac,
            "reflected": reflected,
            "wildcard": wildcard,
            "status_code": resp.status_code,
        }

        if reflected and creds:
            return ModuleResult(
                status="vulnerable",
                summary="Reflects arbitrary Origin with Allow-Credentials: true",
                evidence=evidence,
                findings=[{
                    "source": "modkit", "target": url,
                    "title": "CORS: arbitrary Origin reflected with credentials",
                    "severity": "high",
                    "evidence": f"ACAO={acao} ACAC={acac}",
                }],
            )
        if reflected or (wildcard and creds):
            return ModuleResult(
                status="vulnerable",
                summary="Permissive CORS policy (Origin reflected or wildcard+creds)",
                evidence=evidence,
                findings=[{
                    "source": "modkit", "target": url,
                    "title": "CORS: permissive Access-Control-Allow-Origin",
                    "severity": "medium",
                    "evidence": f"ACAO={acao} ACAC={acac}",
                }],
            )
        return ModuleResult(
            status="not_vulnerable",
            summary="No reflected-origin CORS misconfiguration detected",
            evidence=evidence,
        )
