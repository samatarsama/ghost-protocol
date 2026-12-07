"""auxiliary/http_fingerprint -- passive server fingerprint.

GETs ``/`` and reports the identifying response headers (Server, X-Powered-By,
Via) plus the page ``<title>`` and any ``<meta name=generator>``. Pure
information gathering: nothing is sent that a browser would not send.
"""
from __future__ import annotations

import re

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_GENERATOR = re.compile(
    r"<meta[^>]+name=['\"]generator['\"][^>]+content=['\"]([^'\"]+)['\"]", re.I
)


class HttpFingerprint(Module):
    META = ModuleMeta(
        id="auxiliary/http_fingerprint",
        name="HTTP server fingerprint",
        description="GET / and read Server/X-Powered-By/Via headers plus the page "
        "title and meta generator to identify the stack.",
        kind="auxiliary",
        references=["OWASP-WSTG-INFO-02"],
        severity="info",
        options=[Option("URL", required=True, kind="url", description="Target base URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        resp = await ctx.http.get(url)
        body = resp.text or ""
        headers = {k.lower(): v for k, v in resp.headers.items()}
        server = headers.get("server")
        powered = headers.get("x-powered-by")
        via = headers.get("via")
        title_m = _TITLE.search(body)
        gen_m = _GENERATOR.search(body)
        title = (title_m.group(1).strip() if title_m else "")[:200]
        generator = gen_m.group(1).strip() if gen_m else ""

        products = [p for p in (server, powered, generator) if p]
        evidence = {
            "status_code": resp.status_code,
            "server": server,
            "x_powered_by": powered,
            "via": via,
            "title": title,
            "generator": generator,
        }
        summary = (
            "Server banner: " + ", ".join(products)
            if products
            else "No identifying headers exposed"
        )
        findings = []
        if products:
            findings.append(
                {
                    "source": "modkit",
                    "target": url,
                    "title": "HTTP fingerprint: " + ", ".join(products),
                    "severity": "info",
                    "evidence": str(evidence)[:500],
                    "response_snippet": title,
                }
            )
        return ModuleResult(
            status="ok",
            summary=summary,
            evidence=evidence,
            findings=findings,
        )
