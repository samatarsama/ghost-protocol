"""vuln_check/cve_2017_5638_struts -- PRESENCE CHECK ONLY for CVE-2017-5638.

This module is a *presence probe*, NOT an exploit. It sends a benign
``Content-Type`` header containing an OGNL *syntax marker* (``%{(#test='test')}``)
that does nothing when evaluated, then inspects the response for Apache Struts
error signatures. It never sends a working OGNL payload and never executes
anything on the target.

Decision rule:
* Struts fingerprint present AND the server rejected the input with HTTP 400
  -> ``not_vulnerable`` (the Jakarta multipart parser is rejecting bad input).
* Struts fingerprint present with a 5xx / OGNL-evaluation signature
  -> ``vulnerable`` (presence of the flawed parser behaviour).
* Otherwise -> ``not_vulnerable`` / ``indeterminate``.

For actual exploitation use Metasploit in your own terminal; this suite is the
detection layer only.
"""
from __future__ import annotations

import re

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

# A harmless OGNL *marker* -- it references a throwaway string and performs no
# action, so even an evaluating server does nothing observable to its state.
OGNL_MARKER = "%{(#test='test')}"

_STRUTS_SIG = re.compile(
    r"org\.apache\.struts|struts2|ognl\.|OgnlException|Jakarta|com\.opensymphony\.xwork2",
    re.I,
)


class Cve20175638Struts(Module):
    META = ModuleMeta(
        id="vuln_check/cve_2017_5638_struts",
        name="Apache Struts CVE-2017-5638 (presence check)",
        description="PRESENCE CHECK ONLY. Sends a benign OGNL syntax marker in "
        "Content-Type and looks for Struts error signatures. No exploitation.",
        kind="vuln_check",
        references=["CVE-2017-5638", "CWE-20"],
        severity="high",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        resp = await ctx.http.get(url, headers={"Content-Type": OGNL_MARKER})
        body = resp.text or ""
        struts = bool(_STRUTS_SIG.search(body)) or bool(
            _STRUTS_SIG.search(resp.headers.get("x-powered-by", "") or "")
        )
        status_code = resp.status_code

        evidence = {
            "sent_content_type": OGNL_MARKER,
            "status_code": status_code,
            "struts_fingerprint": struts,
            "note": "presence check only; no exploit sent",
            "snippet": body[:300],
        }

        # Fingerprint present but input rejected (400) -> not vulnerable.
        if struts and status_code == 400:
            return ModuleResult(
                status="not_vulnerable",
                summary="Struts detected but rejected the input (HTTP 400): not vulnerable",
                evidence=evidence,
            )
        if struts and (status_code >= 500 or status_code == 200):
            return ModuleResult(
                status="vulnerable",
                summary="Struts error signature present without input rejection (CVE-2017-5638 likely)",
                evidence=evidence,
                findings=[{
                    "source": "modkit", "target": url,
                    "title": "Apache Struts CVE-2017-5638 fingerprint present (presence check)",
                    "severity": "high",
                    "evidence": f"HTTP {status_code}; struts signature matched (no exploit sent)",
                    "response_snippet": body[:200],
                }],
            )
        if struts:
            return ModuleResult(
                status="indeterminate",
                summary=f"Struts detected but response inconclusive (HTTP {status_code})",
                evidence=evidence,
            )
        return ModuleResult(
            status="not_vulnerable",
            summary="No Apache Struts fingerprint detected",
            evidence=evidence,
        )
