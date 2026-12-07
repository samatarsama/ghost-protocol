"""poc/open_redirect -- safe open-redirect proof of concept.

Tests common redirect parameters with a canary URL on the ``.invalid`` TLD,
which by RFC 6761 never resolves. A finding is raised ONLY when the response
``Location`` redirects *exactly* to the canary (scheme+host match), so a partial
or reflected-but-not-honoured value does not produce a false positive. The
canary is unreachable, so nothing is ever actually followed.
"""
from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit, parse_qs, urlencode

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

CANARY = "https://recon-canary.invalid/"
PARAMS = ("url", "redirect", "next", "return", "returnUrl", "callback", "dest", "destination")


def _redirects_to_canary(location: str) -> bool:
    """True only when Location points at the canary host over http(s)."""
    if not location:
        return False
    loc = location.strip()
    if loc == CANARY or loc.rstrip("/") == CANARY.rstrip("/"):
        return True
    parts = urlsplit(loc)
    canary = urlsplit(CANARY)
    # Exact host match on an absolute redirect; ignores trailing slash/path.
    return parts.scheme in ("http", "https") and parts.netloc == canary.netloc


class OpenRedirect(Module):
    META = ModuleMeta(
        id="poc/open_redirect",
        name="Open redirect (safe PoC)",
        description="Probe common redirect params with an unresolvable .invalid "
        "canary; flags only when Location redirects exactly to the canary.",
        kind="poc",
        references=["CWE-601", "OWASP-WSTG-CLNT-04"],
        severity="medium",
        options=[Option("URL", required=True, kind="url", description="Target URL (with or without a query)")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        base = ctx.opt("URL")
        parts = urlsplit(base)
        hits = []
        probed = []
        for param in PARAMS:
            q = parse_qs(parts.query, keep_blank_values=True)
            q[param] = [CANARY]
            test_url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(q, doseq=True), ""))
            probed.append({"param": param, "url": test_url})
            try:
                resp = await ctx.http.get(test_url)
            except Exception as exc:  # noqa: BLE001
                ctx.logger.info("open_redirect probe failed (%s): %r", param, exc)
                continue
            location = resp.headers.get("location", "") or ""
            if resp.status_code in (301, 302, 303, 307, 308) and _redirects_to_canary(location):
                hits.append({"param": param, "location": location, "status": resp.status_code})

        evidence = {"canary": CANARY, "params_tested": list(PARAMS), "hits": hits}
        if hits:
            findings = [{
                "source": "modkit", "target": base,
                "title": f"Open redirect via '{h['param']}' parameter",
                "severity": "medium",
                "evidence": f"{h['param']} -> Location: {h['location']} (HTTP {h['status']})",
                "payload": CANARY,
            } for h in hits]
            params = ", ".join(h["param"] for h in hits)
            return ModuleResult(
                status="vulnerable",
                summary=f"Open redirect confirmed via: {params}",
                evidence=evidence,
                findings=findings,
            )
        return ModuleResult(
            status="not_vulnerable",
            summary="No parameter redirected to the canary",
            evidence=evidence,
        )
