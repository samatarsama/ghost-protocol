"""poc/subdomain_takeover -- detect a dangling CNAME takeover.

Resolves the target host's CNAME chain and, for a CNAME pointing at a
takeover-prone service, fetches the target and matches the service's
"unclaimed" response fingerprint. Both signals (CNAME to the service AND the
unclaimed fingerprint) are required before a finding is raised. Detection only:
no resource is claimed.

Signatures adapted from EdOverflow's can-i-take-over-xyz project.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

# service -> (cname substrings, unclaimed-response fingerprints)
SERVICES = {
    "Heroku": (("herokudns.com", "herokuapp.com"), ("No such app", "herokucdn.com/error-pages/no-such-app.html")),
    "AWS/S3": (("s3.amazonaws.com", "s3-website"), ("NoSuchBucket", "The specified bucket does not exist")),
    "GitHub Pages": (("github.io", "github.map.fastly.net"), ("There isn't a GitHub Pages site here",)),
    "Fastly": (("fastly.net",), ("Fastly error: unknown domain",)),
    "Azure": (("azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net"),
              ("404 Web Site not found",)),
    "Unbounce": (("unbouncepages.com",), ("The requested URL was not found on this server",
                                           "Trying to access your account?")),
}


class SubdomainTakeover(Module):
    META = ModuleMeta(
        id="poc/subdomain_takeover",
        name="Subdomain takeover (detection)",
        description="Resolve the host CNAME and match takeover-prone services "
        "(Heroku, S3, GitHub Pages, Fastly, Azure, Unbounce) against their "
        "unclaimed-response fingerprints.",
        kind="poc",
        references=[
            "CWE-350",
            "https://github.com/EdOverflow/can-i-take-over-xyz",
        ],
        severity="high",
        options=[Option("URL", required=True, kind="url", description="Target URL")],
        authors=["recon-suite"],
    )

    def _resolve_cname(self, host: str) -> str:
        try:
            import socket

            # getaddrinfo won't give the CNAME; use the canonical name resolver.
            canon = socket.getfqdn(host)
            return canon if canon and canon != host else ""
        except Exception:  # noqa: BLE001
            return ""

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        url = ctx.opt("URL")
        host = urlsplit(url).hostname or ""
        cname = self._resolve_cname(host)

        # Fetch the target body for fingerprinting.
        body = ""
        status_code = None
        try:
            resp = await ctx.http.get(url)
            status_code = resp.status_code
            body = resp.text or ""
        except Exception as exc:  # noqa: BLE001
            ctx.logger.info("takeover fetch failed: %r", exc)

        matched_service = None
        matched_fp = None
        for service, (cname_subs, fingerprints) in SERVICES.items():
            cname_hit = any(sub in (cname or "").lower() or sub in host.lower() for sub in cname_subs)
            fp_hit = next((fp for fp in fingerprints if fp.lower() in body.lower()), None)
            if cname_hit and fp_hit:
                matched_service, matched_fp = service, fp_hit
                break

        evidence = {
            "host": host,
            "cname": cname,
            "status_code": status_code,
            "service": matched_service,
            "matched_fingerprint": matched_fp,
        }
        if matched_service:
            return ModuleResult(
                status="vulnerable",
                summary=f"Possible subdomain takeover ({matched_service}): dangling CNAME + unclaimed fingerprint",
                evidence=evidence,
                findings=[{
                    "source": "modkit", "target": url,
                    "title": f"Subdomain takeover candidate: {matched_service}",
                    "severity": "high",
                    "evidence": f"host={host} cname={cname} fingerprint={matched_fp!r}",
                }],
            )
        return ModuleResult(
            status="not_vulnerable",
            summary="No dangling-CNAME takeover fingerprint matched",
            evidence=evidence,
        )
