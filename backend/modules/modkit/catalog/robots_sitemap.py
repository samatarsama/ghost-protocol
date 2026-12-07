"""auxiliary/robots_sitemap -- read robots.txt and sitemap.xml.

Fetches ``/robots.txt`` and ``/sitemap.xml`` and lists the Disallow paths and
indexed URLs they disclose. Purely passive reading of files the site publishes.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option

_DISALLOW = re.compile(r"^\s*Disallow:\s*(\S+)", re.I | re.M)
_LOC = re.compile(r"<loc>\s*([^<]+?)\s*</loc>", re.I)


class RobotsSitemap(Module):
    META = ModuleMeta(
        id="auxiliary/robots_sitemap",
        name="robots.txt / sitemap.xml",
        description="Fetch robots.txt and sitemap.xml; list disallowed paths and "
        "indexed URLs the site discloses.",
        kind="auxiliary",
        references=["OWASP-WSTG-INFO-03"],
        severity="info",
        options=[Option("URL", required=True, kind="url", description="Target base URL")],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        base = ctx.opt("URL")
        robots_url = urljoin(base, "/robots.txt")
        sitemap_url = urljoin(base, "/sitemap.xml")

        disallow, indexed = [], []
        robots_status = sitemap_status = None
        try:
            r = await ctx.http.get(robots_url)
            robots_status = r.status_code
            if r.status_code == 200:
                disallow = _DISALLOW.findall(r.text or "")
        except Exception as exc:  # noqa: BLE001
            ctx.logger.info("robots fetch failed: %r", exc)
        try:
            s = await ctx.http.get(sitemap_url)
            sitemap_status = s.status_code
            if s.status_code == 200:
                indexed = _LOC.findall(s.text or "")[:200]
        except Exception as exc:  # noqa: BLE001
            ctx.logger.info("sitemap fetch failed: %r", exc)

        evidence = {
            "robots_status": robots_status,
            "sitemap_status": sitemap_status,
            "disallow": disallow,
            "indexed_urls": indexed,
        }
        findings = []
        if disallow:
            findings.append(
                {
                    "source": "modkit",
                    "target": robots_url,
                    "title": f"robots.txt discloses {len(disallow)} disallowed path(s)",
                    "severity": "info",
                    "evidence": ", ".join(disallow[:30]),
                }
            )
        summary = f"{len(disallow)} disallow rule(s), {len(indexed)} indexed URL(s)"
        return ModuleResult(status="ok", summary=summary, evidence=evidence, findings=findings)
