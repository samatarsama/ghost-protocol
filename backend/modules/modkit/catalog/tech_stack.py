"""discovery/tech_stack -- detect products/versions via the version scanner.

Thin wrapper over ``modules.intel.version_scanner.scan_versions`` so the modkit
UI can run the existing fingerprint engine as a module. Read-only probing of
well-known paths, exactly as the Versions tab does.
"""
from __future__ import annotations

from modules.modkit.base import Module, ModuleMeta, ModuleResult, Option


class TechStack(Module):
    META = ModuleMeta(
        id="discovery/tech_stack",
        name="Technology stack detection",
        description="Run the suite's version scanner against the target and return "
        "detected products and versions.",
        kind="discovery",
        references=["OWASP-WSTG-INFO-08"],
        severity="info",
        options=[
            Option("URL", required=True, kind="url", description="Target base URL"),
            Option("timeout", required=False, default=15, kind="int",
                   description="Per-request timeout (seconds)"),
        ],
        authors=["recon-suite"],
    )

    async def run(self, ctx: "ModuleContext") -> ModuleResult:  # type: ignore[name-defined]
        from modules.intel.version_scanner import scan_versions

        url = ctx.opt("URL")
        timeout = int(ctx.opt("timeout", 15) or 15)
        try:
            data = await scan_versions(url, timeout=timeout)
        except Exception as exc:  # noqa: BLE001
            return ModuleResult(
                status="indeterminate",
                summary=f"version scan failed: {type(exc).__name__}: {exc}",
                evidence={"error": str(exc)},
            )

        detections = data.get("detections", []) or []
        products = [
            f"{d.get('product')} {d.get('version') or '?'}".strip() for d in detections
        ]
        findings = []
        for d in detections:
            label = f"{d.get('product')} {d.get('version') or '(version unknown)'}"
            findings.append({
                "source": "modkit", "target": url,
                "title": f"Technology detected: {label}",
                "severity": "info",
                "evidence": str({k: d.get(k) for k in ("vendor", "product", "version", "cpe", "confidence")})[:500],
                "payload": d.get("cpe") or "",
            })
        summary = (
            "Detected: " + ", ".join(products[:10]) if products else "No products detected"
        )
        return ModuleResult(
            status="ok",
            summary=summary,
            evidence={"final_url": data.get("final_url"), "detections": detections,
                      "probed": data.get("probed")},
            findings=findings,
            raw=data,
        )
