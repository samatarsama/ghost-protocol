"""Version detection + CVE mapping API.

  POST /api/versions/scan          {"url": ...}                       -> {"job_id": ...}
  POST /api/versions/lookup        {"product":, "vendor":, "version":} -> CVE list (no scanning)
  GET  /api/versions/fingerprints                                      -> the fingerprints table

A scan job detects versions (modules.intel.version_scanner), looks each
versioned component up (modules.intel.cve_db), grades the target
(modules.intel.cvss) and pushes one finding per component and per CVE to the
reports API, falling back to the pending-findings cache like the other
scanner routes.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

import jobs as jobs_mod
import scope as scope_mod
from modules.intel import cve_db, cvss, version_scanner

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore

logger = logging.getLogger("recon_suite.versions")

_HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PENDING_PATH = (os.environ.get("RECON_PENDING_FINDINGS")
                or os.path.join(_HERE, "reports", "pending_findings.jsonl"))
SOURCE = "versions"
LOOKUP_CONCURRENCY = 4
# Per component, only the worst N CVEs become report findings (all of them
# stay in the job result).
MAX_CVE_FINDINGS = int(os.environ.get("RECON_VERSIONS_MAX_FINDINGS") or 10)

router = APIRouter(prefix="/api/versions", tags=["versions"])


class ScanBody(BaseModel):
    url: str
    timeout: int = 15
    push: bool = True


class LookupBody(BaseModel):
    product: str
    vendor: str = ""
    version: Optional[str] = None


def _err(status: int, error: str, detail):
    return JSONResponse(status_code=status, content={"error": error, "detail": str(detail)})


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
def component_target(url: str, det: dict) -> str:
    return f"{url} component:{det.get('vendor') or '?'}/{det.get('product')}:{det.get('version') or '*'}"


def build_findings(url: str, components: list) -> list:
    findings = []
    for comp in components:
        target = component_target(url, comp)
        label = f"{comp.get('product')} {comp.get('version') or '(version unknown)'}"
        findings.append({
            "source": SOURCE,
            "target": target,
            "title": f"Version disclosed: {label}",
            "severity": "info",
            "evidence": json.dumps({k: comp.get(k) for k in ("source", "cpe", "evidence", "confidence")},
                                   ensure_ascii=False)[:500],
            "payload": comp.get("cpe") or "",
            "response_snippet": (comp.get("evidence") or "")[:200],
        })
        for cve in (comp.get("cves") or [])[:MAX_CVE_FINDINGS]:
            metric = cve.get("cvss") or {}
            score = metric.get("baseScore")
            findings.append({
                "source": SOURCE,
                "target": target,
                "title": f"{cve.get('id')} in {label}" + (f" (CVSS {score})" if score is not None else ""),
                "severity": cvss.report_severity(score),
                "evidence": json.dumps({
                    "cve": cve.get("id"), "cvss": metric, "cwe": cve.get("cwe"),
                    "cve_source": comp.get("cve_source"), "detected_by": comp.get("evidence"),
                }, ensure_ascii=False)[:500],
                "payload": comp.get("cpe") or "",
                "response_snippet": (cve.get("description") or "")[:200],
            })
    return findings


def _reports_url() -> str:
    return f"http://127.0.0.1:{os.environ.get('PORT') or 8900}/api/reports/finding"


async def push_findings(findings: list) -> dict:
    """POST each finding to the local reports API; cache whatever did not land."""
    summary = {"pushed": 0, "cached": 0, "error": None}
    if not findings:
        return summary
    pending = []
    if httpx is None:
        pending = list(findings)
        summary["error"] = "httpx not installed"
    else:
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            down = False
            for finding in findings:
                if down:
                    pending.append(finding)
                    continue
                try:
                    resp = await client.post(_reports_url(), json=finding)
                except httpx.HTTPError as exc:
                    down = True
                    summary["error"] = f"reports API unreachable: {exc.__class__.__name__}"
                    pending.append(finding)
                    continue
                if resp.is_success:
                    summary["pushed"] += 1
                    continue
                pending.append(finding)
                if resp.status_code in (404, 422):
                    # 422: the reports model rejected the finding outright,
                    # which will be true of every other one too.
                    down = True
                    summary["error"] = f"reports API answered HTTP {resp.status_code}: {resp.text[:300]}"
    if pending:
        try:
            os.makedirs(os.path.dirname(PENDING_PATH), exist_ok=True)
            with open(PENDING_PATH, "a", encoding="utf-8") as fh:
                for finding in pending:
                    fh.write(json.dumps(finding, ensure_ascii=False) + "\n")
            summary["cached"] = len(pending)
        except OSError as exc:
            summary["error"] = f"{summary['error'] or ''} pending cache write failed: {exc}".strip()
    if summary["error"]:
        logger.warning("versions: %d finding(s) not pushed (%s)", len(pending), summary["error"])
    return summary


# ---------------------------------------------------------------------------
# Scan job
# ---------------------------------------------------------------------------
async def _annotate(det: dict, sem: asyncio.Semaphore) -> dict:
    comp = dict(det, cves=[], cve_source=None, cve_total=0, cve_error=None)
    if not det.get("version") or not det.get("cpe"):
        comp["cve_source"] = "skipped"
        comp["cve_error"] = ("no version detected" if det.get("cpe")
                             else "no CPE mapping for this product")
    else:
        async with sem:
            try:
                res = await cve_db.lookup_cves_detailed(det["product"], det.get("vendor") or "",
                                                        det["version"], cpe=det["cpe"])
            except Exception as exc:  # noqa: BLE001 - one bad lookup must not sink the scan
                comp["cve_source"] = "error"
                comp["cve_error"] = f"{exc.__class__.__name__}: {exc}"[:200]
            else:
                comp.update(cves=res["cves"], cve_source=res["source"],
                            cve_total=res["total"], cve_error=res["error"])
    scores = [(c.get("cvss") or {}).get("baseScore") for c in comp["cves"]]
    comp["grade"] = cvss.aggregate_grade(scores)
    return comp


async def run_scan(url: str, *, timeout: int = 15, push: bool = True) -> dict:
    scan = await version_scanner.scan_versions(url, timeout=timeout)
    sem = asyncio.Semaphore(LOOKUP_CONCURRENCY)
    components = list(await asyncio.gather(*[_annotate(d, sem) for d in scan["detections"]]))
    components.sort(key=lambda c: -(c["grade"]["worst"] or -1))
    all_scores = [(c.get("cvss") or {}).get("baseScore") for comp in components for c in comp["cves"]]
    grade = cvss.aggregate_grade(all_scores)
    sources = sorted({c["cve_source"] for c in components if c["cve_source"] not in (None, "skipped")})
    findings = build_findings(url, components)
    pushed = await push_findings(findings) if push else {"pushed": 0, "cached": 0, "error": "push disabled"}
    return {
        "url": scan["url"],
        "final_url": scan.get("final_url"),
        "status": scan.get("status"),
        "grade": grade,
        "components": components,
        "detections": scan["detections"],
        "cve_sources": sources,
        "cve_fallback_used": "fallback" in sources,
        "findings": findings,
        "finding_count": len(findings),
        "pushed": pushed["pushed"],
        "cached": pushed["cached"],
        "push_error": pushed["error"],
        "probed": scan.get("probed"),
        "skipped": scan.get("skipped"),
        "errors": scan.get("errors"),
        "extras": scan.get("extras"),
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.post("/scan")
async def scan(body: ScanBody):
    url = body.url.strip()
    if not url.lower().startswith(("http://", "https://")):
        return _err(400, "bad_request", "url must start with http:// or https://")
    try:
        scope_mod.require_in_scope(scope_mod.get_current_scope(), url=url)
    except scope_mod.ScopeViolation as exc:
        return _err(403, "out_of_scope", exc)
    timeout = max(1, min(int(body.timeout or 15), 60))
    job_id = jobs_mod.submit_job(run_scan(url, timeout=timeout, push=body.push),
                                 name=f"versions {url}", kind="versions.scan")
    return {"job_id": job_id}


@router.post("/lookup")
async def lookup(body: LookupBody):
    product = body.product.strip()
    if not product:
        return _err(400, "bad_request", "product is required")
    try:
        res = await cve_db.lookup_cves_detailed(product, body.vendor, body.version)
    except ValueError as exc:
        return _err(400, "bad_request", exc)
    scores = [(c.get("cvss") or {}).get("baseScore") for c in res["cves"]]
    return dict(res, count=len(res["cves"]), grade=cvss.aggregate_grade(scores))


@router.get("/fingerprints")
def fingerprints():
    table = version_scanner.load_fingerprints()
    counts = {k: len(v) for k, v in table.items() if isinstance(v, (list, dict))}
    return {
        "products": version_scanner.known_products(),
        "product_count": len(version_scanner.known_products()),
        "counts": counts,
        "probe_paths": version_scanner.probe_paths(),
        "fallback_cves": len(cve_db.load_fallback()),
        "fingerprints": {k: v for k, v in table.items() if not k.startswith("_")},
    }
