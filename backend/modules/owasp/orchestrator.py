#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""OWASP Top 10 scan orchestrator.

``run_owasp_scan`` validates the target against the loaded scope, opens one
shared ``httpx.AsyncClient`` for all checks, runs each requested category check
(each wrapped so a failure is isolated), aggregates the findings, and pushes
them to the local reports API with a ``pending_findings.jsonl`` fallback.

Findings are pushed to reports with ``source="owasp"``. The OWASP category is
preserved as a ``[A0X]`` title prefix and the CWE/remediation are folded into
the pushed evidence so nothing is lost.
"""

from __future__ import annotations

import json
import os
import time
from typing import List, Optional

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore

from . import checks as checks_mod

# Scope + jobs live at the backend top level (app runs with --app-dir backend).
import scope as scope_mod  # type: ignore

_HERE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
PENDING_PATH = (
    os.environ.get("RECON_PENDING_FINDINGS")
    or os.path.join(_HERE, "reports", "pending_findings.jsonl")
)

ALL_CATEGORIES = ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"]


# ---------------------------------------------------------------------------
# Reports push (mirrors routes/scanners.py: trust_env=False + jsonl fallback)
# ---------------------------------------------------------------------------
def _reports_url() -> str:
    return f"http://127.0.0.1:{os.environ.get('PORT') or 8900}/api/reports/finding"


def _to_submission(f: dict) -> dict:
    """Convert an internal OWASP finding to a reports FindingSubmission dict."""
    cat = f.get("category", "?")
    title = f.get("title", "")
    sev = f.get("severity", "info")
    if sev not in ("info", "low", "medium", "high", "critical"):
        sev = "info"
    evidence = f.get("evidence", "") or ""
    extra = []
    if f.get("cwe"):
        extra.append(f"CWE: {f['cwe']}")
    if f.get("remediation"):
        extra.append(f"Remediation: {f['remediation']}")
    if extra:
        evidence = (evidence + "  |  " + " | ".join(extra)).strip(" |")
    return {
        "source": "owasp",
        "target": f.get("target", ""),
        "title": f"[{cat}] {title}",
        "severity": sev,
        "evidence": evidence[:500],
        "payload": f.get("payload") or cat,
        "response_snippet": (f.get("remediation") or "")[:200],
    }


async def _push_findings(findings: List[dict]) -> tuple[int, int]:
    """POST each finding to the local reports API; cache the rest. Returns
    (pushed, cached)."""
    if not findings:
        return 0, 0
    submissions = [_to_submission(f) for f in findings]
    pushed = 0
    pending: list[dict] = []
    if httpx is None:
        pending = list(submissions)
    else:
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            down = False
            for sub in submissions:
                if down:
                    pending.append(sub)
                    continue
                try:
                    resp = await client.post(_reports_url(), json=sub)
                except httpx.HTTPError:
                    down = True
                    pending.append(sub)
                    continue
                if resp.is_success:
                    pushed += 1
                else:
                    pending.append(sub)
                    if resp.status_code == 404:
                        down = True
    if pending:
        try:
            os.makedirs(os.path.dirname(PENDING_PATH), exist_ok=True)
            with open(PENDING_PATH, "a", encoding="utf-8") as fh:
                for sub in pending:
                    fh.write(json.dumps(sub, ensure_ascii=False) + "\n")
        except OSError:
            pass
    return pushed, len(pending)


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------
async def run_owasp_scan(
    url: str,
    *,
    categories: Optional[List[str]] = None,
    timeout: int = 30,
    a09_note: bool = True,
    push: bool = True,
) -> dict:
    """Run the OWASP Top 10 hunter against ``url``.

    Parameters
    ----------
    url : str
        Target URL. Validated against the loaded scope before any request.
    categories : list[str] | None
        Subset of ``A01``..``A10`` to run; ``None`` runs all ten.
    timeout : int
        Per-request timeout (seconds) for the shared client.
    a09_note : bool
        When False, the advisory A09 logging note is suppressed even if A09 is
        requested (keeps it from spamming reports on repeat scans).
    push : bool
        When False, findings are aggregated/returned but not pushed to reports.

    Returns a dict ``{"url", "findings", "stages", "pushed", "cached"}``.
    """
    # 1) Scope gate, refuse before touching the network.
    scope_mod.require_in_scope(scope_mod.get_current_scope(), url=url)

    # Normalize/validate requested categories.
    if categories:
        wanted = [c.upper() for c in categories if c.upper() in checks_mod.CHECKS]
    else:
        wanted = list(ALL_CATEGORIES)
    if not wanted:
        wanted = list(ALL_CATEGORIES)

    all_findings: list[dict] = []
    stages: list[dict] = []

    if httpx is None:
        raise RuntimeError("httpx is required for OWASP scanning but is not installed.")

    # 2) One shared client for all checks.
    async with httpx.AsyncClient(
        follow_redirects=True,
        timeout=float(timeout),
        http2=False,
        verify=True,
        headers={"User-Agent": "recon-suite-owasp/0.1"},
    ) as session:
        # 3) Run each requested check, isolated.
        for cat in wanted:
            if cat == "A09" and not a09_note:
                stages.append({"category": cat, "duration": 0.0,
                               "findings_count": 0, "skipped": "a09_note disabled"})
                continue
            fn = checks_mod.CHECKS[cat]
            t0 = time.time()
            try:
                found = await fn(url, session)
                if not isinstance(found, list):
                    found = []
                error = None
            except Exception as exc:  # noqa: BLE001 - one bad check must not kill the run
                found = []
                error = f"{type(exc).__name__}: {exc}"
            dt = round(time.time() - t0, 3)
            all_findings.extend(found)
            stage = {
                "category": cat,
                "title": checks_mod.CATEGORY_TITLES.get(cat, cat),
                "duration": dt,
                "findings_count": len(found),
            }
            if error:
                stage["error"] = error
            stages.append(stage)

    # 4) Push + fallback.
    pushed = cached = 0
    if push:
        pushed, cached = await _push_findings(all_findings)

    return {
        "url": url,
        "categories": wanted,
        "findings": all_findings,
        "finding_count": len(all_findings),
        "stages": stages,
        "pushed": pushed,
        "cached": cached,
    }
