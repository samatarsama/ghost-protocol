"""FastAPI router exposing the HTTP fuzzer at POST /api/scanners/fuzzer.

The fuzzer (``<project>/tools/fuzzer/fuzzer.py``) has no ``--scope`` /
``--i-have-permission`` gate of its own, so we gate it at the route level:
the target URL must be in the loaded scope, or we refuse. Everything else
(subprocess run, JSON parse, finding push) reuses the helpers in
``routes.scanners``.
"""
from __future__ import annotations

import json
import os
import tempfile
from typing import Optional

from fastapi import APIRouter
from pydantic import BaseModel

import jobs as jobs_mod
import scope as scope_mod

from routes.scanners import _err, _push_findings, _run_cli

try:  # audit is optional, degrade to a no-op decorator if it isn't present
    from modules.audit import audit_command  # type: ignore
except Exception:  # noqa: BLE001
    def audit_command(*_a, **_k):  # type: ignore
        def _wrap(fn):
            return fn
        return _wrap

router = APIRouter(prefix="/api/scanners", tags=["scanners"])

import os as _os
_HERE = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
FUZZER = _os.environ.get("RECON_FUZZER_PATH") or _os.path.join(_HERE, "tools", "fuzzer", "fuzzer.py")


class FuzzerBody(BaseModel):
    url: str
    wordlist: Optional[str] = None      # no CLI equivalent; informational
    threads: Optional[int] = None       # mapped to --concurrency
    mc: Optional[str] = None            # no CLI equivalent; informational
    param: Optional[str] = None
    method: str = "GET"
    iterations: Optional[int] = None
    body_type: str = "json"


def _severity(anomalies: list[str]) -> str:
    joined = " ".join(anomalies)
    if "stack_trace" in joined or "5xx" in joined or "server_error" in joined:
        return "high"
    if "reflection" in joined or "exception" in joined or "content_type" in joined:
        return "medium"
    return "low"


def _norm_fuzzer(report: dict, url: str) -> list[dict]:
    target = (report.get("target") or {}).get("url") or url
    seen = set()
    out: list[dict] = []
    for r in report.get("results", []):
        anomalies = r.get("anomalies") or []
        if not anomalies:
            continue
        key = (r.get("parameter"), r.get("category"), tuple(sorted(anomalies)))
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "source": "fuzzer",
            "target": target,
            "title": f"Fuzzing anomaly ({', '.join(anomalies)}) on '{r.get('parameter')}'",
            "severity": _severity(anomalies),
            "evidence": json.dumps({
                "category": r.get("category"),
                "location": r.get("location"),
                "status": r.get("status"),
                "payload": r.get("payload_repr"),
            }, ensure_ascii=False)[:500],
            "payload": (r.get("payload_repr") or "")[:300],
            "response_snippet": (r.get("snippet") or "")[:200],
        })
        if len(out) >= 50:
            break
    return out


async def _fuzzer_job(args, target, outpath) -> dict:
    try:
        rc, out, err = await _run_cli_abs(FUZZER, args)
        report: dict = {}
        parse_error = None
        if outpath and os.path.exists(outpath):
            try:
                with open(outpath, "r", encoding="utf-8") as fh:
                    report = json.load(fh)
            except (OSError, json.JSONDecodeError) as exc:
                parse_error = str(exc)
        findings = _norm_fuzzer(report, target) if report else []
        pushed, cached = await _push_findings(findings)
        return {
            "returncode": rc,
            "target": target,
            "findings": findings,
            "finding_count": len(findings),
            "pushed": pushed,
            "cached": cached,
            "summary": report.get("summary"),
            "parse_error": parse_error,
            "stderr_tail": err[-2000:],
        }
    finally:
        if outpath:
            try:
                os.unlink(outpath)
            except OSError:
                pass


async def _run_cli_abs(script_path: str, args: list[str]):
    """Like routes.scanners._run_cli but for an absolute script path."""
    import asyncio
    import sys
    proc = await asyncio.create_subprocess_exec(
        sys.executable, script_path, *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=os.path.dirname(script_path),
    )
    out, err = await proc.communicate()
    return (
        proc.returncode if proc.returncode is not None else -1,
        out.decode("utf-8", "replace"),
        err.decode("utf-8", "replace"),
    )


@router.post("/fuzzer")
@audit_command("scanners.fuzzer", source="frontend")
async def fuzzer(body: FuzzerBody):
    # Route-level scope gate (the fuzzer has no scope flag of its own).
    try:
        scope_mod.require_in_scope(scope_mod.get_current_scope(), url=body.url)
    except scope_mod.ScopeViolation as exc:
        return _err(403, "out_of_scope", exc)

    fd, outpath = tempfile.mkstemp(prefix="fuzzer_", suffix=".json")
    os.close(fd)
    args = ["--url", body.url, "--method", body.method,
            "--body-type", body.body_type, "--output", outpath,
            "--param", body.param or "q"]
    if body.threads:
        args += ["--concurrency", str(int(body.threads))]
    if body.iterations:
        args += ["--iterations", str(int(body.iterations))]
    job_id = jobs_mod.submit_job(
        _fuzzer_job(args, body.url, outpath),
        name=f"fuzzer {body.url}", kind="scanner.fuzzer")
    return {"job_id": job_id}
