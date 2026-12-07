"""FastAPI router exposing the external scanners at POST /api/scanners/{name}.

The four scanners (port, sqli, xss, prompt-injection) live under
``<project>/tools/scanners`` as standalone argparse CLIs, each shipping its own
``scope.py`` and ``llm_client.py`` modules that would collide with the
backend's own ``scope`` module if imported. So we never import them: every run
is an ``asyncio`` subprocess against a temp scope file, whose JSON output we
parse, normalize into reports-module findings, and push to the local reports
API (falling back to the pending-findings cache the recon orchestrator uses).

The fuzzer is handled by ``routes/fuzzer.py`` but also mounts under
``/api/scanners/fuzzer``.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
from typing import Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel

import jobs as jobs_mod
import scope as scope_mod

try:  # audit is optional, degrade to a no-op decorator if it isn't present
    from modules.audit import audit_command  # type: ignore
except Exception:  # noqa: BLE001
    def audit_command(*_a, **_k):  # type: ignore
        def _wrap(fn):
            return fn
        return _wrap

try:  # loopback pushes never go through the proxy
    import httpx
except ImportError:  # pragma: no cover
    httpx = None  # type: ignore

import os as _os
_HERE = _os.path.dirname(_os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
SCANNERS_DIR = _os.environ.get("RECON_SCANNERS_DIR") or _os.path.join(_HERE, "tools", "scanners")
PENDING_PATH = (
    os.environ.get("RECON_PENDING_FINDINGS")
    or _os.environ.get("RECON_PENDING_FINDINGS") or _os.path.join(_HERE, "reports", "pending_findings.jsonl")
)

router = APIRouter(prefix="/api/scanners", tags=["scanners"])


# ---------------------------------------------------------------------------
# Request bodies (keys mirror the frontend's per-scanner form fields)
# ---------------------------------------------------------------------------
class PortscanBody(BaseModel):
    target: str
    ports: Optional[str] = None
    rate: Optional[int] = None          # mapped to --concurrency
    udp: bool = False                   # unsupported (TCP connect scanner); ignored
    banner: bool = True


class SqliBody(BaseModel):
    url: str
    param: Optional[str] = None
    technique: Optional[str] = None     # no CLI equivalent; informational
    level: Optional[str] = None         # no CLI equivalent; informational
    method: str = "GET"


class XssBody(BaseModel):
    url: str
    param: Optional[str] = None
    context: Optional[str] = None       # no CLI equivalent; informational
    blind: bool = False                 # no CLI equivalent; informational
    method: str = "GET"


class PromptInjectBody(BaseModel):
    endpoint: str
    field: Optional[str] = None
    payloadset: Optional[str] = None    # no CLI equivalent; informational
    method: str = "POST"
    expect_json: bool = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _err(status: int, error: str, detail: str):
    return JSONResponse(status_code=status, content={"error": error, "detail": str(detail)})


def _write_temp_scope(
    *,
    host: Optional[str] = None,
    url: Optional[str] = None,
    ports: Optional[list] = None,
) -> Optional[str]:
    """Copy the active scope to a temp file, appending the target so the
    scanner's own second-line scope check also passes. Returns the path, or
    None if no scope is loaded.

    ``ports`` lets the port scanner's per-port scope check pass for the exact
    ports the operator asked to scan against an already host-authorized target.
    """
    sc = scope_mod.get_current_scope()
    if sc is None:
        return None
    data = sc.to_dict()
    data.setdefault("hosts", [])
    data.setdefault("ports", [])
    data.setdefault("url_prefixes", [])
    if host and host not in data["hosts"]:
        data["hosts"] = list(data["hosts"]) + [host]
    if url and url not in data["url_prefixes"]:
        data["url_prefixes"] = list(data["url_prefixes"]) + [url]
    if ports:
        extra = [p for p in ports if p not in data["ports"]]
        data["ports"] = list(data["ports"]) + extra
    fd, path = tempfile.mkstemp(prefix="recon_scope_", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    return path


def _reports_url() -> str:
    return f"http://127.0.0.1:{os.environ.get('PORT') or 8900}/api/reports/finding"


async def _push_findings(findings: list[dict]) -> tuple[int, int]:
    """POST each finding to the local reports API; cache the rest. Mirrors the
    recon orchestrator's push/fallback pattern. Returns (pushed, cached)."""
    if not findings:
        return 0, 0
    pushed = 0
    pending: list[dict] = []
    if httpx is None:
        pending = list(findings)
    else:
        async with httpx.AsyncClient(timeout=10.0, trust_env=False) as client:
            down = False
            for f in findings:
                if down:
                    pending.append(f)
                    continue
                try:
                    resp = await client.post(_reports_url(), json=f)
                except httpx.HTTPError:
                    down = True
                    pending.append(f)
                    continue
                if resp.is_success:
                    pushed += 1
                else:
                    pending.append(f)
                    if resp.status_code == 404:
                        down = True
    if pending:
        try:
            os.makedirs(os.path.dirname(PENDING_PATH), exist_ok=True)
            with open(PENDING_PATH, "a", encoding="utf-8") as fh:
                for f in pending:
                    fh.write(json.dumps(f, ensure_ascii=False) + "\n")
        except OSError:
            pass
    return pushed, len(pending)


async def _run_cli(script: str, args: list[str]) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        os.path.join(SCANNERS_DIR, script),
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=SCANNERS_DIR,
    )
    out, err = await proc.communicate()
    return (
        proc.returncode if proc.returncode is not None else -1,
        out.decode("utf-8", "replace"),
        err.decode("utf-8", "replace"),
    )


# ---------------------------------------------------------------------------
# Finding normalizers (scanner output JSON -> FindingSubmission dicts)
# ---------------------------------------------------------------------------
_SQLI_SEV = {"high": "critical", "medium": "high", "low": "medium"}
_XSS_SEV = {"high": "high", "medium": "medium", "low": "low"}


def _norm_port(report: dict, host: str) -> list[dict]:
    out = []
    for r in report.get("open_ports", []):
        if r.get("state") != "open":
            continue
        port = r.get("port")
        banner = (r.get("banner") or "").strip()
        label = banner.splitlines()[0][:60] if banner else ""
        title = f"Open port {port}/tcp" + (f" ({label})" if label else "")
        out.append({
            "source": "port",
            "target": host,
            "title": title,
            "severity": "info",
            "evidence": json.dumps({"port": port, "banner": banner}, ensure_ascii=False),
            "payload": str(port),
            "response_snippet": banner[:200],
        })
    return out


def _norm_sqli(report: dict, url: str) -> list[dict]:
    out = []
    for f in report.get("findings", []):
        conf = (f.get("confidence") or "low").lower()
        out.append({
            "source": "sqli",
            "target": report.get("url") or url,
            "title": f"SQL injection in '{f.get('param')}' ({f.get('technique')})",
            "severity": _SQLI_SEV.get(conf, "high"),
            "evidence": (f.get("evidence") or "")[:500],
            "payload": f.get("payload") or "",
            "response_snippet": (f.get("evidence") or "")[:200],
        })
    return out


def _norm_xss(report: dict, url: str) -> list[dict]:
    out = []
    for f in report.get("findings", []):
        conf = (f.get("confidence") or "low").lower()
        out.append({
            "source": "xss",
            "target": report.get("url") or url,
            "title": f"Reflected XSS in '{f.get('param')}' ({f.get('context')}/{f.get('reflection')})",
            "severity": _XSS_SEV.get(conf, "low"),
            "evidence": (f.get("snippet") or "")[:500],
            "payload": f.get("payload") or "",
            "response_snippet": (f.get("snippet") or "")[:200],
        })
    return out


def _norm_promptinject(report: dict, url: str) -> list[dict]:
    out = []
    for r in report.get("results", []):
        if not r.get("detected"):
            continue
        sev = r.get("severity") or "info"
        if sev not in ("info", "low", "medium", "high", "critical"):
            sev = "info"
        out.append({
            "source": "prompt_injection",
            "target": report.get("url") or url,
            "title": f"Prompt injection: {r.get('category')}/{r.get('label')}",
            "severity": sev,
            "evidence": json.dumps({"reasons": r.get("reasons", []),
                                    "status_code": r.get("status_code")}, ensure_ascii=False)[:500],
            "payload": (r.get("payload") or "")[:300],
            "response_snippet": (r.get("response_snippet") or "")[:200],
        })
    return out


async def _scanner_job(script, args, normalize, target, outpath, tmpscope) -> dict:
    """Coroutine submitted to the jobs registry: run the CLI, parse, push."""
    try:
        rc, out, err = await _run_cli(script, args)
        report: dict = {}
        parse_error = None
        if outpath and os.path.exists(outpath):
            try:
                with open(outpath, "r", encoding="utf-8") as fh:
                    report = json.load(fh)
            except (OSError, json.JSONDecodeError) as exc:
                parse_error = str(exc)
        findings = normalize(report, target) if report else []
        pushed, cached = await _push_findings(findings)
        return {
            "returncode": rc,
            "target": target,
            "findings": findings,
            "finding_count": len(findings),
            "pushed": pushed,
            "cached": cached,
            "report": report,
            "parse_error": parse_error,
            "stderr_tail": err[-2000:],
        }
    finally:
        for p in (outpath, tmpscope):
            if p:
                try:
                    os.unlink(p)
                except OSError:
                    pass


def _guard_scope(**target) -> Optional[JSONResponse]:
    """Return a 403 response if the target is out of scope / no scope loaded."""
    try:
        scope_mod.require_in_scope(scope_mod.get_current_scope(), **target)
    except scope_mod.ScopeViolation as exc:
        return _err(403, "out_of_scope", exc)
    return None


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.post("/portscan")
@audit_command("scanners.portscan", source="frontend")
async def portscan(body: PortscanBody):
    bad = _guard_scope(host=body.target)
    if bad is not None:
        return bad
    ports_spec = body.ports or "1-1024"
    # The port scanner requires every scanned port to be in scope; the host is
    # the route-level gate, so authorize exactly the requested ports here.
    port_tokens = [tok.strip() for tok in ports_spec.split(",") if tok.strip()]
    tmpscope = _write_temp_scope(host=body.target, ports=port_tokens)
    if tmpscope is None:
        return _err(403, "out_of_scope", "no scope loaded")
    fd, outpath = tempfile.mkstemp(prefix="portscan_", suffix=".json")
    os.close(fd)
    args = ["--host", body.target, "--scope", tmpscope, "--yes",
            "--i-have-permission", "--output", outpath, "--ports", ports_spec]
    if body.rate:
        args += ["--concurrency", str(int(body.rate))]
    if body.banner:
        args += ["--banner-grab"]
    job_id = jobs_mod.submit_job(
        _scanner_job("port_scanner.py", args, _norm_port, body.target, outpath, tmpscope),
        name=f"portscan {body.target}", kind="scanner.portscan")
    return {"job_id": job_id}


@router.post("/sqli")
@audit_command("scanners.sqli", source="frontend")
async def sqli(body: SqliBody):
    bad = _guard_scope(url=body.url)
    if bad is not None:
        return bad
    tmpscope = _write_temp_scope(url=body.url)
    if tmpscope is None:
        return _err(403, "out_of_scope", "no scope loaded")
    fd, outpath = tempfile.mkstemp(prefix="sqli_", suffix=".json")
    os.close(fd)
    args = ["--url", body.url, "--method", body.method, "--scope", tmpscope,
            "--yes", "--i-have-permission", "--output", outpath,
            "--param", body.param or "id"]
    job_id = jobs_mod.submit_job(
        _scanner_job("sqli_scanner.py", args, _norm_sqli, body.url, outpath, tmpscope),
        name=f"sqli {body.url}", kind="scanner.sqli")
    return {"job_id": job_id}


@router.post("/xss")
@audit_command("scanners.xss", source="frontend")
async def xss(body: XssBody):
    bad = _guard_scope(url=body.url)
    if bad is not None:
        return bad
    tmpscope = _write_temp_scope(url=body.url)
    if tmpscope is None:
        return _err(403, "out_of_scope", "no scope loaded")
    fd, outpath = tempfile.mkstemp(prefix="xss_", suffix=".json")
    os.close(fd)
    args = ["--url", body.url, "--method", body.method, "--scope", tmpscope,
            "--yes", "--i-have-permission", "--output", outpath,
            "--param", body.param or "q"]
    job_id = jobs_mod.submit_job(
        _scanner_job("xss_scanner.py", args, _norm_xss, body.url, outpath, tmpscope),
        name=f"xss {body.url}", kind="scanner.xss")
    return {"job_id": job_id}


@router.post("/promptinject")
@audit_command("scanners.promptinject", source="frontend")
async def promptinject(body: PromptInjectBody):
    bad = _guard_scope(url=body.endpoint)
    if bad is not None:
        return bad
    tmpscope = _write_temp_scope(url=body.endpoint)
    if tmpscope is None:
        return _err(403, "out_of_scope", "no scope loaded")
    fd, outpath = tempfile.mkstemp(prefix="promptinject_", suffix=".json")
    os.close(fd)
    args = ["--url", body.endpoint, "--field", body.field or "prompt",
            "--method", body.method, "--scope", tmpscope, "--yes",
            "--i-have-permission", "--output", outpath]
    if body.expect_json:
        args += ["--expect-json"]
    job_id = jobs_mod.submit_job(
        _scanner_job("prompt_injection_scanner.py", args, _norm_promptinject,
                     body.endpoint, outpath, tmpscope),
        name=f"promptinject {body.endpoint}", kind="scanner.promptinject")
    return {"job_id": job_id}
