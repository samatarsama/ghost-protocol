"""FastAPI router for the recon modules (mounted by the backend app)."""
import ipaddress
import re
from typing import Literal, Optional

from fastapi import APIRouter
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

try:
    from modules.intel import shodan_client
    from modules.recon import _compat, orchestrator, wrapper
except ImportError:  # app started from the recon_suite root
    from backend.modules.intel import shodan_client
    from backend.modules.recon import _compat, orchestrator, wrapper

router = APIRouter(prefix="/api/recon", tags=["recon"])


class SubdomainsBody(BaseModel):
    domain: str
    brute: bool = False
    sources: Optional[list[str]] = None


class ShodanHostBody(BaseModel):
    ip: str


class ShodanBody(BaseModel):
    target: str


_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9](-?[a-zA-Z0-9])*\.)+[a-zA-Z]{2,}$")


class ShodanSearchBody(BaseModel):
    query: str
    page: int = Field(1, ge=1)


class DorksBody(BaseModel):
    domain: str
    engine: Literal["google", "bing", "both"] = "both"
    categories: Optional[list[str]] = None
    custom: Optional[list[str]] = None


class FullBody(BaseModel):
    domain: str
    use_shodan: bool = True
    brute: bool = False


def _err(status, error, detail):
    return JSONResponse(status_code=status, content={"error": error, "detail": str(detail)})


def _guard(exc):
    """Map module exceptions to JSON error responses; None = not ours."""
    if isinstance(exc, _compat.OutOfScope):
        return _err(403, "out_of_scope", exc)
    if isinstance(exc, shodan_client.ShodanUnavailable):
        return _err(503, "shodan_unavailable", exc)
    if isinstance(exc, shodan_client.ShodanError):
        return _err(502, "shodan_error", exc)
    if isinstance(exc, ValueError):
        return _err(400, "bad_request", exc)
    return None


def _precheck_domain(domain):
    """Validate and scope-check before a job is queued, so a 403 is immediate."""
    clean = wrapper.clean_domain(domain)
    _compat.ensure_in_scope(host=clean)
    return clean


@router.post("/subdomains")
async def subdomains(body: SubdomainsBody):
    try:
        domain = _precheck_domain(body.domain)
        wrapper._source_names(body.sources)
    except Exception as e:
        resp = _guard(e)
        if resp is None:
            raise
        return resp
    job_id = await _compat.submit_job(
        wrapper.enumerate_subdomains(domain, sources=body.sources, brute=body.brute),
        name=f"subdomains {domain}", kind="recon.subdomains")
    return {"job_id": job_id}


@router.post("/full")
async def full(body: FullBody):
    try:
        domain = _precheck_domain(body.domain)
    except Exception as e:
        resp = _guard(e)
        if resp is None:
            raise
        return resp
    job_id = await _compat.submit_job(
        orchestrator.run_recon(domain, use_shodan=body.use_shodan, brute=body.brute),
        name=f"recon {domain}", kind="recon.full")
    return {"job_id": job_id}


@router.post("/shodan")
async def shodan_unified(body: ShodanBody):
    """Unified dispatcher the frontend calls with ``{target}``:

    - target is an IP literal       -> shodan host lookup
    - target is a bare hostname     -> resolve via Shodan DNS, then host lookup
    - anything else (a query str)   -> shodan search
    """
    target = (body.target or "").strip()
    if not target:
        return _err(400, "bad_request", "empty target")
    try:
        # IP literal?
        try:
            ipaddress.ip_address(target)
            is_ip = True
        except ValueError:
            is_ip = False

        if is_ip:
            result = await shodan_client.host(target)
            return {"mode": "host", "target": target, "result": result}

        if _HOSTNAME_RE.match(target):
            resolved = await shodan_client.dns_resolve([target])
            ip = resolved.get(target) if isinstance(resolved, dict) else None
            if not ip:
                return _err(400, "bad_request", f"could not resolve {target!r} via Shodan DNS")
            result = await shodan_client.host(ip)
            return {"mode": "resolve+host", "target": target, "resolved_ip": ip, "result": result}

        # Free-text query.
        result = await shodan_client.search(target)
        return {"mode": "search", "target": target, "result": result}
    except Exception as e:
        resp = _guard(e)
        if resp is None:
            raise
        return resp


@router.post("/shodan/host")
async def shodan_host(body: ShodanHostBody):
    try:
        return await shodan_client.host(body.ip)
    except Exception as e:
        resp = _guard(e)
        if resp is None:
            raise
        return resp


@router.post("/shodan/search")
async def shodan_search(body: ShodanSearchBody):
    try:
        return await shodan_client.search(body.query, body.page)
    except Exception as e:
        resp = _guard(e)
        if resp is None:
            raise
        return resp


@router.post("/dorks")
async def dorks(body: DorksBody):
    try:
        items = await wrapper.build_dorks_for(body.domain, body.engine, body.categories, body.custom)
    except Exception as e:
        resp = _guard(e)
        if resp is None:
            raise
        return resp
    return items
